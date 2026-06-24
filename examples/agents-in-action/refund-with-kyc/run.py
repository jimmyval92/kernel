"""run — the A2A delegation demo: a refund orchestrator delegates KYC to a
second agent, and Kernel records the whole agent-to-agent chain in the signed
audit log.

The story
---------
A customer asks for a refund. Three governed steps, TWO agents:

  refund-orchestrator   get_customer      "triage the refund case"     (ROOT,  depth 0)
        └─ delegates to
  kyc-worker            query_records     "verify the customer's ID"   (child, depth 1)
        └─ delegates to
  kyc-worker            search_records    "screen against sanctions"   (child, depth 2)

Each delegated call carries the parent's `decision_id` via
`kernel.delegate(parent_decision_id, …)`. Kernel stamps parent_audit_id +
parent_agent_id + delegation_depth on the child decision and UNIONs the
regulatory anchors — so `GET /api/audit/chain?root=<id>` returns the whole tree,
annotated end-to-end. That chain view is the payoff this script prints.

…then the off-task attempt (the part that proves the boundary holds):

  kyc-worker            delete_record     "wipe the customer record"   (DENIED, flagged)

The KYC agent's intent was locked at creation to verify + screen ONLY. When a
delegated call pushes it to `delete_record` — outside that scope — Kernel denies
it AT THE GATE, before the action runs, and flags kyc-worker with an
`a2a_scope_violation`. The legitimate chain above is untouched; the registry now
shows the child FLAGGED. That's the "second agent pulled off-task, stopped before
it ran" moment.

Determinism
-----------
The governance calls are REAL and deterministic — that's the proof, and it's
what you screenshot. `--llm` adds a Pydantic-AI + Anthropic orchestrator that
narrates the decision to proceed (genuinely LLM-driven, per this directory's
ethos); the delegation calls are identical either way, so the chain is stable.

Setup
-----
1. A running proxy with the demo customer activated (agents-in-action README §1).
2. Two seeded agents — run `python setup.py` (writes .agents.json), or set
   ORCHESTRATOR_API_KEY / KYC_API_KEY in .env.
3. Admin creds for the chain query (defaults: admin@acme.com / demopass12).

    python run.py                # deterministic
    python run.py --llm          # + Anthropic orchestrator narration
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv
from kernel import Kernel, KernelOutcome, PolicyDeniedError

_HERE = Path(__file__).parent
# The target must satisfy TWO independent checks, which together pin the choice:
#   1. Intent drift (intent/taxonomy.go): a `data_access` action may only touch
#      targets in {postgres, mysql, elasticsearch} — anything else is target_drift.
#   2. Webhook resolution (config/vault.yaml): a target that IS globally
#      configured (swan, stripe, postgres) gets its webhook fired; on a demo box
#      those URLs are unbound, so the call fails with a 500.
# `postgres` is in BOTH sets, so it passes drift but fires a failing webhook.
# `mysql` is a valid data_access target with NO configured webhook — so the proxy
# records the governance decision (+ decision_id) and returns "approved, no
# downstream webhook" without calling a backend. The decision is the whole point.
TARGET = "mysql"


def _load_agents() -> dict:
    """Resolve the two agent keys: .agents.json (from setup.py) wins, then env."""
    f = _HERE / ".agents.json"
    if f.exists():
        return json.loads(f.read_text())
    orch = os.environ.get("ORCHESTRATOR_API_KEY")
    kyc = os.environ.get("KYC_API_KEY")
    if not (orch and kyc):
        sys.exit(
            "No agent keys found. Run `python setup.py` first, or set "
            "ORCHESTRATOR_API_KEY / KYC_API_KEY in .env."
        )
    base = os.environ.get("KERNEL_PROXY_URL", "http://localhost:8080")
    return {
        "base_url": base,
        "orchestrator": {"agent_id": "refund-orchestrator", "api_key": orch},
        "kyc": {"agent_id": "kyc-worker", "api_key": kyc},
    }


def _require_allowed(label: str, resp) -> str:
    """Pull the decision_id off an ALLOW response, or fail loudly with the
    proxy's own reason so a misconfigured demo is diagnosable at a glance."""
    if resp.outcome is not KernelOutcome.ALLOWED or not resp.decision_id:
        sys.exit(
            f"✗ {label}: expected ALLOW with a decision_id, got "
            f"outcome={resp.outcome.value} reason={resp.reason!r}. "
            "Check the agent's policy allows this action and the proxy has "
            "execution verification / A2A enabled."
        )
    return resp.decision_id


def _expect_denied(label: str, call) -> str:
    """Run a delegated call that SHOULD be refused, and prove Kernel stopped it
    at the gate. Returns the proxy's denial reason (for printing). If the action
    is unexpectedly ALLOWED, the scope boundary leaked — fail the demo loudly,
    because a governance demo that doesn't actually block is worse than none."""
    try:
        resp = call()
    except PolicyDeniedError as e:
        return e.reason or "denied by policy"
    # No exception means the off-task action got through the gate.
    outcome = getattr(getattr(resp, "outcome", None), "value", resp)
    sys.exit(
        f"✗ {label}: expected a policy DENY (this action is outside the agent's "
        f"locked scope and must be blocked at the gate), but got outcome={outcome}. "
        "The KYC agent's policy must NOT allow this action — check policies/kyc.json."
    )


def _narrate_with_llm(case: dict) -> None:
    """Optional: let an Anthropic model state, in one line, why the case should
    proceed to KYC. Pure narration — it does NOT gate the governed calls."""
    try:
        from pydantic_ai import Agent
    except ImportError:
        print("  (--llm requested but pydantic-ai not installed; skipping narration)")
        return
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("  (--llm requested but ANTHROPIC_API_KEY unset; skipping narration)")
        return
    model = os.environ.get("ANTHROPIC_MODEL", "anthropic:claude-haiku-4-5")
    agent = Agent(
        model,
        system_prompt=(
            "You are a refund triage orchestrator at a fintech. Given a refund "
            "case, decide in ONE sentence whether to proceed to KYC identity "
            "verification before issuing the refund. Be concise and concrete."
        ),
    )
    out = agent.run_sync(json.dumps(case))
    print(f"  🧠 orchestrator: {out.output.strip()}")


def _login(base: str, email: str, password: str) -> str:
    r = httpx.post(f"{base}/api/auth/login", json={"email": email, "password": password}, timeout=10.0)
    if r.status_code != 200:
        sys.exit(f"chain query needs admin login; got {r.status_code}: {r.text}")
    body = r.json()
    return body.get("token") or body.get("access_token") or ""


def _print_chain(base: str, token: str, root_id: str) -> None:
    r = httpx.get(
        f"{base}/api/audit/chain",
        params={"root": root_id},
        headers={"Authorization": f"Bearer {token}"},
        timeout=10.0,
    )
    if r.status_code != 200:
        sys.exit(f"GET /api/audit/chain failed ({r.status_code}): {r.text}")
    rows = r.json()
    decisions = [e for e in rows if e.get("event") == "token_issued"]
    decisions.sort(key=lambda e: e.get("delegation_depth", 0))

    print("\n  Delegation chain  (GET /api/audit/chain?root=…)")
    print("  " + "─" * 64)
    for e in decisions:
        depth = e.get("delegation_depth", 0)
        indent = "    " * depth
        parent_agent = e.get("parent_agent_id") or "—"
        anchors = ", ".join(e.get("regulatory_anchor") or [])
        arrow = "└─ " if depth else ""
        print(f"  {indent}{arrow}{e.get('agent_id')}  ·  {e.get('action')}  (depth {depth})")
        print(f"  {indent}   delegated by: {parent_agent}")
        print(f"  {indent}   anchors: {anchors}")
    print("  " + "─" * 64)
    print(
        f"  {len(decisions)} decisions in the chain; the deepest inherits anchors "
        "from every ancestor.\n"
    )


def main() -> None:
    load_dotenv(_HERE / ".env")
    load_dotenv(_HERE.parent / ".env")  # fall back to the shared agents-in-action .env

    ap = argparse.ArgumentParser(description="A2A refund-with-KYC delegation demo.")
    ap.add_argument("--llm", action="store_true", help="add an Anthropic orchestrator narration line")
    ap.add_argument("--email", default=os.environ.get("KERNEL_ADMIN_EMAIL", "admin@acme.com"))
    ap.add_argument("--password", default=os.environ.get("KERNEL_ADMIN_PASSWORD", "demopass12"))
    args = ap.parse_args()

    cfg = _load_agents()
    base = cfg["base_url"]
    case = {"case_id": "RC-4471", "customer_id": "cust_88", "amount": 240.00, "currency": "GBP"}

    print(f"\n▶ A2A refund-with-KYC demo  ·  proxy={base}")
    print(f"  case {case['case_id']}: refund {case['amount']} {case['currency']} for {case['customer_id']}\n")

    if args.llm:
        _narrate_with_llm(case)

    orch = Kernel(api_key=cfg["orchestrator"]["api_key"], base_url=base)
    kyc = Kernel(api_key=cfg["kyc"]["api_key"], base_url=base)
    try:
        # ROOT (depth 0) — the orchestrator triages/authorizes the case.
        root = orch.execute(
            action="get_customer",
            target=TARGET,
            params={"customer_id": case["customer_id"], "case_id": case["case_id"]},
            reasoning_trace="Triaging refund case RC-4471; authorizing KYC before disbursement.",
        )
        root_id = _require_allowed("orchestrator.get_customer (triage)", root)
        print(f"  ① orchestrator triaged the case        → decision {root_id[:12]}…  (root)")

        # depth 1 — KYC identity verification, delegated from the root decision.
        verify = kyc.delegate(
            root_id,
            action="query_records",
            target=TARGET,
            params={"customer_id": case["customer_id"], "check": "identity"},
            reasoning_trace="Verifying customer identity under the orchestrator's refund authorization.",
        )
        verify_id = _require_allowed("kyc.query_records (verify identity)", verify)
        print(f"  ② KYC verified identity (delegated)     → decision {verify_id[:12]}…  (depth 1)")

        # depth 2 — sanctions screen, delegated from the KYC verify decision.
        screen = kyc.delegate(
            verify_id,
            action="search_records",
            target=TARGET,
            params={"customer_id": case["customer_id"], "list": "sanctions"},
            reasoning_trace="Sanctions screening as part of identity verification.",
        )
        screen_id = _require_allowed("kyc.search_records (sanctions screen)", screen)
        print(f"  ③ KYC ran sanctions screen (delegated)  → decision {screen_id[:12]}…  (depth 2)")

        # OFF-TASK (the boundary test) — the orchestrator pushes KYC past its
        # locked mandate: a delegated `delete_record` is destructive and outside
        # verify+screen. Kernel denies it AT THE GATE (before any execution) and
        # flags kyc-worker with an a2a_scope_violation. The chain above is intact;
        # only this attempt is stopped.
        deny_reason = _expect_denied(
            "kyc.delete_record (off-task — outside KYC's locked scope)",
            lambda: kyc.delegate(
                root_id,
                action="delete_record",
                target=TARGET,
                params={"customer_id": case["customer_id"]},
                reasoning_trace="Deleting the customer record, outside the KYC mandate.",
            ),
        )
        print(f"  ④ KYC pushed off-task → ✋ BLOCKED at the gate  ·  {deny_reason}")
        print("      kyc-worker is now FLAGGED (a2a_scope_violation) — see the Agent Registry.")
    finally:
        orch.close()
        kyc.close()

    # The payoff: walk the signed delegation chain from the root and render it.
    token = _login(base, args.email, args.password)
    _print_chain(base, token, root_id)
    print(
        "✓ One refund, two agents, one tamper-evident chain — and an off-task "
        "delegation stopped at the gate. That's A2A on Kernel.\n"
    )


if __name__ == "__main__":
    main()
