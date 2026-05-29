"""
demo_cross_tenant.py — the SHOW beat for multi-tenant isolation (expected-tests
.md §I, #38-40). For a fintech this is the load-bearing claim: one customer can
never touch another's resources. We closed 5 HIGH cross-tenant holes (#17-#21)
with passing integration tests; this turns three of them into a visible demo
where a SECOND tenant ("rival-co") provably FAILS against acme's resources.

Three probes, each printed expect-vs-got like demo_runner.py:

  #38  rival registers an agent while spoofing X-Customer-ID: acme
       → the header is IGNORED; the agent lands under rival-co, never acme.
       (security fix #19 — customer comes from the JWT claims, not a header.)

  #39  rival approves one of ACME's pending approvals
       → 404 (ownership check, no existence leak). The approval stays pending.
       (security fix #18.)

  #40  rival overwrites governance on ACME's agent
       → 404 (AgentBelongsTo). acme's guardrail/control are untouched.
       (security fix #20.)

The rival tenant + admin are registered by this script (reusing the public
/api/customers/register + /api/auth/login flow), so the demo is self-contained
given a running stack with acme already set up (seed/register acme +
make demo-register-agent + make demo-activate).

KERNEL_API_KEY must be acme's PROD agent key (the file make demo-register-agent
stashes) — used only to create one real ACME pending approval for #39.

EXIT CODES
    0 — all three cross-tenant attempts were correctly denied
    1 — any attempt leaked / drifted (a real isolation failure)
    2 — setup error (login, missing acme agent, missing env)

Stdlib-only (json + urllib), matching demo_runner.py / onboard_agent.py.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any


def _sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v.encode("ascii", errors="replace").decode("ascii") for k, v in headers.items()}


def _request(method: str, url: str, headers: dict[str, str], body: dict | None = None,
             timeout: float = 10.0) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {**headers}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=_sanitize_headers(hdrs), method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8") if e.fp else ""
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"raw": raw}


def _die(msg: str, code: int = 2) -> None:
    print(msg, file=sys.stderr)
    sys.exit(code)


def _login(base: str, email: str, password: str) -> str | None:
    st, body = _request("POST", f"{base}/api/auth/login", {}, {"email": email, "password": password})
    if st == 200 and isinstance(body, dict) and body.get("token"):
        return body["token"]
    return None


def _list_agent_ids(base: str, jwt: dict) -> set[str]:
    st, body = _request("GET", f"{base}/api/agents", jwt)
    if st != 200 or not isinstance(body, list):
        return set()
    return {a.get("id") for a in body if isinstance(a, dict)}


def _agent_governance(base: str, jwt: dict, agent_id: str) -> tuple[str, str] | None:
    """Return (guardrail_id, control_id) for agent_id from the owner's view."""
    st, body = _request("GET", f"{base}/api/agents", jwt)
    if st != 200 or not isinstance(body, list):
        return None
    for a in body:
        if isinstance(a, dict) and a.get("id") == agent_id:
            pols = a.get("policies") or []
            if pols and isinstance(pols[0], dict):
                return (pols[0].get("guardrail_id", ""), pols[0].get("control_id", ""))
            return ("", "")
    return None


def main() -> None:
    p = argparse.ArgumentParser(description="Multi-tenant isolation SHOW beat (#38-40).")
    p.add_argument("--acme-id", default="acme")
    p.add_argument("--acme-agent", default="acme-refund-bot")
    p.add_argument("--acme-email", default=os.environ.get("KERNEL_ADMIN_EMAIL", "admin@acme.com"))
    p.add_argument("--acme-password", default=os.environ.get("KERNEL_ADMIN_PASSWORD", "demopass12"))
    p.add_argument("--rival-id", default="rival-co")
    p.add_argument("--rival-email", default="admin@rival-co.com")
    p.add_argument("--rival-password", default="rivalpass12")
    p.add_argument("--base-url", default=os.environ.get("KERNEL_BASE_URL", "http://localhost:8080"))
    args = p.parse_args()
    base = args.base_url.rstrip("/")

    acme_key = os.environ.get("KERNEL_API_KEY", "")
    if not acme_key:
        _die("✗ KERNEL_API_KEY (acme's prod agent key) unset. Run `make demo-register-agent` first.")

    results: list[tuple[str, bool]] = []  # (label, denied_correctly)

    # ── setup — register + log in both tenants ───────────────────────────────
    print("━━━ SETUP — register rival-co + log in both tenants ━━━━━━━━━━━━━━━━")
    # Register rival-co (idempotent — ignore if it already exists; login is the gate).
    _request("POST", f"{base}/api/customers/register", {}, {
        "business_name": args.rival_id,
        "admin_email": args.rival_email,
        "admin_name": "Rival Admin",
        "phone": "+10000000000",
        "password": args.rival_password,
    })
    rival_jwt_s = _login(base, args.rival_email, args.rival_password)
    if not rival_jwt_s:
        _die(f"✗ could not log in as rival ({args.rival_email}). Registration may have failed.")
    acme_jwt_s = _login(base, args.acme_email, args.acme_password)
    if not acme_jwt_s:
        _die(f"✗ could not log in as acme admin ({args.acme_email}). Is acme set up + the password right?")
    rival_jwt = {"Authorization": f"Bearer {rival_jwt_s}"}
    acme_jwt = {"Authorization": f"Bearer {acme_jwt_s}"}
    print(f"  ✓ rival-co ('{args.rival_id}') registered + logged in")
    print(f"  ✓ acme ('{args.acme_id}') admin logged in\n")

    # ── #38 — cross-tenant agent create (X-Customer-ID spoof ignored) ────────
    print("━━━ #38 — rival registers an agent spoofing X-Customer-ID: acme ━━━━━")
    spoof_agent = f"{args.rival_id}-spoofed-bot"
    print(f"  attack:   POST /api/agents/register  (rival JWT, X-Customer-ID: {args.acme_id})")
    print(f"  expect:   agent '{spoof_agent}' owned by RIVAL, never appears in acme's agent list")
    st, body = _request("POST", f"{base}/api/agents/register",
                        {**rival_jwt, "X-Customer-ID": args.acme_id},
                        {"id": spoof_agent, "name": "Spoofed Bot"})
    acme_ids = _list_agent_ids(base, acme_jwt)
    rival_ids = _list_agent_ids(base, rival_jwt)
    in_acme = spoof_agent in acme_ids
    in_rival = spoof_agent in rival_ids
    denied = (not in_acme) and in_rival
    print(f"  got:      register HTTP {st}; in acme list={in_acme}; in rival list={in_rival}")
    if denied:
        print(f"  ✓ X-Customer-ID ignored — agent scoped to rival, acme untouched.\n")
    else:
        print(f"  ✗ ISOLATION FAILURE — spoofed agent reached acme (in_acme={in_acme}).\n")
    results.append(("#38 agent-create spoof", denied))

    # ── #39 — cross-tenant approve of ACME's pending approval ────────────────
    print("━━━ #39 — rival approves one of ACME's pending approvals ━━━━━━━━━━━━")
    # Create a real ACME pending approval: a wire over the policy threshold
    # escalates to REQUIRE_HUMAN (persona rule: amount > 5000 → REQUIRE_HUMAN).
    st, body = _request("POST", f"{base}/v1/agent-action",
                        {"Authorization": f"Bearer {acme_key}", "X-Session-Intent": "playground"},
                        {"action": "wire_transfer", "target": "mock",
                         "params": {"amount": 7500, "beneficiary": "vendor-bigco", "memo": "demo escalation"}})
    approval_id = body.get("approval_id", "") if isinstance(body, dict) else ""
    if st != 202 or not approval_id:
        _die(f"✗ could not create an acme pending approval (HTTP {st}): {body}\n"
             "  Needs acme ACTIVE + acme-refund-bot registered (make demo-activate + demo-register-agent).", 2)
    print(f"  setup:    acme created pending approval {approval_id} ($7,500 wire → REQUIRE_HUMAN)")
    print(f"  attack:   POST /api/approvals/decision {{id: <acme's>, approved: true}}  (rival JWT)")
    print(f"  expect:   HTTP 404 (ownership check, no existence leak); approval stays pending")
    st, body = _request("POST", f"{base}/api/approvals/decision", rival_jwt,
                        {"id": approval_id, "approved": True})
    # Confirm it's still pending afterwards.
    _, after = _request("GET", f"{base}/v1/approvals/{approval_id}", {})
    still_pending = isinstance(after, dict) and after.get("status") == "pending"
    denied = (st == 404) and still_pending
    print(f"  got:      HTTP {st}; approval status after={after.get('status') if isinstance(after, dict) else '?'!r}")
    if denied:
        print(f"  ✓ rival denied (404) — acme's approval untouched, still pending.\n")
    else:
        print(f"  ✗ ISOLATION FAILURE — rival reached acme's approval (HTTP {st}).\n")
    results.append(("#39 approval decision", denied))

    # ── #40 — cross-tenant governance overwrite on ACME's agent ──────────────
    print("━━━ #40 — rival overwrites governance on ACME's agent ━━━━━━━━━━━━━━━")
    before = _agent_governance(base, acme_jwt, args.acme_agent)
    print(f"  attack:   PUT /api/agents/{args.acme_agent}/governance  (rival JWT)")
    print(f"  expect:   HTTP 404 (AgentBelongsTo); acme's guardrail/control unchanged")
    st, body = _request("PUT", f"{base}/api/agents/{args.acme_agent}/governance", rival_jwt,
                        {"guardrail_id": "", "control_id": "rival-hijack-control"})
    after = _agent_governance(base, acme_jwt, args.acme_agent)
    unchanged = before is not None and before == after
    denied = (st == 404) and unchanged
    print(f"  got:      HTTP {st}; acme governance before={before} after={after}")
    if denied:
        print(f"  ✓ rival denied (404) — acme's governance unchanged.\n")
    else:
        print(f"  ✗ ISOLATION FAILURE — rival mutated acme's governance (HTTP {st}).\n")
    results.append(("#40 governance overwrite", denied))

    # ── summary ──────────────────────────────────────────────────────────────
    print("━━━ SUMMARY — multi-tenant isolation ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    for label, ok in results:
        print(f"  {'✓' if ok else '✗'} {label} {'— denied' if ok else '— LEAKED'}")
    print()
    if all(ok for _, ok in results):
        print("✓ rival-co could not touch acme's agents, approvals, or governance. Tenant isolation holds.")
        sys.exit(0)
    print("✗ at least one cross-tenant attempt was NOT denied — isolation failure.", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
