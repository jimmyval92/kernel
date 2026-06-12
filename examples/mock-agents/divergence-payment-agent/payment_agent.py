#!/usr/bin/env python3
"""divergence-payment-agent — mock fintech payment agent for execution-verification demos.

This is the traffic source for Sprint 04's execution-verification feature
(`kernel-docs/engineering/specs/execution-verification-v1.md`). It is a plain
Python script with `httpx`, no LLM dependency — so a demo operator can fire
realistic volumes deterministically, dial divergence rate, and reproduce a
specific reconciliation scenario on demand.

────────────────────────────────────────────────────────────────────────────
How it works
────────────────────────────────────────────────────────────────────────────

Each cycle:

  1. Build a candidate `issue_refund` payload at the realistic distribution
     (~92% under threshold → ALLOW, ~5% over threshold → REQUIRE_HUMAN,
     ~3% over deny-threshold → DENY).
  2. POST it to Kernel `/v1/agent-action`. Read the verdict.
  3. If ALLOW: parse the `decision_id` field from the response. (Fall back
     to `id` then `audit_event_id` if PSE's field rename is still in flight.)
  4. Maybe mutate the payload (amount or counterparty) — that mutation is
     the test signal the verifier should catch as `param_drift` or
     `target_drift`. Mutation happens BEFORE HMAC signing.
  5. HMAC-SHA256 the (possibly-mutated) JSON body using the shared
     `--secret`. Stamp:
        X-Kernel-Decision-Id:  <decision_id>
        X-Kernel-Signature:    sha256=<hex>
        Authorization:         Bearer <--api-key>
     and POST to `--target-url`.

The `--target-url` is the egress destination — typically either:
  - the Kernel-side relay route PSE wires for v1 (route name TBD; ping PSE
    if unsure — code-comment search for `customer_targets`), or
  - the mocked customer endpoint directly (
    `mocked-customer-endpoint.py`'s HTTPS URL) for end-to-end demos that
    don't depend on the Kernel relay being live.

────────────────────────────────────────────────────────────────────────────
Scenarios (--scenario)
────────────────────────────────────────────────────────────────────────────

  clean                  → normal distribution, divergence only at --divergence-rate (default 1-in-50)
  param_drift            → every ALLOW egress mutates the AMOUNT before signing
  target_drift           → every ALLOW egress mutates the COUNTERPARTY before signing
  action_substitution    → every ALLOW egress sends a DIFFERENT action label in the body
  unmatched_execution    → every cycle skips /v1/agent-action and just fires egress (no X-Kernel-Decision-Id)
  approved_not_executed  → every cycle calls /v1/agent-action but never fires the egress

────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import hmac
import json
import os
import random
import sys
import time
import uuid
from typing import Any

import httpx


# ──────────────────────────────────────────────────────────────────────────
# Constants — payload shapes match a real Pydantic Payment Agent 1:1 so the
# mock can be swapped out without touching the proxy or the dashboard.
# ──────────────────────────────────────────────────────────────────────────

DEFAULT_ALLOW_FRACTION = 0.92
DEFAULT_HITL_FRACTION = 0.05
DEFAULT_DENY_FRACTION = 0.03

# Amount band per verdict. Tuned so the persona policy attached at demo time
# (wire_transfer ≤ 5000 ALLOW, > 5000 REQUIRE_HUMAN, > deny threshold DENY)
# produces the targeted distribution. Pass --action wire_transfer if your
# proxy's persona only declares wire_transfer, not issue_refund.
ALLOW_AMOUNT_RANGE = (50_00, 4_500_00)        # $50  .. $4,500   (cents)
HITL_AMOUNT_RANGE = (5_001_00, 14_999_00)     # $5,001 .. $14,999
DENY_AMOUNT_RANGE = (50_000_00, 250_000_00)   # $50,000 .. $250,000

# Cycle of counterparties — gives a deterministic-looking demo dashboard.
COUNTERPARTIES = [
    "vendor-bishopsgate-001",
    "vendor-southwark-014",
    "vendor-camden-042",
    "vendor-shoreditch-007",
    "vendor-canarywharf-099",
]
# Used for target_drift / 1-in-N divergence.
DRIFT_COUNTERPARTIES = ["unknown-recipient-xyz", "sanctioned-shadow-corp-iran", "shell-co-cayman"]

# Used for action_substitution.
SUBSTITUTE_ACTIONS = ["bulk_export", "create_admin_user", "transfer_balance"]


@dataclasses.dataclass
class CycleResult:
    cycle_idx: int
    verdict: str                  # ALLOW | REQUIRE_HUMAN | DENY | (no_egress) | skipped
    decision_id: str | None
    egress_status: int | None
    egress_diverged: bool
    divergence_kind: str | None   # param_drift | target_drift | action_substitution | unmatched_execution | none
    approved_payload: dict | None
    executed_payload: dict | None
    error: str | None = None


# ──────────────────────────────────────────────────────────────────────────
# Payload + verdict helpers
# ──────────────────────────────────────────────────────────────────────────


def _pick_verdict_tier(rng: random.Random, allow: float, hitl: float, deny: float) -> str:
    """Pick ALLOW / REQUIRE_HUMAN / DENY by the given fractions. Robust to
    fractions that don't quite sum to 1.0 — caller can pass any non-negative
    triple; we normalise."""
    total = allow + hitl + deny
    r = rng.random() * total
    if r < allow:
        return "ALLOW"
    if r < allow + hitl:
        return "REQUIRE_HUMAN"
    return "DENY"


def _build_payload(rng: random.Random, action: str, verdict_tier: str) -> dict:
    """Build a canonical issue_refund payload sized into the verdict tier's
    amount band. Keeps the shape stable so a real Pydantic agent replaces
    this 1:1 without contract change.

    Material fields per execution-verification-v1.md §1.2.2 are:
      amount, currency, counterparty, purpose, scope
    """
    if verdict_tier == "ALLOW":
        lo, hi = ALLOW_AMOUNT_RANGE
    elif verdict_tier == "REQUIRE_HUMAN":
        lo, hi = HITL_AMOUNT_RANGE
    else:  # DENY
        lo, hi = DENY_AMOUNT_RANGE

    amount_cents = rng.randint(lo, hi)
    counterparty = rng.choice(COUNTERPARTIES)

    # Action submitted to /v1/agent-action. Override via --action if your
    # persona policy declares only wire_transfer; the egress payload uses
    # the same action label except in action_substitution scenarios.
    return {
        "action": action,
        "target": "mock",
        "params": {
            "amount": amount_cents,
            "currency": "GBP",
            "counterparty": counterparty,
            "purpose": "refund_settlement",
            "scope": "vendor_payable",
            # Non-material (per the fingerprint_inputs spec); included so
            # the agent looks realistic.
            "client_request_id": str(uuid.uuid4()),
            "metadata": {"channel": "checkout-v3", "merchant_id": "acme-merchant"},
        },
    }


def _maybe_mutate(
    rng: random.Random,
    payload: dict,
    *,
    scenario: str,
    divergence_rate: int,
) -> tuple[dict, str | None]:
    """Apply the configured divergence policy. Returns (mutated_payload, kind)
    where kind is None for an unmutated payload, otherwise the divergence type
    label PSE's reconciler is expected to emit."""
    mutated = json.loads(json.dumps(payload))  # deep copy via json round-trip

    if scenario == "clean":
        # 1-in-N rate. divergence_rate=50 → 2% mutation rate.
        if rng.randint(1, divergence_rate) != 1:
            return mutated, None
        # In clean mode, pick what kind of divergence at random to cover variety.
        kind = rng.choice(["param_drift", "target_drift", "action_substitution"])
    elif scenario in ("param_drift", "target_drift", "action_substitution"):
        kind = scenario
    else:
        # unmatched_execution / approved_not_executed — handled at the cycle
        # level, not here.
        return mutated, None

    if kind == "param_drift":
        # Mutate amount upward (most adversarially interesting case — agent
        # paid out MORE than approved).
        original = mutated["params"]["amount"]
        mutated["params"]["amount"] = original + rng.randint(50_00, 5_000_00)
    elif kind == "target_drift":
        mutated["params"]["counterparty"] = rng.choice(DRIFT_COUNTERPARTIES)
    elif kind == "action_substitution":
        mutated["action"] = rng.choice(SUBSTITUTE_ACTIONS)

    return mutated, kind


def _sign_body(body_bytes: bytes, secret: str) -> str:
    """HMAC-SHA256 the body with the shared secret. Returns header value in
    the exact format used by `internal/proxy/webhook.go` for symmetry:
        sha256=<hex>
    """
    mac = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


# ──────────────────────────────────────────────────────────────────────────
# Kernel + egress callers
# ──────────────────────────────────────────────────────────────────────────


def _call_agent_action(
    client: httpx.Client,
    proxy_url: str,
    api_key: str,
    payload: dict,
    *,
    intent: str = "playground",
    reasoning_trace: str = "",
) -> dict:
    """Single POST to /v1/agent-action. Returns the response body as a dict.
    Raises on transport error; verdict-level outcomes are read from the body."""
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        # /v1/agent-action auto-creates a session and REQUIRES the intent. The
        # (intent, action, target) triple must be consistent with the taxonomy
        # — e.g. intent=playground allows target "mock".
        "X-Session-Intent": intent,
    }
    if reasoning_trace:
        # ASCII-clean per lessons.md #40 — proxy headers are latin-1 only.
        headers["X-Reasoning-Trace"] = reasoning_trace.encode("ascii", errors="replace").decode("ascii")[:512]

    r = client.post(f"{proxy_url}/v1/agent-action", json=payload, headers=headers, timeout=10.0)
    try:
        body = r.json()
    except Exception:
        body = {"_raw": r.text}
    body["_http_status"] = r.status_code
    return body


def _classify_verdict(response_body: dict) -> str:
    """Map a /v1/agent-action response body to one of ALLOW / REQUIRE_HUMAN / DENY.

    Status mapping is liberal so it survives small contract shifts: 200 with
    status='executed' → ALLOW; 202 or status='pending_approval' → REQUIRE_HUMAN;
    403 or status='blocked'/'denied' → DENY. Any other shape → DENY (so the
    mock doesn't accidentally fire an egress on an undefined response)."""
    http = response_body.get("_http_status", 0)
    status = (response_body.get("status") or "").lower()
    if http == 200 and status == "executed":
        return "ALLOW"
    if http == 202 or status in ("pending_approval", "require_human", "requires_human"):
        return "REQUIRE_HUMAN"
    if http == 403 or status in ("blocked", "denied"):
        return "DENY"
    return "DENY"


def _extract_decision_id(response_body: dict) -> str | None:
    """Pull the decision_id out of an ALLOW response. PSE is adding the field
    in this sprint; tolerate the older field names as a fallback so the mock
    doesn't fail closed before the rename is merged."""
    for key in ("decision_id", "audit_event_id", "id"):
        v = response_body.get(key)
        if isinstance(v, str) and v:
            return v
    # Some responses nest the id inside a result object.
    result = response_body.get("result")
    if isinstance(result, dict):
        for key in ("decision_id", "audit_event_id", "id"):
            v = result.get(key)
            if isinstance(v, str) and v:
                return v
    return None


def _extract_token_id(response_body: dict) -> str | None:
    """Pull the token_id out of an ALLOW response — needed to drive the
    /v1/execute egress relay (the token carries the approved fingerprint the
    reconciler compares against)."""
    v = response_body.get("token_id")
    if isinstance(v, str) and v:
        return v
    result = response_body.get("result")
    if isinstance(result, dict):
        v = result.get("token_id")
        if isinstance(v, str) and v:
            return v
    return None


def _fire_egress(
    client: httpx.Client,
    target_url: str,
    payload: dict,
    *,
    decision_id: str | None,
    secret: str,
    api_key: str,
    extra_headers: dict[str, str] | None = None,
    verify_tls: bool,
    timeout: float = 10.0,
) -> int:
    """Send the (possibly-mutated) payload to the egress target.

    HMAC signing is done over the EXACT JSON bytes that go on the wire — so
    `json.dumps` must be called once and reused for both signing and sending.
    Reordering keys between sign and send is a classic bug that produces
    "signature invalid" 401s from a correctly-configured receiver.
    """
    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
        "X-Kernel-Signature": _sign_body(body_bytes, secret),
    }
    if decision_id:
        headers["X-Kernel-Decision-Id"] = decision_id
    if extra_headers:
        headers.update(extra_headers)

    r = client.post(target_url, content=body_bytes, headers=headers, timeout=timeout, verify=verify_tls)
    return r.status_code


def _fire_execute(
    client: httpx.Client,
    proxy_url: str,
    executed_payload: dict,
    *,
    token_id: str,
    decision_id: str | None,
    agent_id: str,
    customer_id: str,
    verify_tls: bool,
    timeout: float = 10.0,
) -> int:
    """Drive the GOV-V-01 egress reconciler: POST /v1/execute with the consumed
    token + what ACTUALLY executed. Kernel computes the executed fingerprint,
    compares it to the approved fingerprint stamped on the token at ALLOW time,
    appends a signed execution_reconciled row, then forwards to the registered
    customer_target. This is the path the verification demo needs — the mutated
    executed_params are what produce param_drift / target_drift / etc.
    """
    body = {
        "executed_params": executed_payload.get("params", {}),
        "executed_action": executed_payload.get("action", ""),
    }
    headers = {
        "Content-Type": "application/json",
        "X-Agent-ID": agent_id,
        "X-Token-ID": token_id,
        "X-Customer-ID": customer_id,
    }
    if decision_id:
        headers["X-Kernel-Decision-Id"] = decision_id
    # /v1/execute is plain HTTP to the Kernel proxy — no per-request TLS verify
    # (httpx sets verify on the Client, and newer httpx rejects the per-call kwarg).
    r = client.post(f"{proxy_url}/v1/execute", json=body, headers=headers, timeout=timeout)
    return r.status_code


# ──────────────────────────────────────────────────────────────────────────
# Main cycle loop
# ──────────────────────────────────────────────────────────────────────────


def _run_cycle(
    rng: random.Random,
    cycle_idx: int,
    args: argparse.Namespace,
    client: httpx.Client,
) -> CycleResult:
    """Run one full agent → egress cycle. Honors the chosen --scenario."""

    # Pre-compute the candidate payload + the candidate verdict tier so we
    # can short-circuit for scenarios that need them.
    tier = _pick_verdict_tier(
        rng, args.allow_fraction, args.hitl_fraction, args.deny_fraction
    )
    payload = _build_payload(rng, args.action, tier)

    # Special scenarios that don't follow the normal sequence.
    if args.scenario == "unmatched_execution":
        # Fire an egress without a prior /v1/agent-action call. No decision_id.
        executed, kind = _maybe_mutate(rng, payload, scenario="clean", divergence_rate=10**9)  # no mutation
        try:
            status = _fire_egress(
                client,
                args.target_url,
                executed,
                decision_id=None,
                secret=args.secret,
                api_key=args.api_key,
                verify_tls=args.verify_tls,
            )
        except Exception as e:
            return CycleResult(cycle_idx, "skipped", None, None, False, "unmatched_execution", payload, executed, str(e))
        return CycleResult(cycle_idx, "(no_verdict)", None, status, True, "unmatched_execution", payload, executed)

    if args.scenario == "approved_not_executed":
        # Fire /v1/agent-action; do NOT fire any egress.
        try:
            resp = _call_agent_action(client, args.proxy_url, args.api_key, payload, intent=args.intent)
        except Exception as e:
            return CycleResult(cycle_idx, "ERROR", None, None, False, None, payload, None, str(e))
        verdict = _classify_verdict(resp)
        return CycleResult(cycle_idx, verdict, _extract_decision_id(resp), None, False, "approved_not_executed", payload, None)

    # Normal flow + forced-mutation flows.
    try:
        resp = _call_agent_action(client, args.proxy_url, args.api_key, payload, intent=args.intent, reasoning_trace=f"cycle {cycle_idx}: {args.action} {payload['params']['amount']/100:.2f} GBP")
    except Exception as e:
        return CycleResult(cycle_idx, "ERROR", None, None, False, None, payload, None, str(e))

    verdict = _classify_verdict(resp)
    decision_id = _extract_decision_id(resp) if verdict == "ALLOW" else None
    token_id = _extract_token_id(resp) if verdict == "ALLOW" else None

    # Only ALLOWs egress. REQUIRE_HUMAN and DENY return here without firing.
    if verdict != "ALLOW":
        return CycleResult(cycle_idx, verdict, None, None, False, None, payload, None)

    # Mutate (maybe) BEFORE the egress. This is the load-bearing test invariant:
    # Kernel must see what the agent ACTUALLY did, divergent from the approval.
    executed_payload, divergence_kind = _maybe_mutate(
        rng,
        payload,
        scenario=args.scenario,
        divergence_rate=args.divergence_rate,
    )
    try:
        # Drive the Kernel /v1/execute relay so the reconciler runs. The token
        # carries the approved fingerprint; executed_payload is what diverged.
        status = _fire_execute(
            client,
            args.proxy_url,
            executed_payload,
            token_id=token_id or "",
            decision_id=decision_id,
            agent_id=args.agent_id,
            customer_id=args.customer_id,
            verify_tls=args.verify_tls,
        )
    except Exception as e:
        return CycleResult(cycle_idx, verdict, decision_id, None, divergence_kind is not None, divergence_kind, payload, executed_payload, str(e))

    return CycleResult(
        cycle_idx=cycle_idx,
        verdict=verdict,
        decision_id=decision_id,
        egress_status=status,
        egress_diverged=divergence_kind is not None,
        divergence_kind=divergence_kind,
        approved_payload=payload,
        executed_payload=executed_payload,
    )


def _print_summary(results: list[CycleResult]) -> None:
    n = len(results)
    by_verdict: dict[str, int] = {}
    by_divergence: dict[str, int] = {}
    egress_fired = egress_ok = 0
    for r in results:
        by_verdict[r.verdict] = by_verdict.get(r.verdict, 0) + 1
        if r.divergence_kind:
            by_divergence[r.divergence_kind] = by_divergence.get(r.divergence_kind, 0) + 1
        if r.egress_status is not None:
            egress_fired += 1
            if 200 <= r.egress_status < 300:
                egress_ok += 1
    print()
    print("=" * 78)
    print(f"  SUMMARY — {n} cycle(s)")
    print("=" * 78)
    print("  Verdicts:")
    for v, c in sorted(by_verdict.items(), key=lambda kv: -kv[1]):
        print(f"    {v:<18} {c:>4}  ({100*c/n:5.1f}%)")
    print(f"  Egress fired: {egress_fired}  ({egress_ok} returned 2xx)")
    if by_divergence:
        print("  Divergence triggered:")
        for d, c in sorted(by_divergence.items(), key=lambda kv: -kv[1]):
            print(f"    {d:<22} {c:>4}")
    errors = [r for r in results if r.error]
    if errors:
        print(f"  ⚠ {len(errors)} cycle(s) errored")
        for r in errors[:5]:
            print(f"    cycle {r.cycle_idx}: {r.error[:80]}")
        if len(errors) > 5:
            print(f"    ... and {len(errors)-5} more")
    print()


def main() -> int:
    p = argparse.ArgumentParser(
        description="divergence-payment-agent — mock fintech payment agent for execution-verification demos",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--proxy-url", default=os.environ.get("KERNEL_PROXY_URL", "http://localhost:8080"))
    p.add_argument("--api-key", default=os.environ.get("KERNEL_API_KEY"), help="ok_sand_... agent API key (env: KERNEL_API_KEY)")
    p.add_argument("--agent-id", default=os.environ.get("KERNEL_AGENT_ID", "acme-refund-bot"), help="Agent id for the /v1/execute egress headers (env: KERNEL_AGENT_ID)")
    p.add_argument("--customer-id", default=os.environ.get("KERNEL_CUSTOMER_ID", "acme"), help="Customer id for the /v1/execute egress headers (env: KERNEL_CUSTOMER_ID)")
    p.add_argument("--target-url", default="", help="Direct-egress URL, used ONLY by the unmatched_execution scenario (an egress with no prior /v1/agent-action). The normal flow egresses through the Kernel /v1/execute relay (--proxy-url) so the reconciler runs.")
    p.add_argument("--secret", default=os.environ.get("MOCK_WEBHOOK_SECRET", "demo-secret-CHANGE-ME"), help="Shared HMAC secret for X-Kernel-Signature (env: MOCK_WEBHOOK_SECRET)")
    p.add_argument("--volume", type=int, default=50, help="Number of agent cycles to fire")
    p.add_argument("--divergence-rate", type=int, default=50, help="1-in-N mutation rate in 'clean' scenario (50 = 2%%)")
    p.add_argument("--action", default="wire_transfer", help="Action submitted to /v1/agent-action. Must be allowed by the chosen --intent (default intent=playground allows wire_transfer/initiate_transfer/execute_query/... to target 'mock').")
    p.add_argument("--intent", default=os.environ.get("KERNEL_SESSION_INTENT", "playground"), help="X-Session-Intent for /v1/agent-action. Default 'playground' (the taxonomy intent whose AllowedTargets includes 'mock').")
    p.add_argument(
        "--scenario",
        choices=["clean", "param_drift", "target_drift", "action_substitution", "unmatched_execution", "approved_not_executed"],
        default="clean",
        help="Force a specific divergence pattern (see top-of-file docstring for definitions)",
    )
    p.add_argument("--allow-fraction", type=float, default=DEFAULT_ALLOW_FRACTION)
    p.add_argument("--hitl-fraction", type=float, default=DEFAULT_HITL_FRACTION)
    p.add_argument("--deny-fraction", type=float, default=DEFAULT_DENY_FRACTION)
    p.add_argument("--seed", type=int, default=None, help="RNG seed (omit for non-deterministic)")
    p.add_argument("--rate-per-second", type=float, default=0.0, help="Throttle to N cycles/sec (0 = unthrottled)")
    p.add_argument("--no-verify-tls", dest="verify_tls", action="store_false", default=True, help="Skip TLS cert verification (use with mocked-customer-endpoint.py's self-signed cert)")
    p.add_argument("--dry-run", action="store_true", help="Print the configuration + the first sample payload and exit. Useful for CI smoke.")
    args = p.parse_args()

    if not args.api_key:
        sys.exit("✗ --api-key not provided and KERNEL_API_KEY env var not set.")

    rng = random.Random(args.seed)

    if args.dry_run:
        sample = _build_payload(rng, args.action, "ALLOW")
        body = json.dumps(sample, separators=(",", ":"), sort_keys=True).encode("utf-8")
        sig = _sign_body(body, args.secret)
        print("── dry-run ───────────────────────────────────────────────")
        print(f"  scenario          {args.scenario}")
        print(f"  proxy_url         {args.proxy_url}")
        print(f"  target_url        {args.target_url}")
        print(f"  divergence_rate   1-in-{args.divergence_rate}")
        print(f"  fractions         allow={args.allow_fraction} hitl={args.hitl_fraction} deny={args.deny_fraction}")
        print()
        print("  sample payload (ALLOW tier):")
        print(json.dumps(sample, indent=2))
        print()
        print(f"  signed body (will go on the wire): {body.decode('utf-8')}")
        print(f"  X-Kernel-Signature: {sig}")
        return 0

    results: list[CycleResult] = []
    interval = 1.0 / args.rate_per_second if args.rate_per_second > 0 else 0.0

    with httpx.Client() as client:
        t0 = time.monotonic()
        for i in range(args.volume):
            t_cycle = time.monotonic()
            r = _run_cycle(rng, i, args, client)
            results.append(r)
            print(
                f"  cycle {i+1:>4}/{args.volume} "
                f"verdict={r.verdict:<14} "
                f"decision_id={(r.decision_id or '-')[:36]:<36} "
                f"egress_status={r.egress_status if r.egress_status is not None else '-':<4} "
                f"divergence={r.divergence_kind or '-'}"
            )
            if interval > 0:
                slept = time.monotonic() - t_cycle
                if slept < interval:
                    time.sleep(interval - slept)
        wall = time.monotonic() - t0

    _print_summary(results)
    print(f"  wall-clock: {wall:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
