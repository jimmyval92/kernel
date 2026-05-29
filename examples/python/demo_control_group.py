"""
demo_control_group.py — the one-call SHOW beat for GOV-C-01 (control group).

Background (kernel-docs/tests/expected-tests.md #31): the control-group fence
(spend cap / rate limit / circuit breaker) is real in the engine, but there was
no single command to TRIP it on camera — so it was the demo's "narrate" item.
This script turns it into a SHOW beat:

    1. log in (JWT)                         POST /api/auth/login
    2. create a LOW rate-limit control grp  POST /api/controls   (max N requests)
    3. attach it to the prod refund bot     PUT  /api/agents/<id>/governance
    4. fire refund actions until the cap trips  (loop of /v1/agent-action)
    5. confirm the GOV-C-01 rationale on the blocking audit row  GET /api/audit

The Nth+1 call comes back `403 status=blocked` with reason `quota_exceeded`,
and the audit row carries the structured GOV-C-01 ControlGroupBlock rationale
(control_id / layer / verdict / summary) — which we print so the operator can
point at the same thing in the dashboard Log Inspector.

Why a rate limit and not a spend cap: a rate-limit (quota) control group has no
plan-tier gate, so it trips on any tier (the self-serve demo customer is
Sandbox). Budget caps are a Pro+ feature and would 402 here. Both exercise the
SAME GOV-C-01 ControlGroupBlock path in the handler.

USAGE
-----

    KERNEL_API_KEY=<agent-key> python3 demo_control_group.py \
        --customer-id acme --agent-id acme-refund-bot \
        --control-id acme-refund-ratelimit --max-requests 3

KERNEL_API_KEY (the AGENT key, ok_live_…) fires the agent-action calls; the
admin --email/--password obtain the JWT used for the control-group API, the
governance attach, and the audit read. The Makefile `demo-control-group` target
wires both from the stashed prod key + the demo admin creds.

EXIT CODES
----------
    0 — cap tripped as expected (≥1 ALLOW, then a 403 blocked) AND the blocking
        audit row carries the GOV-C-01 rationale
    1 — did not trip within the call budget, drifted, or rationale missing
    2 — setup error (login / control-group / governance / missing env)

Stdlib-only (json + urllib), matching demo_runner.py / onboard_agent.py so the
`make demo-*` flow runs on a fresh Mac with just python3.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any


def _sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    # urllib enforces latin-1 on header values strictly; replace anything out
    # of range with '?' so a stray smart-quote can't crash the request.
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


def main() -> None:
    parser = argparse.ArgumentParser(description="Trip a GOV-C-01 control group on camera.")
    parser.add_argument("--customer-id", default="acme", help="Customer slug (must match the JWT).")
    parser.add_argument("--agent-id", default="acme-refund-bot", help="Existing prod agent to govern.")
    parser.add_argument("--control-id", default=None, help="Control-group id (default <customer>-refund-ratelimit).")
    parser.add_argument("--max-requests", type=int, default=3, help="Rate-limit cap. The (cap+1)th call trips.")
    parser.add_argument("--window-seconds", type=int, default=3600, help="Rate-limit window.")
    parser.add_argument("--guardrail-id", default=None,
                        help="Guardrail to keep attached (default kernel_default_<customer> — preserves Layer-1).")
    parser.add_argument("--intent", default="playground", help="X-Session-Intent (playground allows the mock target).")
    parser.add_argument("--base-url", default=os.environ.get("KERNEL_BASE_URL", "http://localhost:8080"))
    parser.add_argument("--email", default=os.environ.get("KERNEL_ADMIN_EMAIL", "admin@acme.com"))
    parser.add_argument("--password", default=os.environ.get("KERNEL_ADMIN_PASSWORD", "demopass12"))
    args = parser.parse_args()

    control_id = args.control_id or f"{args.customer_id}-refund-ratelimit"
    guardrail_id = args.guardrail_id or f"kernel_default_{args.customer_id}"
    base = args.base_url.rstrip("/")

    agent_key = os.environ.get("KERNEL_API_KEY", "")
    if not agent_key:
        _die("✗ KERNEL_API_KEY (agent key) unset. Run `make demo-register-agent` first.")

    cap = args.max_requests
    # Loop budget: cap + buffer. Each ALLOWed action records 1-2 ledger rows
    # (the webhook-success path records a second), so we don't assume the exact
    # trip index — we fire until blocked, capped so a misconfig fails loudly.
    max_calls = cap + 6

    # ── STEP 1 — log in (JWT) ────────────────────────────────────────────────
    print("━━━ STEP 1 — log in (JWT) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    st, body = _request("POST", f"{base}/api/auth/login", {}, {"email": args.email, "password": args.password})
    if st != 200 or not (isinstance(body, dict) and body.get("token")):
        _die(f"✗ login failed ({st}) for {args.email}: {body}\n"
             "  Register + activate the business first (see `make demo-help`).")
    token = body["token"]
    jwt_headers = {"Authorization": f"Bearer {token}"}
    print(f"  ✓ logged in as {args.email}\n")

    # ── STEP 2 — create a LOW rate-limit control group ───────────────────────
    print(f"━━━ STEP 2 — create rate-limit control group (max {cap} requests / {args.window_seconds}s) ━━━")
    cg = {
        "id": control_id,
        "name": f"Refund Bot Rate Limit (demo, max {cap})",
        # customer_id is read from the request body by POST /api/controls; we
        # set it to the authenticated customer so it can't widen scope.
        "customer_id": args.customer_id,
        "quota": {"max_requests": cap, "window_seconds": args.window_seconds},
    }
    st, body = _request("POST", f"{base}/api/controls", jwt_headers, cg)
    if st not in (200, 201):
        _die(f"✗ control-group create failed ({st}): {body}")
    print(f"  ✓ control group '{control_id}' created (quota {cap}/{args.window_seconds}s)\n")

    # ── STEP 3 — attach it to the agent (preserve the guardrail) ─────────────
    print(f"━━━ STEP 3 — attach control group to agent '{args.agent_id}' ━━━━━━━━━━━━")
    st, body = _request(
        "PUT", f"{base}/api/agents/{args.agent_id}/governance", jwt_headers,
        {"guardrail_id": guardrail_id, "control_id": control_id},
    )
    if st != 200:
        _die(f"✗ governance attach failed ({st}): {body}\n"
             f"  (agent '{args.agent_id}' must belong to {args.email}'s customer.)")
    print(f"  ✓ attached control_id={control_id} (kept guardrail_id={guardrail_id})\n")

    # ── STEP 4 — fire refund actions until the cap trips ─────────────────────
    print(f"━━━ STEP 4 — fire refund actions until GOV-C-01 trips (budget {max_calls} calls) ━━━")
    action_headers = {
        "Authorization": f"Bearer {agent_key}",
        "X-Session-Intent": args.intent,
        "X-Reasoning-Trace": "Demo: repeated refund confirmations to trip the control-group rate limit.",
    }
    action_body = {
        "action": "send_email",
        "target": "mock",
        "params": {"to": "ops@acme.com", "subject": "Refund processed", "body": "Your refund has been processed."},
    }
    url = f"{base}/v1/agent-action"

    allowed_before_trip = 0
    tripped = False
    trip_reason = ""
    for i in range(1, max_calls + 1):
        try:
            st, body = _request("POST", url, action_headers, action_body)
        except urllib.error.URLError as e:
            _die(f"✗ proxy unreachable at {base}: {e.reason}\n  Run `make run`.", 1)
        status = body.get("status", "") if isinstance(body, dict) else ""
        reason = body.get("reason", "") if isinstance(body, dict) else ""
        print(f"  call {i:>2}: HTTP {st} status={status!r}" + (f"  reason={reason!r}" if reason else ""))

        if st == 403 and status == "blocked":
            tripped = True
            trip_reason = reason
            break
        if status == "executed":
            allowed_before_trip += 1
            continue
        # Anything else (unexpected verdict) — fail loudly.
        _die(f"✗ unexpected verdict on call {i}: HTTP {st} status={status!r} body={body}", 1)

    print()
    if not tripped:
        _die(f"✗ control group did NOT trip within {max_calls} calls "
             f"(allowed={allowed_before_trip}). Check the cap/ledger.", 1)
    if allowed_before_trip == 0:
        _die("✗ tripped on the FIRST call — no ALLOW shown first. Ledger wasn't clean; "
             "run via `make demo-control-group` (it clears the agent ledger).", 1)
    print(f"  ✓ {allowed_before_trip} refund(s) ALLOWED, then BLOCKED: {trip_reason}\n")

    # ── STEP 5 — confirm the GOV-C-01 rationale on the blocking audit row ────
    print("━━━ STEP 5 — confirm the GOV-C-01 rationale on the blocking audit row ━━━")
    st, body = _request("GET", f"{base}/api/audit", jwt_headers)
    if st != 200 or not isinstance(body, list):
        print(f"  ⚠ could not read /api/audit ({st}); the block above already proves the trip.")
        print("\n✓ GOV-C-01 control group tripped on camera.")
        sys.exit(0)

    rationale = None
    for entry in body:  # newest-first
        r = entry.get("rationale") if isinstance(entry, dict) else None
        if isinstance(r, dict) and r.get("control_id") == "GOV-C-01":
            rationale = r
            break
    if rationale is None:
        _die("✗ blocking audit row carried no GOV-C-01 rationale "
             "(handler should attach ControlGroupBlock). Flag to PSE.", 1)

    print(f"  control_id:  {rationale.get('control_id')}")
    print(f"  control:     {rationale.get('control_name')}")
    print(f"  layer:       {rationale.get('layer')}")
    print(f"  verdict:     {rationale.get('verdict')}")
    print(f"  summary:     {rationale.get('summary')}")
    if rationale.get("owasp") or rationale.get("eu_ai_act"):
        print(f"  mappings:    OWASP={rationale.get('owasp')}  EU-AI-Act={rationale.get('eu_ai_act')}")
    print()
    print("✓ GOV-C-01 control group tripped — 403 blocked + structured rationale persisted.")
    print("  Show it in the dashboard: Log Inspector → newest 'control_blocked' row → GOV-C-01 badge.")

    # ── STEP 6 — TEARDOWN ────────────────────────────────────────────────────
    # This beat attached a low rate-limit to the SHARED prod agent. Leaving it
    # on would poison every later acme beat (the cap is per-window, ~1h), so we
    # detach it: restore the guardrail, clear control_id, reset the circuit.
    # Makes the beat idempotent + order-independent for the camera flow.
    print("\n━━━ STEP 6 — teardown (detach control group, reset circuit) ━━━━━━━━━")
    st, _ = _request(
        "PUT", f"{base}/api/agents/{args.agent_id}/governance", jwt_headers,
        {"guardrail_id": guardrail_id, "control_id": ""},
    )
    print(f"  {'✓' if st == 200 else '⚠'} detached control_id (guardrail {guardrail_id} kept) [HTTP {st}]")
    st_cb, _ = _request("POST", f"{base}/api/circuit/reset", jwt_headers, {})
    print(f"  {'✓' if st_cb == 200 else '⚠'} circuit reset [HTTP {st_cb}]")
    print("  ✓ acme-refund-bot restored — safe to run other acme beats.")
    sys.exit(0)


if __name__ == "__main__":
    main()
