"""
demo_approve.py — resolve the most recent pending approval for the demo customer.

Behind `make demo-approve-last` and `make demo-reject-last`. Three HTTP
calls in one script so the operator doesn't have to juggle JWTs:

    1. POST /api/auth/login    → JWT for admin@acme.com
    2. GET  /api/approvals     → list of pending rows for this customer
    3. POST /api/approvals/decision → approve or reject the most recent one

Both branches (approve / reject) hit the same endpoint with different
`approved` and `reason` fields. The proxy then fires the audit row, mints
the one-shot execution token (on approve), and any wired Slack webhook
gets the resolved status.

USAGE
-----

    python3 demo_approve.py                          # approve, default reason
    python3 demo_approve.py --decision reject        # reject with default reason
    python3 demo_approve.py --decision reject --reason "Suspicious memo field"

EXIT CODES
----------

    0 — approval resolved successfully
    1 — proxy unreachable / login failed / no pending approval / API error
    2 — invalid CLI arg

Customer + admin creds default to the demo bundle (admin@acme.com /
demopass12) so this script is a one-liner for the Makefile flow. Override
with --email / --password / --customer for non-demo use.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request


# Stdlib-only HTTP helpers — same rationale as onboard_agent.py (zero pip
# deps so `make demo-*` works on a fresh Mac with just python3). Header
# values get latin-1 sanitized because urllib enforces it strictly (httpx
# silently smooths this over) — a stray em-dash or smart-quote in a
# reason field crashes the request otherwise.
def _sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v.encode("ascii", errors="replace").decode("ascii") for k, v in headers.items()}


def _request(method: str, url: str, headers: dict[str, str], body: dict | None = None,
             timeout: float = 10.0) -> tuple[int, dict | list]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    merged = {**headers}
    if data is not None:
        merged.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=_sanitize_headers(merged), method=method)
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


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Approve/reject the most recent pending approval for a customer.",
    )
    parser.add_argument(
        "--decision",
        choices=("approve", "reject"),
        default="approve",
        help="approve (default) or reject.",
    )
    parser.add_argument(
        "--reason",
        default="",
        help="Free-text reason. Required for reject; ignored on approve.",
    )
    parser.add_argument(
        "--email",
        default="admin@acme.com",
        help="Admin user email (defaults to the demo customer's admin).",
    )
    parser.add_argument(
        "--password",
        default="demopass12",
        help="Admin password (defaults to the demo customer's admin).",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("KERNEL_BASE_URL", "http://localhost:8080"),
        help="Proxy URL.",
    )
    args = parser.parse_args()

    if args.decision == "reject" and not args.reason:
        # The proxy requires a non-empty reason on rejection — fill in a
        # demo-friendly default so the runbook flow can call this without
        # args and not crash.
        args.reason = "Demo reject — flagged for review by the runbook flow."

    base = args.base_url.rstrip("/")

    # 1. Log in → JWT
    try:
        status, login_body = _request(
            "POST",
            f"{base}/api/auth/login",
            headers={},
            body={"email": args.email, "password": args.password},
        )
    except urllib.error.URLError as e:
        print(f"✗ proxy unreachable at {base}: {e.reason}")
        sys.exit(1)
    if status != 200:
        print(f"✗ login failed ({status}): {login_body}")
        sys.exit(1)
    token = login_body.get("token", "") if isinstance(login_body, dict) else ""
    if not token:
        print("✗ login succeeded but no token in response.")
        sys.exit(1)

    auth = {"Authorization": f"Bearer {token}"}

    # 2. List pending approvals for this customer
    status, pending = _request("GET", f"{base}/api/approvals", headers=auth)
    if status != 200:
        print(f"✗ list approvals failed ({status}): {pending}")
        sys.exit(1)
    if not isinstance(pending, list) or not pending:
        print("✗ no pending approvals for this customer.")
        print("  Did you run `make demo-test-hitl` first? That's what creates one.")
        sys.exit(1)

    # The list comes back oldest-first or newest-first depending on the
    # proxy's ListPending ordering — we just want the highest-IDed (or
    # latest-created) row. Sort defensively by created_at if present,
    # else just take the last element. Either way, "most recent pending"
    # is what the operator means.
    def sort_key(row: dict) -> str:
        return row.get("created_at", "") or row.get("id", "")

    pending_sorted = sorted(pending, key=sort_key)
    target = pending_sorted[-1]
    approval_id = target.get("id", "")
    if not approval_id:
        print(f"✗ pending approval has no id field: {target}")
        sys.exit(1)

    print(f"→ resolving approval {approval_id}")
    print(f"  agent:    {target.get('agent_id', '?')}")
    print(f"  action:   {target.get('action', '?')}")
    print(f"  decision: {args.decision}")
    if args.decision == "reject":
        print(f"  reason:   {args.reason}")
    print()

    # 3. POST the decision
    decision_body = {
        "id": approval_id,
        "approved": args.decision == "approve",
        "reason": args.reason if args.decision == "reject" else "",
    }
    status, decision_resp = _request(
        "POST",
        f"{base}/api/approvals/decision",
        headers=auth,
        body=decision_body,
    )
    if status != 200:
        print(f"✗ decision failed ({status}): {decision_resp}")
        sys.exit(1)

    print(f"✓ approval {approval_id} resolved as '{args.decision}'.")
    if args.decision == "approve":
        # On approve the proxy mints a one-shot token. The agent code would
        # normally consume it via /v1/execute; for the demo we just narrate
        # that the token was created — the dashboard's audit log will show
        # both the approval and any subsequent execution.
        print("  A one-shot execution token was minted. The agent can now")
        print("  consume it via /v1/execute to complete the action.")
        print("  Check the audit log in /dashboard to see the approval row.")
    else:
        print("  The pending action is now finalised as REJECTED. The agent")
        print("  cannot retry without a fresh /v1/agent-action call.")


if __name__ == "__main__":
    main()
