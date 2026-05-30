"""
demo_policy_attach.py — attach one or more existing policies to an existing agent.

USAGE
-----

    python3 demo_policy_attach.py --agent-id <id> --policy-ids <id1>[,<id2>,...]

Logs in as the admin (defaults to admin@acme.com / demopass12 — override via
--email / --password or KERNEL_ADMIN_EMAIL / KERNEL_ADMIN_PASSWORD), then POSTs
to /api/agents/<agent-id>/policies with {"policy_ids":[...]}.

The server's HandleAttachPolicy verifies agent ownership via JWT claims (fix #20
family); attempting to attach to another customer's agent returns 404 (the
ownership check, no existence leak).

When MULTIPLE policies are attached, they're merged at evaluation time via the
engine's precedence: REQUIRE_HUMAN > DENY > ALLOW > default_deny. Use this to
demo the precedence beat (refund + email + data policies disagreeing on a wire).

EXIT CODES
----------

    0 — attachment(s) saved (HTTP 200)
    1 — HTTP error (proxy unreachable / 4xx / 5xx)
    2 — invalid arguments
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


def _post_json(url: str, body: dict, headers: dict[str, str], timeout: float = 10.0) -> tuple[int, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=_sanitize_headers({**headers, "Content-Type": "application/json"}),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, {"raw": raw}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8") if e.fp else ""
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"raw": raw}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Attach one or more policies to a Kernel agent.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="See file docstring for full usage.",
    )
    parser.add_argument("--agent-id", required=True,
                        help="Existing agent id (must belong to the authenticated customer).")
    parser.add_argument("--policy-ids", required=True,
                        help="Comma-separated policy ids to attach (e.g. 'refund' or 'refund,email,data').")
    parser.add_argument("--base-url", default=os.environ.get("KERNEL_BASE_URL", "http://localhost:8080"))
    parser.add_argument("--email", default=os.environ.get("KERNEL_ADMIN_EMAIL", "admin@acme.com"))
    parser.add_argument("--password", default=os.environ.get("KERNEL_ADMIN_PASSWORD", "demopass12"))
    args = parser.parse_args()

    policy_ids = [p.strip() for p in args.policy_ids.split(",") if p.strip()]
    if not policy_ids:
        sys.exit("✗ --policy-ids must be a non-empty comma-separated list.")

    base = args.base_url.rstrip("/")

    # 1. Log in → JWT.
    login_status, login_body = _post_json(
        f"{base}/api/auth/login",
        {"email": args.email, "password": args.password},
        {},
    )
    if login_status != 200:
        sys.exit(f"✗ login failed ({login_status}) for {args.email}: {login_body}")
    token = login_body.get("token", "") if isinstance(login_body, dict) else ""
    if not token:
        sys.exit("✗ login succeeded but no token in response.")

    # 2. POST attachment(s).
    print(f"POST {base}/api/agents/{args.agent_id}/policies")
    print(f"  auth:        Bearer (logged in as {args.email})")
    print(f"  policy_ids:  {policy_ids}  ({len(policy_ids)} attachment{'s' if len(policy_ids) != 1 else ''})")
    print()

    status, body = _post_json(
        f"{base}/api/agents/{args.agent_id}/policies",
        {"policy_ids": policy_ids},
        {"Authorization": f"Bearer {token}"},
    )

    if status == 200:
        if len(policy_ids) == 1:
            print(f"✓ policy '{policy_ids[0]}' attached to '{args.agent_id}'.")
            print(f"  Next: fire an action against '{args.agent_id}' (e.g. 'make demo-test-1').")
        else:
            print(f"✓ {len(policy_ids)} policies attached to '{args.agent_id}'.")
            print("  These merge at evaluation time:")
            print("    REQUIRE_HUMAN > DENY > ALLOW > default_deny")
            print(f"  Fire a wire (e.g. 'make demo-test-hitl') against '{args.agent_id}' to see the merge.")
        sys.exit(0)
    if status == 404:
        print(f"✗ agent '{args.agent_id}' not found (or not owned by you).")
        sys.exit(1)
    print(f"✗ attach failed (HTTP {status}): {body}")
    sys.exit(1)


if __name__ == "__main__":
    main()
