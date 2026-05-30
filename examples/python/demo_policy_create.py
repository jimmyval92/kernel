"""
demo_policy_create.py — create a standalone policy via POST /api/policies.

USAGE
-----

    python3 demo_policy_create.py --policy-file <path> \
        [--policy-id <override>] [--workspace-kind sandbox|prod]

Reads the JSON file, logs in as the admin (defaults to admin@acme.com /
demopass12 — override via --email / --password or KERNEL_ADMIN_EMAIL /
KERNEL_ADMIN_PASSWORD), and POSTs to /api/policies with the right
X-Workspace-Kind header.

The endpoint force-sets customer + workspace_id from JWT claims + the header
(hardened in slice-3-prep), so the policy lands scoped correctly regardless of
what the file says about customer_id.

Re-running with the same policy id under the SAME customer is fine (overwrites
the existing row). Re-running with the same id under a DIFFERENT customer
returns HTTP 409 (SavePolicy's cross-tenant WHERE guard from fix #20) — this
script surfaces that as a clear error, not a generic 500.

EXIT CODES
----------

    0 — policy created (HTTP 201)
    1 — HTTP error (proxy unreachable / 4xx / 5xx, including 409)
    2 — invalid arguments / missing file / bad JSON
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    # Same defensive sanitisation as the other demo scripts: stdlib urllib
    # enforces latin-1 on headers strictly. Replace anything outside that range
    # with '?' so a stray em-dash or accent in an env-supplied value can't crash
    # the request. Bodies stay UTF-8.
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
        description="Create a standalone Kernel policy.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="See file docstring for full usage.",
    )
    parser.add_argument("--policy-file", type=Path, required=True,
                        help="Path to a policy JSON file (e.g. examples/personas/fintech-refund-bot/policies/refund.json).")
    parser.add_argument("--policy-id", default=None,
                        help="Override the 'id' from the file (default: use file's id, fallback to filename stem).")
    parser.add_argument("--workspace-kind", choices=("sandbox", "prod"), default="sandbox",
                        help="Workspace the policy lives in. Default: sandbox (matches demo-makefile-v2 spec).")
    parser.add_argument("--base-url", default=os.environ.get("KERNEL_BASE_URL", "http://localhost:8080"),
                        help="Proxy URL. Default: $KERNEL_BASE_URL or http://localhost:8080.")
    parser.add_argument("--email", default=os.environ.get("KERNEL_ADMIN_EMAIL", "admin@acme.com"),
                        help="Admin user email. Default: $KERNEL_ADMIN_EMAIL or admin@acme.com.")
    parser.add_argument("--password", default=os.environ.get("KERNEL_ADMIN_PASSWORD", "demopass12"),
                        help="Admin password. Default: $KERNEL_ADMIN_PASSWORD or demopass12.")
    args = parser.parse_args()

    # Read + parse the policy file.
    if not args.policy_file.exists():
        sys.exit(f"✗ policy file not found: {args.policy_file}")
    try:
        policy = json.loads(args.policy_file.read_text())
    except json.JSONDecodeError as e:
        sys.exit(f"✗ policy file is not valid JSON ({args.policy_file}): {e}")

    # Determine id. Order: --policy-id override → file's "id" → file stem.
    policy_id = args.policy_id or policy.get("id") or args.policy_file.stem
    policy["id"] = policy_id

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

    # 2. POST /api/policies with X-Workspace-Kind. The server force-sets
    # customer + workspace_id from claims + header (hardened endpoint).
    print(f"POST {base}/api/policies")
    print(f"  auth:             Bearer (logged in as {args.email})")
    print(f"  X-Workspace-Kind: {args.workspace_kind}")
    print(f"  body.id:          {policy_id}")
    print(f"  body.rules:       {len(policy.get('rules', []))} rule(s)")
    print(f"  source:           {args.policy_file}")
    print()

    status, body = _post_json(
        f"{base}/api/policies",
        policy,
        {"Authorization": f"Bearer {token}", "X-Workspace-Kind": args.workspace_kind},
    )

    if status == 201:
        print(f"✓ policy '{policy_id}' created in {args.workspace_kind} workspace.")
        print(f"  Next: 'make demo-attach-policy AGENT=<id> POLICY={policy_id}'")
        sys.exit(0)
    if status == 409:
        print(f"✗ policy id '{policy_id}' already exists under a DIFFERENT customer.")
        print("  This is the cross-tenant defense-in-depth from fix #20 — pick a different id.")
        sys.exit(1)
    print(f"✗ create failed (HTTP {status}): {body}")
    sys.exit(1)


if __name__ == "__main__":
    main()
