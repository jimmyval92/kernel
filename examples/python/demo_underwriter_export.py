"""Sprint 04 Priority 2 demo — `?format=underwriter` audit export.

Fires a `GET /api/audit/export?format=underwriter` against the proxy with
admin credentials and pretty-prints the response. Designed to be runnable
the moment BE ships the endpoint Thu — until then it errors gracefully with
a clear "ships Thu 2026-06-11" message.

**Usage** (after BE merge Thu 2026-06-11):

    KERNEL_ADMIN_JWT="$(cat tmp/admin-jwt.txt)" \\
    python3 examples/python/demo_underwriter_export.py \\
        --customer acme-fintech \\
        --since 2026-06-01 \\
        --until 2026-06-08

**What this proves** (talking points for Hugo + screencast captions):

- The underwriter format foregrounds failure-to-escalate evidence — REQUIRE_HUMAN
  decisions that timed out vs resolved are distinguishable.
- Parameter attribution per audit row — what was approved vs what was actually
  configured (couples with Priority 3 Execution Confirmation API on Fri).
- Cryptographically chained: every row carries chain_seq + entry_signature so an
  underwriter can verify offline against the public key at
  /.well-known/kernel-audit-signing-key.pem.

**Stdlib-only by design** (per lessons.md #41 — demo scripts run from a fresh
git clone with no pip install).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request


SHIP_DATE = "Thu 2026-06-11"
ENDPOINT_PATH = "/api/audit/export"


def main() -> int:
    p = argparse.ArgumentParser(
        description="Sprint 04 Priority 2 — underwriter audit export demo"
    )
    p.add_argument(
        "--proxy-url",
        default=os.environ.get("KERNEL_PROXY_URL", "http://localhost:8080"),
        help="Proxy base URL (env KERNEL_PROXY_URL).",
    )
    p.add_argument(
        "--customer",
        default=os.environ.get("KERNEL_CUSTOMER", "acme"),
        help="Customer id to export for (admin endpoint).",
    )
    p.add_argument(
        "--since",
        required=True,
        help="Start date inclusive, YYYY-MM-DD.",
    )
    p.add_argument(
        "--until",
        required=True,
        help="End date inclusive, YYYY-MM-DD.",
    )
    p.add_argument(
        "--workspace",
        default="prod",
        choices=("prod", "sandbox"),
        help="Workspace to export (default prod).",
    )
    p.add_argument(
        "--output",
        default="",
        help="Optional path to write JSON (default: stdout pretty-printed).",
    )
    args = p.parse_args()

    admin_jwt = os.environ.get("KERNEL_ADMIN_JWT")
    if not admin_jwt:
        sys.stderr.write(
            "✗ KERNEL_ADMIN_JWT not set. Get one by logging in to the dashboard\n"
            "  as an admin and copying the JWT from localStorage / cookies, or\n"
            "  invoke /api/auth/login and capture the response.\n"
        )
        return 1

    url = (
        f"{args.proxy_url.rstrip('/')}{ENDPOINT_PATH}"
        f"?format=underwriter"
        f"&customer_id={args.customer}"
        f"&since={args.since}"
        f"&until={args.until}"
    )

    req = urllib.request.Request(url, method="GET")
    req.add_header("Authorization", f"Bearer {admin_jwt}")
    req.add_header("X-Workspace-Kind", args.workspace)
    req.add_header("Accept", "application/json")

    print(f"▶ GET {url}")
    print(f"  Workspace: {args.workspace}")
    print(f"  Customer:  {args.customer}")
    print(f"  Range:     {args.since} → {args.until}")
    print()

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8")
            status = resp.status
    except urllib.error.HTTPError as e:
        status = e.code
        body = e.read().decode("utf-8", errors="replace") if e.fp else ""
        if status == 400 and "format" in body.lower():
            # BE hasn't shipped the underwriter format yet — graceful message.
            print(f"✗ proxy returned 400: {body}")
            print()
            print(f"  This is expected if BE hasn't shipped Priority 2 yet ({SHIP_DATE}).")
            print(f"  The underwriter format spec lands Wed 2026-06-10; BE implements Thu.")
            print(f"  Re-run after BE merges the ?format=underwriter projection.")
            return 0  # graceful — not a real failure of THIS script
        if status == 404:
            print(f"✗ endpoint not found at {ENDPOINT_PATH}.")
            print(f"  Either the proxy isn't running OR the audit-export endpoint")
            print(f"  has moved. Confirm with: curl -I {args.proxy_url}/")
            return 1
        if status in (401, 403):
            print(f"✗ HTTP {status} — admin auth failed.")
            print(f"  KERNEL_ADMIN_JWT may be expired or for a non-admin user.")
            print(f"  KERNEL_ADMIN_EMAILS allowlist on the proxy controls who can hit")
            print(f"  this endpoint; confirm your email is in it.")
            return 1
        print(f"✗ HTTP {status}: {body}")
        return 1
    except urllib.error.URLError as e:
        print(f"✗ proxy unreachable at {args.proxy_url}: {e.reason}")
        print(f"  Start the proxy: cd ~/go/src/github.com/onkerneldev/kernel && make run")
        return 1

    print(f"✓ HTTP {status}")
    print()

    # Try to pretty-print as JSON; fall back to raw if not.
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        # NDJSON case: one JSON object per line.
        lines = [ln for ln in body.splitlines() if ln.strip()]
        try:
            parsed = [json.loads(ln) for ln in lines]
            print(f"  Format: NDJSON ({len(parsed)} rows)")
        except json.JSONDecodeError:
            print("  Format: raw text (not JSON-parseable)")
            print(body[:2000])
            return 0

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(parsed, f, indent=2)
        print(f"  Written to: {args.output}")
        print(f"  Rows: {len(parsed) if isinstance(parsed, list) else 1}")
    else:
        print(json.dumps(parsed, indent=2, default=str)[:4000])
        if isinstance(parsed, list) and len(parsed) > 0:
            print()
            print(f"  Showing first ~4KB of {len(parsed)} total rows.")
            print(f"  Use --output to write the full JSON.")

    print()
    print("─── Demo talking points (sales-side narration) ────────────")
    print("  • Failure-to-escalate evidence: filter for `verdict=REQUIRE_HUMAN`")
    print("    and inspect `escalation_state` — resolved vs expired vs pending.")
    print("    Underwriters want this distinction explicitly.")
    print("  • Parameter attribution: each row carries `params` (what was")
    print("    requested) + (when Priority 3 lands Fri) `executed_params` from")
    print("    the linked confirmation row.")
    print("  • Offline verification: each row carries `chain_seq` +")
    print("    `entry_signature` so the underwriter can re-verify the chain")
    print("    against the customer's public key from")
    print("    /.well-known/kernel-audit-signing-key.pem without trusting us.")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
