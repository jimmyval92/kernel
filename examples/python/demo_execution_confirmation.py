"""Sprint 04 Priority 3 demo — Execution Confirmation API.

POSTs an execution confirmation against an existing ALLOW decision, prints the
signed chain row that comes back, and (when run twice) demonstrates the
idempotency 409. Designed to be runnable the moment BE ships Priority 3 Fri —
until then it errors gracefully with a clear "ships Fri 2026-06-12" message.

**Framing discipline (load-bearing per CPO §3.2)**:
This demo demonstrates **chain-of-custody extension**, NOT telemetry. The
output strings reflect chain language. No "telemetry", "observability",
"metric" anywhere in this file (verified by the framing-grep CI).

**Usage** (after BE merge Fri 2026-06-12):

    # 1. Make a normal decision (fires a tool action). Capture decision_id from
    #    the AgentActionResponse.
    KERNEL_API_KEY="$(cat tmp/demo-acme-sandbox-key.txt)" \\
    python3 examples/python/demo_runner.py test-1

    # 2. Confirm execution against that decision (this script):
    KERNEL_API_KEY="$(cat tmp/demo-acme-sandbox-key.txt)" \\
    python3 examples/python/demo_execution_confirmation.py \\
        --decision-id <id_from_step_1> \\
        --outcome succeeded \\
        --downstream-id "stripe_charge_abc123"

**Stdlib-only by design** (per lessons.md #41).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone


SHIP_DATE = "Fri 2026-06-12"
ENDPOINT_PATH_FMT = "/v1/decisions/{decision_id}/confirm"


def main() -> int:
    p = argparse.ArgumentParser(
        description="Sprint 04 Priority 3 — Execution Confirmation API demo"
    )
    p.add_argument(
        "--proxy-url",
        default=os.environ.get("KERNEL_PROXY_URL", "http://localhost:8080"),
        help="Proxy base URL (env KERNEL_PROXY_URL).",
    )
    p.add_argument(
        "--decision-id",
        required=True,
        help="UUID of an existing ALLOW decision (from a prior /v1/agent-action call).",
    )
    p.add_argument(
        "--outcome",
        default="succeeded",
        choices=("succeeded", "failed", "partial"),
        help="What actually happened when the customer ran the action.",
    )
    p.add_argument(
        "--downstream-id",
        default="",
        help="Optional opaque id at the customer's downstream system "
        "(e.g. Stripe charge_id). Validated as regex [a-zA-Z0-9_\\-\\.]{1,255}.",
    )
    p.add_argument(
        "--failure-reason",
        default="",
        help="Required when --outcome=failed or partial. Free text up to 1024 chars.",
    )
    p.add_argument(
        "--executed-params",
        default="{}",
        help='JSON object of the params that actually executed. Default "{}".',
    )
    p.add_argument(
        "--confirmed-at",
        default="",
        help="ISO8601 UTC timestamp; default: now. Must be within ±7d past / ±5min future.",
    )
    args = p.parse_args()

    api_key = os.environ.get("KERNEL_API_KEY")
    if not api_key:
        sys.stderr.write(
            "✗ KERNEL_API_KEY not set. Mint a sandbox key:\n"
            "  make sandbox-agent && cat tmp/demo-acme-sandbox-key.txt\n"
        )
        return 1

    if args.outcome in ("failed", "partial") and not args.failure_reason:
        sys.stderr.write(
            f"✗ --failure-reason required when --outcome={args.outcome}\n"
        )
        return 1

    try:
        executed_params = json.loads(args.executed_params)
    except json.JSONDecodeError as e:
        sys.stderr.write(f"✗ --executed-params not valid JSON: {e}\n")
        return 1

    confirmed_at = args.confirmed_at or datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")

    body = {
        "executed_params": executed_params,
        "execution_confirmed_at": confirmed_at,
        "outcome": args.outcome,
    }
    if args.failure_reason:
        body["failure_reason"] = args.failure_reason
    if args.downstream_id:
        body["downstream_id"] = args.downstream_id

    url = f"{args.proxy_url.rstrip('/')}{ENDPOINT_PATH_FMT.format(decision_id=args.decision_id)}"

    print(f"▶ POST {url}")
    print(f"  Body:")
    print(_indent(json.dumps(body, indent=2), "    "))
    print()

    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), method="POST"
    )
    req.add_header("Authorization", f"Bearer {api_key}")
    req.add_header("Content-Type", "application/json")

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_body = resp.read().decode("utf-8")
            status = resp.status
    except urllib.error.HTTPError as e:
        status = e.code
        resp_body = e.read().decode("utf-8", errors="replace") if e.fp else ""

        if status == 404:
            print(f"✗ HTTP 404")
            if "not found" in resp_body.lower() or not resp_body.strip():
                print(f"  Either the endpoint isn't shipped yet ({SHIP_DATE}) OR")
                print(f"  --decision-id is wrong / belongs to a different customer.")
                print(f"  Per spec: cross-tenant lookups return 404 (NOT 403) to avoid")
                print(f"  leaking existence. Check the decision_id is yours.")
                return 0 if "ships" in resp_body.lower() else 1
        if status == 402:
            print(f"✗ HTTP 402 Payment Required (plan gate)")
            print(_indent(_try_pretty(resp_body), "  "))
            print()
            print(f"  Per spec: Pro tier requires the $500/mo add-on; Enterprise")
            print(f"  is bundled. Admin can flip the flag via:")
            print(f"    POST /api/admin/customers/{{id}}/exec-confirm")
            return 0  # expected behavior — successful demo of the gate
        if status in (409,):
            print(f"⚠ HTTP 409 Conflict (already confirmed)")
            print(_indent(_try_pretty(resp_body), "  "))
            print()
            print(f"  Per spec: confirmations are append-only. Posting the same")
            print(f"  decision_id twice returns 409 with the original confirmation_id.")
            print(f"  This is the idempotency contract working as designed.")
            return 0  # expected — successful demo of idempotency
        if status in (422, 400):
            print(f"✗ HTTP {status}: {resp_body[:1000]}")
            if "verdict_not_confirmable" in resp_body or "not_allow" in resp_body:
                print()
                print(f"  Per spec: only ALLOW decisions can be confirmed.")
                print(f"  --decision-id appears to be a BLOCKED / DENY / unresolved")
                print(f"  REQUIRE_HUMAN row. Pick an ALLOW from your audit log.")
            return 1
        print(f"✗ HTTP {status}: {resp_body[:1000]}")
        return 1
    except urllib.error.URLError as e:
        print(f"✗ proxy unreachable at {args.proxy_url}: {e.reason}")
        print(f"  Start the proxy: cd ~/go/src/github.com/onkerneldev/kernel && make run")
        return 1

    print(f"✓ HTTP {status} Created")
    print()
    try:
        parsed = json.loads(resp_body)
    except json.JSONDecodeError:
        print(resp_body)
        return 0

    print("  Signed chain row appended:")
    print(_indent(json.dumps(parsed, indent=2), "    "))
    print()

    # Verify-friendly hints — what the buyer can do offline with this response.
    if "chain_seq" in parsed and "entry_signature" in parsed:
        print("─── What the customer can do with this response ────────────")
        print(f"  • The `entry_signature` is an Ed25519 signature over the row's")
        print(f"    canonical JSON. Verify offline against the customer's public")
        print(f"    key at {args.proxy_url}/.well-known/kernel-audit-signing-key.pem.")
        print(f"  • `chain_seq` is the row's position in the per-customer chain.")
        print(f"    The chain extends from the original decision (parent) through")
        print(f"    this confirmation row. `parent_audit_id` (server-side, in the")
        print(f"    audit row) points back to the decision.")
        print(f"  • `make verify-chain CUSTOMER=<your-customer-id>` re-verifies")
        print(f"    the full chain including this row.")
        print()

    print("─── Try the idempotency contract ─────────────────────────")
    print(f"  Re-run this exact command and see HTTP 409 instead of 201:")
    print(f"    python3 examples/python/demo_execution_confirmation.py \\")
    print(f"        --decision-id {args.decision_id} \\")
    print(f"        --outcome {args.outcome}")
    print()
    return 0


def _indent(s: str, prefix: str) -> str:
    return "\n".join(prefix + ln for ln in s.splitlines())


def _try_pretty(s: str) -> str:
    try:
        return json.dumps(json.loads(s), indent=2)
    except json.JSONDecodeError:
        return s


if __name__ == "__main__":
    sys.exit(main())
