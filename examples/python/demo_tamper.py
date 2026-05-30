"""
demo_tamper.py — the CISO beat: corrupt one audit row, prove the chain catches
it, then revert and re-verify clean. Idempotent.

USAGE
-----

    python3 demo_tamper.py [--customer <id>] [--database-url <url>]

Picks the most recent audit row for the customer (defaults to acme), snapshots
its result_json, UPDATEs it to a tampered value via psql, runs the existing
verify-chain script (`scripts/verify_chain.go`) — expects non-zero with
TAMPER DETECTED — then REVERTS the row and re-verifies clean. The revert is
guaranteed by a `try / finally`: even if verify-chain itself crashes or the
script is Ctrl-C'd, the row is restored.

Stdlib only — uses subprocess for psql + go run. No third-party deps.

EXIT CODES
----------

    0 — tamper detected then revert restored chain (the happy path: both
        verify-chain invocations behaved as expected)
    1 — something went sideways (chain didn't catch the tamper, or didn't
        clear after revert, or psql/go run failed)
    2 — invalid arguments / no audit rows for the customer

CTO NARRATION (what this beat proves)
-------------------------------------
The audit log is per-customer Ed25519-signed + SHA-256 chained. Any UPDATE,
DELETE, or INSERT after the fact is detected on the next verify pass. Even a
DB superuser can't quietly rewrite history. Tamper-evidence is the CISO's
single biggest differentiator from "we have logs".
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


def _psql(db_url: str, sql: str, capture: bool = True) -> str:
    """Run a single SQL statement via psql. Returns stdout (stripped) when
    capture=True; returns empty string when capture=False. Raises
    CalledProcessError on non-zero exit."""
    args = ["psql", db_url, "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", sql]
    result = subprocess.run(args, check=True, text=True, capture_output=capture)
    return result.stdout.strip() if capture and result.stdout is not None else ""


def main() -> None:
    parser = argparse.ArgumentParser(description="Tamper-detect demo: corrupt + verify + revert.")
    parser.add_argument("--customer", default=os.environ.get("DEMO_CUSTOMER", "acme"),
                        help="Customer slug (default: $DEMO_CUSTOMER or 'acme').")
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL",
                        "postgres://postgres:postgres@127.0.0.1:5432/onkernel_db?sslmode=disable"),
                        help="Postgres connection string. Default: $DATABASE_URL.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent.parent,
                        help="Repo root containing scripts/verify_chain.go.")
    args = parser.parse_args()

    # 1. Find the latest audit row for the customer (highest chain_seq).
    print(f"▶ STEP 1 — snapshot the latest audit row for '{args.customer}'…")
    row_id = _psql(args.database_url,
                   f"SELECT id FROM audit_events WHERE customer_id='{args.customer}' "
                   f"ORDER BY chain_seq DESC LIMIT 1;")
    if not row_id:
        print(f"✗ no audit rows for customer '{args.customer}'. Fire an action first "
              "(e.g. 'make demo-accept-1') and re-run this beat.", file=sys.stderr)
        sys.exit(2)
    chain_seq = _psql(args.database_url,
                      f"SELECT chain_seq FROM audit_events WHERE id='{row_id}';")
    orig_result = _psql(args.database_url,
                        f"SELECT result_json::text FROM audit_events WHERE id='{row_id}';")
    print(f"  row id:     {row_id}")
    print(f"  chain_seq:  {chain_seq}")
    print(f"  result_json (orig): {orig_result[:80]}{'…' if len(orig_result) > 80 else ''}")
    print()

    # 2. Corrupt the row. Wrap in try/finally so the revert ALWAYS runs.
    tampered = '"TAMPERED-BY-DEMO"'
    try:
        print(f"▶ STEP 2 — UPDATE audit_events SET result_json={tampered} (chain_seq={chain_seq})…")
        _psql(args.database_url,
              f"UPDATE audit_events SET result_json='{tampered}'::jsonb WHERE id='{row_id}';",
              capture=False)
        print("  ✓ row corrupted.\n")

        # 3. Run verify-chain — expect non-zero (TAMPER DETECTED at this chain_seq).
        print("▶ STEP 3 — verify-chain — expect TAMPER DETECTED…")
        env = {**os.environ, "DATABASE_URL": args.database_url}
        result = subprocess.run(
            ["go", "run", "scripts/verify_chain.go", "-customer", args.customer],
            cwd=args.repo_root, env=env, text=True, capture_output=True,
        )
        # Print verify-chain's own output so the operator sees the message.
        if result.stdout: print(result.stdout.rstrip())
        if result.stderr: print(result.stderr.rstrip(), file=sys.stderr)
        if result.returncode == 0:
            print(f"✗ verify-chain returned 0 on a tampered row — chain integrity check FAILED.")
            sys.exit(1)
        print(f"  ✓ verify-chain exited {result.returncode} as expected (tamper caught).\n")

    finally:
        # 4. Revert — guaranteed even on Ctrl-C / verify-chain crash.
        print("▶ STEP 4 — reverting (restoring the original result_json)…")
        # psql parameterised statements aren't ergonomic via -c; pass the SQL
        # via stdin so JSON quotes/backslashes survive the round trip cleanly.
        revert_sql = (
            f"UPDATE audit_events SET result_json = $tamper${orig_result}$tamper$::jsonb "
            f"WHERE id='{row_id}';"
        )
        subprocess.run(["psql", args.database_url, "-v", "ON_ERROR_STOP=1", "-c", revert_sql],
                       check=True, text=True, capture_output=True)
        print("  ✓ row restored.\n")

    # 5. Re-verify — expect clean.
    print("▶ STEP 5 — verify-chain — expect intact…")
    env = {**os.environ, "DATABASE_URL": args.database_url}
    result = subprocess.run(
        ["go", "run", "scripts/verify_chain.go", "-customer", args.customer],
        cwd=args.repo_root, env=env, text=True, capture_output=True,
    )
    if result.stdout: print(result.stdout.rstrip())
    if result.stderr: print(result.stderr.rstrip(), file=sys.stderr)
    if result.returncode != 0:
        print(f"✗ verify-chain returned {result.returncode} AFTER revert — the chain is still "
              "broken. This is a real bug; investigate the row manually.", file=sys.stderr)
        sys.exit(1)

    print()
    print("✓ tamper-detect beat complete: chain CAUGHT the corruption + RECOVERED on revert.")
    print("  Any UPDATE/DELETE/INSERT after the fact is signature-mismatched on the next pass.")
    print("  Even a DB superuser can't quietly rewrite history.")
    sys.exit(0)


if __name__ == "__main__":
    main()
