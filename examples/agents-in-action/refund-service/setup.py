#!/usr/bin/env python3
"""refund-service / setup.py — one-shot bootstrap for the demo.

Registers a single SANDBOX agent (`refund-bot`) under `acme`, creates the
`initiate_refund` policy (cents-aligned tiers), attaches the policy to the
agent, and writes the minted `ok_sand_…` key to `.env` for the FastAPI
service to pick up.

Run once, before booting the service:

    python setup.py --customer-id acme --email admin@acme.com --password demopass12

Idempotent-ish: a duplicate agent id returns the proxy's "already exists"
(409/200) and we continue; the .env is re-written either way.

NOTE on the request body shape:
- /api/agents/register expects `{id, name, policy}` (NOT `agent_id` /
  `agent_name`). The earlier `refund-with-kyc/setup.py` had the names wrong
  and 400'd; this script gets them right from day one.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx


HERE = Path(__file__).parent
ENV_FILE = HERE / ".env"


def _login(base: str, email: str, password: str) -> str:
    r = httpx.post(
        f"{base}/api/auth/login",
        json={"email": email, "password": password},
        timeout=10.0,
    )
    if r.status_code != 200:
        sys.exit(
            f"✗ login failed ({r.status_code}): {r.text}\n"
            "  Register acme + admin@acme.com first (browser → /register).\n"
            "  Activate it (make demo-activate)."
        )
    token = r.json().get("token") or r.json().get("access_token")
    if not token:
        sys.exit(f"✗ login response had no token: {r.text}")
    return token


def _create_policy(base: str, token: str, policy: dict, workspace_kind: str) -> str:
    """POST /api/policies. Returns the policy id on success.

    The handler force-sets customer_id from the JWT and force-sets workspace_id
    from the X-Workspace-Kind header — the body's customer/workspace fields are
    overwritten (cross-tenant defense-in-depth, fix #20)."""
    r = httpx.post(
        f"{base}/api/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Workspace-Kind": workspace_kind,
        },
        json=policy,
        timeout=10.0,
    )
    if r.status_code == 201:
        return policy["id"]
    if r.status_code == 409:
        # Already exists for THIS customer (idempotent re-run). Continue.
        print(f"  ℹ policy '{policy['id']}' already exists (idempotent re-run).")
        return policy["id"]
    sys.exit(f"✗ policy create failed ({r.status_code}): {r.text}")


def _register_agent(
    base: str,
    token: str,
    agent_id: str,
    name: str,
    workspace_kind: str,
) -> str:
    """POST /api/agents/register WITHOUT a policy. Returns the ok_sand_… key."""
    r = httpx.post(
        f"{base}/api/agents/register",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Workspace-Kind": workspace_kind,
        },
        json={"id": agent_id, "name": name},
        timeout=10.0,
    )
    if r.status_code in (200, 201):
        body = r.json()
        api_key = body.get("api_key") or body.get("key")
        if not api_key:
            sys.exit(f"✗ register {agent_id}: no api_key in response: {body}")
        if not api_key.startswith("ok_sand_"):
            print(
                f"  ⚠ minted key has prefix {api_key.split('_', 2)[:2]} — "
                f"expected 'ok_sand_' on a sandbox workspace; carrying on.",
                file=sys.stderr,
            )
        return api_key
    sys.exit(f"✗ register {agent_id} failed ({r.status_code}): {r.text}")


def _attach_policy(base: str, token: str, agent_id: str, policy_id: str) -> None:
    r = httpx.post(
        f"{base}/api/agents/{agent_id}/policies",
        headers={"Authorization": f"Bearer {token}"},
        json={"policy_ids": [policy_id]},
        timeout=10.0,
    )
    if r.status_code != 200:
        sys.exit(f"✗ attach policy '{policy_id}' to '{agent_id}' failed ({r.status_code}): {r.text}")


def _write_env(api_key: str, agent_id: str, base_url: str) -> None:
    """Write/refresh .env so app.py can pick up the key without env-fiddle.

    We preserve any existing ANTHROPIC_API_KEY line; everything else gets
    overwritten. .env is in .gitignore — never commit it."""
    existing_anthropic = ""
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            if line.startswith("ANTHROPIC_API_KEY="):
                existing_anthropic = line + "\n"
                break

    ENV_FILE.write_text(
        (existing_anthropic or "# Add your Anthropic key for the Pydantic AI agent:\n# ANTHROPIC_API_KEY=sk-ant-...\n")
        + f"\nKERNEL_PROXY_URL={base_url}\n"
        + f"KERNEL_API_KEY={api_key}\n"
        + f"KERNEL_AGENT_ID={agent_id}\n",
        encoding="utf-8",
    )
    print(f"  ✓ wrote {ENV_FILE.relative_to(HERE.parent)} (KERNEL_API_KEY + KERNEL_AGENT_ID set)")


# ---------------------------------------------------------------------------
# Policy: initiate_refund tiers (in CENTS to match the existing demo discipline).
# This mirrors the cent-aligned shape used by examples/personas/fintech-refund-bot/
# policies/payment.json so the audit narration stays consistent across demos.
# ---------------------------------------------------------------------------


def _build_policy(policy_id: str) -> dict[str, Any]:
    return {
        "id": policy_id,
        "name": "Refund Bot — initiate_refund (sandbox demo)",
        "rules": [
            # ≤ £5,000 → auto-allow
            {
                "action": "initiate_refund",
                "condition": "input.params.amount <= 500000",
                "verdict": "ALLOW",
            },
            # > £5,000 → require human
            {
                "action": "initiate_refund",
                "condition": "input.params.amount > 500000",
                "verdict": "REQUIRE_HUMAN",
            },
        ],
        # encryption_enabled stays False (sandbox demo, no envelope payload)
        "encryption_enabled": False,
        "regulatory_refs": [
            "fca:consumer-duty:6.2",
            "eu-ai-act:art-14",
        ],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Bootstrap the refund-service sandbox demo.")
    ap.add_argument("--base-url", default=os.environ.get("KERNEL_PROXY_URL", "http://localhost:8080"))
    ap.add_argument("--customer-id", default="acme")
    ap.add_argument("--email", default="admin@acme.com")
    ap.add_argument("--password", default="demopass12")
    ap.add_argument("--agent-id", default="refund-bot")
    ap.add_argument("--agent-name", default="Refund Bot")
    ap.add_argument("--policy-id", default=None,
                    help="Defaults to <customer>-refund-bot-policy.")
    args = ap.parse_args()

    base = args.base_url.rstrip("/")
    policy_id = args.policy_id or f"{args.customer_id}-refund-bot-policy"
    workspace_kind = "sandbox"

    print(f"▶ refund-service setup against {base}  ·  customer={args.customer_id}  ·  workspace={workspace_kind}")
    print()

    print("  1/4  login as admin…")
    token = _login(base, args.email, args.password)
    print(f"       ✓ admin@{args.customer_id} authenticated")

    print(f"  2/4  create policy '{policy_id}' (initiate_refund tiers in cents)…")
    policy = _build_policy(policy_id)
    _create_policy(base, token, policy, workspace_kind)
    print(f"       ✓ policy {policy_id} live (regulatory anchors: {', '.join(policy['regulatory_refs'])})")

    print(f"  3/4  register sandbox agent '{args.agent_id}'…")
    api_key = _register_agent(base, token, args.agent_id, args.agent_name, workspace_kind)
    print(f"       ✓ agent '{args.agent_id}' minted: {api_key[:24]}…")

    print(f"  4/4  attach policy '{policy_id}' to '{args.agent_id}'…")
    _attach_policy(base, token, args.agent_id, policy_id)
    print(f"       ✓ attached")

    _write_env(api_key, args.agent_id, base)

    print()
    print(f"  Next: cd refund-service && uvicorn app:app --reload --port 8090")
    print(f"        then POST http://localhost:8090/refund-request {{message: …}}")


if __name__ == "__main__":
    main()
