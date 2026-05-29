"""
onboard_agent.py — programmatically register a new agent under a customer.

This is the script a real customer would run from their own infrastructure
when they want to provision a Kernel-governed agent. Day-2 ops: every new
service deployment, every new internal bot, every fine-tuned model rollout
spawns a new agent — and each one gets its own API key + its own policy
attachment so they can be governed independently.

The path:

    +-------------------------------+        +-----------------------------+
    | 1. Customer registers company |        | 2. You (admin) activate it  |
    |    via /register UI           |  --->  |    via /admin → Activate    |
    +-------------------------------+        +-----------------------------+
                                                          |
                                                          v
    +-------------------------------+        +-----------------------------+
    | 5. Agent code uses api_key    |        | 3. Customer logs into       |
    |    (see basic_openai_agent.py)|  <---  |    /dashboard               |
    +-------------------------------+        +-----------------------------+
                    ^                                     |
                    |                                     v
                    |               +-----------------------------------+
                    +-------------- | 4. Customer runs onboard_agent.py |
                                    |    once per agent they need       |
                                    +-----------------------------------+

This script is step 4. The output is an API key the customer pastes into
their app's secret store, and from then on the agent talks to Kernel using
the SDK exactly like the basic examples in this directory.

USAGE
-----

    # Default: one prod agent under your company, no policy attached yet.
    python onboard_agent.py \\
        --customer-id acme \\
        --agent-id refund-bot-prod \\
        --agent-name "Refund Bot (production)"

    # Sandbox agent (gets an ok_sand_ key, scoped to sandbox workspace).
    python onboard_agent.py \\
        --customer-id acme \\
        --agent-id refund-bot-staging \\
        --agent-name "Refund Bot (staging)" \\
        --workspace-kind sandbox

    # With a starter policy attached. The policy file is a JSON with the
    # AgentPolicy shape (rules, encryption_enabled, control_id, etc.). See
    # examples/policies/starter-refund-bot.json for a worked example.
    python onboard_agent.py \\
        --customer-id acme \\
        --agent-id refund-bot-prod \\
        --agent-name "Refund Bot (production)" \\
        --policy-file ./refund-bot-policy.json

OUTPUT
------

On success, prints the new agent's API key + a ready-to-paste Python snippet
+ a curl smoke-test command. The API key is bcrypt-only after this print —
save it somewhere safe immediately (the proxy can't recover it).

CAVEATS (read once)
-------------------

- **This endpoint now requires JWT auth** (hardened 2026-05-29, security fix
  #19). The proxy derives the customer from the authenticated token's claims
  and no longer trusts an `X-Customer-ID` header (that header-trust was a
  cross-tenant vuln: anyone who knew a slug could register agents under any
  account). This script logs in (`POST /api/auth/login`) with --email /
  --password to obtain a JWT, then sends it as `Authorization: Bearer` on the
  register call. The --customer-id arg now only labels output + must match the
  authenticated user's customer; the server ignores any X-Customer-ID header.

- **An agent without a policy can't take action.** The proxy's policy
  enforcement layer blocks `/v1/agent-action` calls from agents with zero
  attached policies (returns `403 status=blocked, reason="No policies
  attached to this agent."`). Either pass --policy-file here, or attach a
  policy later via the dashboard (Policies → Create → Attach to Agent) or
  via `POST /api/agents/<id>/policies`.

- **Customer must be active first.** A customer in `active=false` state
  (the self-serve default) can register agents at the DB level, but
  `/v1/agent-action` calls from those agents fail with `403`. Customers
  go active when you click Activate in /admin — that's the manual gate.

- **Plan limits apply.** Sandbox tier caps at 5 agents; Pro at higher.
  If you hit the cap, the response is `402 plan_limit_exceeded` with the
  current/cap counts and an upgrade URL.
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


# Stdlib-only HTTP helper — keeps this script `pip install`-free so the
# make demo-* flow works on a fresh Mac with just python3. urllib.request
# raises HTTPError on non-2xx (which httpx returns as a response object)
# so we catch + unify the shape. Header values get latin-1 sanitized
# because urllib enforces it strictly (httpx silently smooths this over) —
# a stray em-dash or smart-quote in any header crashes the request.
def _sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v.encode("ascii", errors="replace").decode("ascii") for k, v in headers.items()}


def _post_json(url: str, body: dict, headers: dict[str, str], timeout: float = 10.0) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=_sanitize_headers({**headers, "Content-Type": "application/json"}),
        method="POST",
    )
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
        description="Programmatically register a Kernel agent under a customer.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="See file docstring for the full onboarding flow.",
    )
    parser.add_argument(
        "--customer-id",
        required=True,
        help="Customer slug (e.g. 'acme'). Must already exist + be active.",
    )
    parser.add_argument(
        "--agent-id",
        required=True,
        help="Unique agent id. Becomes part of the API key prefix.",
    )
    parser.add_argument(
        "--agent-name",
        required=True,
        help="Human-readable agent name (shown in dashboard + audit rows).",
    )
    parser.add_argument(
        "--workspace-kind",
        choices=("sandbox", "prod"),
        default="prod",
        help="Sandbox agents get ok_sand_ keys + sandbox-scoped audit. "
        "Default: prod (ok_live_ key).",
    )
    parser.add_argument(
        "--description",
        default="",
        help="Free-form description shown in /agents.",
    )
    parser.add_argument(
        "--policy-file",
        type=Path,
        default=None,
        help="Optional JSON file with an AgentPolicy. If omitted, the agent "
        "starts with no policy and can't take action until one is attached.",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("KERNEL_BASE_URL", "http://localhost:8080"),
        help="Proxy URL. Default: $KERNEL_BASE_URL or http://localhost:8080.",
    )
    parser.add_argument(
        "--email",
        default=os.environ.get("KERNEL_ADMIN_EMAIL", "admin@acme.com"),
        help="Admin user email to log in as (the JWT's customer must match "
        "--customer-id). Default: $KERNEL_ADMIN_EMAIL or admin@acme.com.",
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("KERNEL_ADMIN_PASSWORD", "demopass12"),
        help="Admin password. Default: $KERNEL_ADMIN_PASSWORD or demopass12.",
    )
    parser.add_argument(
        "--output-file",
        type=Path,
        default=None,
        help="If set, write JUST the api_key (no newline, no formatting) to "
        "this file path. Used by Makefile demo-* targets to stash the key for "
        "subsequent test scripts to consume. The file gets 0600 perms.",
    )
    args = parser.parse_args()

    body: dict[str, Any] = {
        "id": args.agent_id,
        "name": args.agent_name,
    }
    if args.description:
        body["description"] = args.description
    if args.policy_file:
        if not args.policy_file.exists():
            sys.exit(f"--policy-file not found: {args.policy_file}")
        try:
            body["policy"] = json.loads(args.policy_file.read_text())
        except json.JSONDecodeError as e:
            sys.exit(f"--policy-file is not valid JSON: {e}")

    # Log in → JWT. /api/agents/register is JWT-gated (security fix #19): the
    # server derives the customer from the token's claims, not from a header.
    base = args.base_url.rstrip("/")
    login_status, login_body = _post_json(
        f"{base}/api/auth/login",
        {"email": args.email, "password": args.password},
        {},
    )
    if login_status != 200:
        sys.exit(
            f"✗ login failed ({login_status}) for {args.email}: {login_body}\n"
            "  Register the business + admin first (e.g. `make demo-register-business`), "
            "or pass --email/--password."
        )
    token = login_body.get("token", "") if isinstance(login_body, dict) else ""
    if not token:
        sys.exit("✗ login succeeded but no token in response.")

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        # X-Workspace-Kind still selects the sandbox/prod workspace; the server
        # no longer reads X-Customer-ID (customer comes from the JWT claims).
        "X-Workspace-Kind": args.workspace_kind,
    }

    url = f"{base}/api/agents/register"
    print(f"POST {url}")
    print(f"  auth:             Bearer (logged in as {args.email})")
    print(f"  customer:         {args.customer_id} (from JWT claims)")
    print(f"  X-Workspace-Kind: {args.workspace_kind}")
    print(f"  body.id:          {args.agent_id}")
    print(f"  body.name:        {args.agent_name}")
    if args.policy_file:
        rules = body["policy"].get("rules", [])
        print(f"  body.policy:      {len(rules)} rule(s) from {args.policy_file}")
    print()

    try:
        status_code, body_json = _post_json(url, body, headers)
    except urllib.error.URLError as e:
        sys.exit(
            f"✗ Could not reach proxy at {args.base_url}: {e.reason}\n"
            "  Is `make run` actually serving on :8080?"
        )

    # Structured-error envelope (pricing spec §2.4): plan limits, feature
    # gates, and other typed errors come back as JSON with an `error.code`
    # field. Surface those cleanly instead of treating them as generic 4xx.
    if status_code >= 400:
        err = body_json.get("error") if isinstance(body_json, dict) else None
        if isinstance(err, dict) and err.get("code"):
            print(f"✗ {err.get('code')}: {err.get('message', '')}")
            for key in ("limit", "tier", "current", "cap", "reset_at",
                        "feature", "current_tier", "required_tier",
                        "upgrade_url"):
                if key in err:
                    print(f"  {key}: {err[key]}")
            sys.exit(2)
        # Fall back to plain-text 4xx (the legacy http.Error path).
        raw = body_json.get("raw") if isinstance(body_json, dict) else ""
        print(f"✗ HTTP {status_code}: {raw or body_json}")
        sys.exit(2)

    data = body_json
    api_key = data.get("api_key", "")
    agent_id = data.get("agent_id", "")
    customer_name = data.get("customer", "")
    plan_tier = data.get("plan", "")

    print(f"✓ registered agent '{agent_id}' under customer '{customer_name}' (tier={plan_tier})")
    print()
    print("API key (save this — bcrypt-only after this print):")
    print(f"  {api_key}")
    print()

    # If --output-file was set, stash the api_key on disk so the make demo-*
    # targets can pick it up without needing the operator to copy/paste. We
    # write JUST the key (no newline, no surrounding text) so the file is
    # safe to `cat` straight into an env var or curl header.
    if args.output_file:
        args.output_file.parent.mkdir(parents=True, exist_ok=True)
        args.output_file.write_text(api_key)
        try:
            args.output_file.chmod(0o600)
        except OSError:
            pass  # non-posix FS; fine
        print(f"✓ stashed api_key → {args.output_file} (0600). "
              "make demo-test-* targets read from here.")
        print()

    print("--- Use it in Python -----------------------------------------------")
    print(f'  export KERNEL_API_KEY="{api_key}"')
    print("  python examples/python/basic_openai_agent.py")
    print()
    print("--- Or curl it directly --------------------------------------------")
    print(f'  curl -X POST {args.base_url.rstrip("/")}/v1/agent-action \\')
    print(f'    -H "Authorization: Bearer {api_key}" \\')
    print('    -H "Content-Type: application/json" \\')
    print('    -H "X-Session-Intent: playground" \\')
    print('    -d \'{"action":"send_email","target":"mock",'
          '"params":{"to":"demo@example.com","subject":"hello"}}\'')
    print()
    if not args.policy_file:
        print(
            "⚠ This agent has no policy attached. Calls to /v1/agent-action will\n"
            "  return 403 status=blocked, reason=\"No policies attached to this agent.\"\n"
            "  Attach a policy via the dashboard (/dashboard → Policies → Create →\n"
            "  Attach to Agent) before the agent starts taking actions, OR re-run\n"
            "  this script with --policy-file <path>."
        )


if __name__ == "__main__":
    main()
