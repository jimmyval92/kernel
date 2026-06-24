"""setup — seed the two agents this A2A demo delegates between.

Registers an `orchestrator` agent and a `kyc` agent under the demo customer,
each with its own anchored policy (see ./policies/). Both keys are printed at
the end; paste them into .env as ORCHESTRATOR_API_KEY / KYC_API_KEY, or let
`run.py` read them from the file this script writes (.agents.json).

Prereq: the demo customer exists (register the business per the agents-in-action
README §1). Agents register into the SANDBOX workspace by default, which needs
NO activation — so the whole demo (chain + off-task block) lives in one
workspace alongside any sandbox HITL beat. Pass `--workspace-kind prod` to use
production instead (that path requires the customer be activated first). This
script is the A2A analogue of examples/python/onboard_agent.py — JWT-gated
registration (security fix #19): we log in with --email/--password, then POST
/api/agents/register with the policy inline.

    python setup.py --customer-id acme --email admin@acme.com --password demopass12

Idempotent-ish: re-registering an existing agent id returns the proxy's
"already exists" — rerun after `make demo-reset` for a clean slate.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

_HERE = Path(__file__).parent


def _login(base: str, email: str, password: str) -> str:
    r = httpx.post(
        f"{base}/api/auth/login",
        json={"email": email, "password": password},
        timeout=10.0,
    )
    if r.status_code != 200:
        sys.exit(
            f"login failed ({r.status_code}): {r.text}\n"
            "  Register + activate the demo business first (README §1)."
        )
    token = r.json().get("token") or r.json().get("access_token")
    if not token:
        sys.exit(f"login response had no token: {r.text}")
    return token


def _register(
    base: str,
    token: str,
    agent_id: str,
    name: str,
    policy: dict,
    is_orchestrator: bool = False,
    orchestrator_id: str = "",
    workspace_kind: str = "sandbox",
) -> str:
    # The register endpoint reads `id` / `name` (not agent_id/agent_name).
    # is_orchestrator / orchestrator_id declare the A2A topology so the Agent
    # Registry renders the orchestrator → child relationship.
    #
    # X-Workspace-Kind selects sandbox vs prod (default sandbox). The proxy
    # defaults this header to "prod" when absent — which is why an unscoped
    # register lands the agents in production and the first action then 403s
    # ("Customer not yet activated for production"). Sandbox needs no activation
    # and keeps the whole demo (chain + off-task block) in one workspace.
    body = {"id": agent_id, "name": name, "policy": policy}
    if is_orchestrator:
        body["is_orchestrator"] = True
    if orchestrator_id:
        body["orchestrator_id"] = orchestrator_id
    r = httpx.post(
        f"{base}/api/agents/register",
        headers={"Authorization": f"Bearer {token}", "X-Workspace-Kind": workspace_kind},
        json=body,
        timeout=10.0,
    )
    if r.status_code not in (200, 201):
        sys.exit(f"register {agent_id} failed ({r.status_code}): {r.text}")
    body = r.json()
    api_key = body.get("api_key") or body.get("key") or ""
    if not api_key:
        sys.exit(f"register {agent_id}: no api_key in response: {body}")
    return api_key


def main() -> None:
    ap = argparse.ArgumentParser(description="Seed orchestrator + kyc agents for the A2A demo.")
    ap.add_argument("--base-url", default="http://localhost:8080")
    ap.add_argument("--customer-id", default="acme")
    ap.add_argument("--email", default="admin@acme.com")
    ap.add_argument("--password", default="demopass12")
    ap.add_argument(
        "--workspace-kind",
        default="sandbox",
        choices=["sandbox", "prod"],
        help="Workspace to register the agents in (default sandbox — needs no activation).",
    )
    args = ap.parse_args()

    token = _login(args.base_url, args.email, args.password)

    orch_policy = json.loads((_HERE / "policies" / "orchestrator.json").read_text())
    kyc_policy = json.loads((_HERE / "policies" / "kyc.json").read_text())

    # Declare the topology: refund-orchestrator is the orchestrator; kyc-worker
    # is its child (renders as connected squares in the Agent Registry).
    orch_key = _register(args.base_url, token, "refund-orchestrator", "Refund Orchestrator", orch_policy, is_orchestrator=True, workspace_kind=args.workspace_kind)
    kyc_key = _register(args.base_url, token, "kyc-worker", "KYC Worker", kyc_policy, orchestrator_id="refund-orchestrator", workspace_kind=args.workspace_kind)

    out = {
        "customer_id": args.customer_id,
        "base_url": args.base_url,
        "orchestrator": {"agent_id": "refund-orchestrator", "api_key": orch_key},
        "kyc": {"agent_id": "kyc-worker", "api_key": kyc_key},
    }
    (_HERE / ".agents.json").write_text(json.dumps(out, indent=2))

    print(f"✓ seeded A2A demo agents in the {args.workspace_kind} workspace (keys → .agents.json):")
    print(f"    orchestrator  refund-orchestrator  {orch_key}")
    print(f"    kyc           kyc-worker           {kyc_key}")
    print("\nNext:  python run.py")


if __name__ == "__main__":
    main()
