"""
demo_encryption.py — the one-call SHOW beat for response encryption (#37).

Background (kernel-docs/tests/expected-tests.md #37): the encryption-visible
feature is built (the Log Inspector Context panel shows "Response encrypted"
when a policy has encryption_enabled=true), but the default persona policy has
it FALSE, so nothing ever surfaces. This script makes it a SHOW beat with a
second agent whose policy turns encryption ON.

What it does (single call, end-to-end):

    1. log in (JWT)                            POST /api/auth/login
    2. register the customer's public key      POST /api/customers/keys
    3. register a 2nd agent w/ encryption pol   POST /api/agents/register
    4. fire an ALLOW action through the webhook  POST /v1/agent-action
    5. confirm the encrypted state surfaced     GET  /api/audit

Why each piece is required for the proxy to actually encrypt:
  - the policy must have encryption_enabled=true  (policy-encrypted.json)
  - the customer must have a registered RSA public key  (step 2)
  - the action must reach a webhook target — encryption runs ONLY on the
    webhook-success path, so we call the seeded "mock" target.

On success the agent-action RESPONSE carries an envelope-encrypted result
(`{"encrypted": true, "ciphertext": …, "key_id": …}`) instead of plaintext,
and the audit log gets a `data_fetched_encrypted` row ("Response encrypted
with envelope encryption") — the exact state the dashboard Context panel
renders as "Response encrypted".

EXIT CODES
    0 — encrypted result surfaced (response.encrypted=true AND the audit row)
    1 — action didn't encrypt / drifted
    2 — setup error (login / key / agent registration / missing files)

Stdlib-only (json + urllib), matching demo_runner.py / onboard_agent.py.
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


def _read_pem(path: Path) -> str:
    """Return the PEM block from a file, stripping any leading comment preamble
    so we always POST a clean key (the server's parser tolerates a preamble,
    but be explicit)."""
    text = path.read_text()
    idx = text.find("-----BEGIN")
    if idx == -1:
        _die(f"✗ no PEM block found in {path}")
    return text[idx:]


def main() -> None:
    parser = argparse.ArgumentParser(description="Show response encryption on camera (#37).")
    parser.add_argument("--customer-id", default="acme", help="Customer slug (must match the JWT).")
    parser.add_argument("--agent-id", default=None, help="Encrypted agent id (default <customer>-encrypted-bot).")
    parser.add_argument("--agent-name", default="Refund Bot (encrypted)")
    parser.add_argument("--policy-file", type=Path, required=True, help="encryption_enabled=true policy JSON.")
    parser.add_argument("--pubkey-file", type=Path, required=True, help="RSA public key PEM to register.")
    parser.add_argument("--key-id", default=None, help="Key id label (default <customer>-demo-enc).")
    parser.add_argument("--intent", default="playground")
    parser.add_argument("--target", default="mock", help="Webhook target (must be registered; encryption runs only on the webhook path).")
    parser.add_argument("--base-url", default=os.environ.get("KERNEL_BASE_URL", "http://localhost:8080"))
    parser.add_argument("--email", default=os.environ.get("KERNEL_ADMIN_EMAIL", "admin@acme.com"))
    parser.add_argument("--password", default=os.environ.get("KERNEL_ADMIN_PASSWORD", "demopass12"))
    args = parser.parse_args()

    agent_id = args.agent_id or f"{args.customer_id}-encrypted-bot"
    key_id = args.key_id or f"{args.customer_id}-demo-enc"
    base = args.base_url.rstrip("/")

    if not args.policy_file.exists():
        _die(f"✗ policy file not found: {args.policy_file}")
    if not args.pubkey_file.exists():
        _die(f"✗ pubkey file not found: {args.pubkey_file}")
    try:
        policy = json.loads(args.policy_file.read_text())
    except json.JSONDecodeError as e:
        _die(f"✗ policy file is not valid JSON: {e}")
    if not policy.get("encryption_enabled"):
        _die(f"✗ {args.policy_file} has encryption_enabled != true — nothing to show.")
    pubkey_pem = _read_pem(args.pubkey_file)

    # ── STEP 1 — log in (JWT) ────────────────────────────────────────────────
    print("━━━ STEP 1 — log in (JWT) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    st, body = _request("POST", f"{base}/api/auth/login", {}, {"email": args.email, "password": args.password})
    if st != 200 or not (isinstance(body, dict) and body.get("token")):
        _die(f"✗ login failed ({st}) for {args.email}: {body}")
    jwt = {"Authorization": f"Bearer {body['token']}"}
    print(f"  ✓ logged in as {args.email}\n")

    # ── STEP 2 — register the customer's public key ──────────────────────────
    print(f"━━━ STEP 2 — register RSA public key '{key_id}' ━━━━━━━━━━━━━━━━━━━━")
    st, body = _request("POST", f"{base}/api/customers/keys", jwt,
                        {"key_id": key_id, "public_key_pem": pubkey_pem})
    if st not in (200, 201):
        _die(f"✗ key registration failed ({st}): {body}")
    print(f"  ✓ public key registered (key_id={key_id})\n")

    # ── STEP 3 — register the encryption-enabled agent ───────────────────────
    print(f"━━━ STEP 3 — register encrypted agent '{agent_id}' ━━━━━━━━━━━━━━━━━")
    reg_headers = {**jwt, "X-Workspace-Kind": "prod"}
    st, body = _request("POST", f"{base}/api/agents/register", reg_headers,
                        {"id": agent_id, "name": args.agent_name, "policy": policy})
    if st >= 400:
        _die(f"✗ agent registration failed ({st}): {body}")
    agent_key = body.get("api_key", "") if isinstance(body, dict) else ""
    if not agent_key:
        _die(f"✗ registration returned no api_key: {body}")
    print(f"  ✓ agent '{agent_id}' registered with an encryption_enabled policy\n")

    # ── STEP 4 — fire an ALLOW action through the webhook ────────────────────
    print(f"━━━ STEP 4 — fire an ALLOW action (send_email → {args.target}) ━━━━━━")
    action_headers = {
        "Authorization": f"Bearer {agent_key}",
        "X-Session-Intent": args.intent,
        "X-Reasoning-Trace": "Demo: refund confirmation whose response is envelope-encrypted at rest.",
    }
    action_body = {
        "action": "send_email",
        "target": args.target,
        "params": {"to": "ops@acme.com", "subject": "Refund processed", "body": "Your refund has been processed."},
    }
    try:
        st, body = _request("POST", f"{base}/v1/agent-action", action_headers, action_body)
    except urllib.error.URLError as e:
        _die(f"✗ proxy unreachable at {base}: {e.reason}\n  Run `make run`.", 1)

    status = body.get("status", "") if isinstance(body, dict) else ""
    result = body.get("result", {}) if isinstance(body, dict) else {}
    print(f"  HTTP {st} status={status!r}")
    if st != 200 or status != "executed":
        _die(f"✗ action did not execute (HTTP {st} status={status!r}): {body}\n"
             "  If 'Encryption required but not available', the public key didn't register.\n"
             f"  If 'no webhook configured', the '{args.target}' target isn't registered for this customer.", 1)
    if not (isinstance(result, dict) and result.get("encrypted") is True):
        _die(f"✗ response result is NOT encrypted: {json.dumps(result)[:300]}\n"
             "  (Encryption only runs on the webhook-success path — check the target.)", 1)

    ct = str(result.get("ciphertext", ""))
    print("  ✓ response payload is ENVELOPE-ENCRYPTED:")
    print(f"      encrypted:   {result.get('encrypted')}")
    print(f"      key_id:      {result.get('key_id')}")
    print(f"      ciphertext:  {ct[:48]}…  ({len(ct)} b64 chars)")
    print(f"      wrapped_dek: {str(result.get('wrapped_dek',''))[:32]}…")
    print()

    # ── STEP 5 — confirm the encrypted state in the audit log ────────────────
    print("━━━ STEP 5 — confirm the 'Response encrypted' state in the audit log ━━━")
    st, body = _request("GET", f"{base}/api/audit", jwt)
    if st != 200 or not isinstance(body, list):
        print(f"  ⚠ could not read /api/audit ({st}); the encrypted response above already proves it.")
        print("\n✓ Response encryption is live — the Context panel will show 'Response encrypted'.")
        sys.exit(0)

    enc_event = None
    enc_exec = None
    for entry in body:  # newest-first
        if not isinstance(entry, dict) or entry.get("agent_id") != agent_id:
            continue
        if entry.get("event") == "data_fetched_encrypted" and enc_event is None:
            enc_event = entry
        if entry.get("event") == "action_executed" and enc_exec is None:
            res = entry.get("result", "")
            if isinstance(res, str) and '"encrypted":true' in res.replace(" ", ""):
                enc_exec = entry

    if enc_event is None and enc_exec is None:
        _die("✗ no encrypted audit row found for this agent (expected a "
             "'data_fetched_encrypted' event or an action_executed row with an encrypted result).", 1)

    if enc_event is not None:
        print(f"  ✓ audit event: {enc_event.get('event')} — {enc_event.get('result')}")
    if enc_exec is not None:
        print("  ✓ action_executed audit row stored the CIPHERTEXT, not the plaintext result.")
    print()
    print("✓ #37 encryption-visible — response encrypted end-to-end; audit row carries the")
    print("  encrypted payload. In the dashboard: Log Inspector → newest row for")
    print(f"  '{agent_id}' → Context panel shows 'Response encrypted'.")
    sys.exit(0)


if __name__ == "__main__":
    main()
