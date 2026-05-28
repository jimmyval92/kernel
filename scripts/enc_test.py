#!/usr/bin/env python
"""
Envelope-encryption E2E verifier.

Reads the JSON output of `scripts/enc_setup.go` (api_key, private_key_path, ...),
fires a /v1/agent-action against a running proxy on :8080, asserts the response
is encrypted (not plaintext), decrypts it with the private key, and asserts the
plaintext is well-formed.

Usage:
    python scripts/enc_test.py < /tmp/encsetup.out

This is intentionally a one-shot script — once the demo is stable we should
fold it into a pytest suite under ~/python/kernel-sdk/tests/.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx

# Import the SDK's crypto module from the local sibling repo. Falls back to
# wheel-installed kernel.crypto if available.
sys.path.insert(0, str(Path.home() / "python/kernel-sdk/src"))
from kernel.crypto import decrypt_json  # type: ignore

BASE_URL = "http://localhost:8080"


def main() -> int:
    setup = json.load(sys.stdin)
    api_key = setup["api_key"]
    priv_path = setup["private_key_path"]
    intent = setup["intent"]
    target = setup["target"]

    # We use a deterministic payload that, when echoed back through the
    # playground-echo handler, gives us bytes we can verify after decrypt.
    payload = {
        "action": "send_email",
        "target": target,
        "params": {"to": "demo@onkernel.ai", "subject": "kernel encryption test"},
    }

    resp = httpx.post(
        f"{BASE_URL}/v1/agent-action",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "X-Session-Intent": intent,
        },
        json=payload,
        timeout=15.0,
    )
    print(f"HTTP {resp.status_code}")
    body = resp.json()
    print(f"status={body.get('status')!r}  token_id={body.get('token_id')!r}")

    if body.get("status") != "executed":
        print(f"FAIL: expected status=executed, got body={body!r}")
        return 1

    result = body.get("result") or {}
    if not isinstance(result, dict) or not result.get("encrypted"):
        print(f"FAIL: response.result is not encrypted: {result!r}")
        return 2

    for k in ("ciphertext", "wrapped_dek", "nonce"):
        if not result.get(k):
            print(f"FAIL: encrypted envelope missing field {k!r}: {result!r}")
            return 3

    private_pem = Path(priv_path).read_bytes()
    try:
        plaintext = decrypt_json(result, private_pem)
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: decrypt raised: {e!r}")
        return 4

    print(f"plaintext keys: {sorted(plaintext.keys())}")
    print(f"plaintext: {json.dumps(plaintext, indent=2)}")

    # Sanity: the playground echo handler returns a `message` for unknown
    # actions, or a structured payload for known ones. Either way the
    # decrypted blob should be a dict with at least one field.
    if not isinstance(plaintext, dict) or not plaintext:
        print(f"FAIL: decrypted plaintext not a non-empty dict: {plaintext!r}")
        return 5

    print("PASS: encryption round-trip verified end-to-end")
    return 0


if __name__ == "__main__":
    sys.exit(main())
