#!/usr/bin/env python3
"""mocked-customer-endpoint — HTTPS sink for execution-verification demos.

A tiny self-contained HTTPS server that pretends to be the customer's
registered `customer_target` webhook URL. It accepts the HMAC-signed
egress from `divergence-payment-agent/payment_agent.py` (or from Kernel's
own webhook fire), verifies the signature, logs every request, and
returns 200 (or a configurable failure code, for QA failure-mode tests).

────────────────────────────────────────────────────────────────────────────
Why stdlib-only
────────────────────────────────────────────────────────────────────────────

This is the "customer's backend" in the demo. A QA engineer running
adversarial scenarios from a fresh checkout shouldn't have to `pip install`
anything. Pure stdlib: `http.server` + `ssl` + `hmac` + `hashlib` + `json`.

────────────────────────────────────────────────────────────────────────────
Cert
────────────────────────────────────────────────────────────────────────────

On first run, if the cert files (`--cert-file`, `--key-file`) don't exist,
the server tries to generate a self-signed cert via the `openssl` CLI
(which is on every dev box that has Postgres for the kernel proxy).
On any platform without `openssl` available, it prints exact instructions
to run yourself — a stdlib pure-Python self-signed generator would pull in
`cryptography` which violates stdlib-only.

────────────────────────────────────────────────────────────────────────────
What it logs (every request)
────────────────────────────────────────────────────────────────────────────

  timestamp_iso
  remote_addr
  method
  path
  headers:
    X-Kernel-Decision-Id   (the field the reconciler keys on)
    X-Kernel-Signature     (the signed-body proof)
    Content-Type / Authorization (trimmed)
  body_bytes_len
  body_parsed              (best-effort JSON parse)
  signature_valid          (HMAC-SHA256 check against --secret)
  response_status          (the 200/4xx we replied with)

Goes to stdout (one JSON object per line) AND to `--log-file` if set.
Both formats are line-delimited JSON so a reconciliation test can diff
the customer's view against Kernel's expected divergence list.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import http.server
import json
import os
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import IO


# ──────────────────────────────────────────────────────────────────────────
# Server config (mutated by main() into the handler via class attrs)
# ──────────────────────────────────────────────────────────────────────────


class _Config:
    secret: str = ""
    log_file: IO[str] | None = None
    failure_status: int | None = None       # if set, return this instead of 200
    fail_every_n: int = 0                   # 0 = never; N = every Nth request
    counter: int = 0
    counter_lock = threading.Lock()


def _now_iso() -> str:
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def _verify_signature(body: bytes, secret: str, header_value: str | None) -> bool:
    """Constant-time verify of the X-Kernel-Signature header.

    Expected header shape (matches `internal/proxy/webhook.go`):
        X-Kernel-Signature: sha256=<hexdigest>
    """
    if not header_value or not secret:
        return False
    if not header_value.startswith("sha256="):
        return False
    received_hex = header_value[len("sha256="):].strip()
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(received_hex, expected)


def _emit_log(record: dict) -> None:
    """Print the JSON record to stdout (one line) and optionally append to the
    log file. Flushing each write so a live `tail -f` shows requests as
    they land."""
    line = json.dumps(record, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    print(line, flush=True)
    if _Config.log_file is not None:
        _Config.log_file.write(line + "\n")
        _Config.log_file.flush()


class WebhookHandler(http.server.BaseHTTPRequestHandler):
    server_version = "MockedCustomerEndpoint/1.0"

    # Silence the default BaseHTTPRequestHandler one-line log; we emit
    # structured JSON instead.
    def log_message(self, format: str, *args) -> None:  # noqa: A002 (shadow ok — stdlib API)
        return

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _decide_status(self) -> int:
        """Apply the configured failure-injection policy."""
        if _Config.failure_status is not None:
            return _Config.failure_status
        if _Config.fail_every_n > 0:
            with _Config.counter_lock:
                _Config.counter += 1
                if _Config.counter % _Config.fail_every_n == 0:
                    return 503
        return 200

    def _handle(self) -> None:
        body = self._read_body()
        sig_header = self.headers.get("X-Kernel-Signature")
        decision_id = self.headers.get("X-Kernel-Decision-Id")
        auth = self.headers.get("Authorization", "")
        content_type = self.headers.get("Content-Type", "")

        valid = _verify_signature(body, _Config.secret, sig_header)

        try:
            parsed = json.loads(body) if body else None
        except Exception:
            parsed = None  # log the raw bytes length instead

        status = self._decide_status()

        # Reply BEFORE logging so the wall-clock the agent measures is
        # close to "real network turnaround", not "real network + JSON log
        # flush". Body is short so this matters mostly under high volume.
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        msg = {"received": True, "signature_valid": valid, "decision_id": decision_id}
        body_out = json.dumps(msg).encode("utf-8")
        self.send_header("Content-Length", str(len(body_out)))
        self.end_headers()
        self.wfile.write(body_out)

        _emit_log({
            "timestamp": _now_iso(),
            "remote_addr": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "headers": {
                "X-Kernel-Decision-Id": decision_id,
                "X-Kernel-Signature": (sig_header or "")[:80],
                "Content-Type": content_type,
                "Authorization": (auth[:40] + "...") if len(auth) > 40 else auth,
            },
            "body_bytes_len": len(body),
            "body_parsed": parsed,
            "signature_valid": valid,
            "response_status": status,
        })

    def do_POST(self) -> None:  # noqa: N802 — stdlib API name
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle()


class _ThreadedHTTPSServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ──────────────────────────────────────────────────────────────────────────
# Self-signed cert generator (best-effort, via system openssl)
# ──────────────────────────────────────────────────────────────────────────


def _ensure_cert(cert_file: Path, key_file: Path, host: str) -> None:
    """If the cert/key files don't exist, try to generate them with the
    system `openssl` CLI. If openssl isn't available, print clear setup
    instructions and exit."""
    if cert_file.exists() and key_file.exists():
        return

    openssl = shutil.which("openssl")
    if openssl is None:
        sys.exit(
            f"✗ {cert_file} / {key_file} not found and `openssl` not on PATH. "
            "Either install openssl, or generate the cert manually:\n"
            f"   openssl req -x509 -nodes -newkey rsa:2048 -days 30 "
            f"-keyout {key_file} -out {cert_file} -subj '/CN={host}'\n"
        )

    cert_file.parent.mkdir(parents=True, exist_ok=True)
    print(f"  ▶ generating self-signed cert at {cert_file} (host={host}, 30 days)", flush=True)
    subprocess.check_call([
        openssl, "req", "-x509", "-nodes",
        "-newkey", "rsa:2048",
        "-days", "30",
        "-keyout", str(key_file),
        "-out", str(cert_file),
        "-subj", f"/CN={host}",
    ], stderr=subprocess.DEVNULL)


# ──────────────────────────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────────────────────────


def main() -> int:
    p = argparse.ArgumentParser(
        description="mocked-customer-endpoint — HTTPS sink for execution-verification demos",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9443)
    p.add_argument(
        "--secret",
        default=os.environ.get("MOCK_WEBHOOK_SECRET", "demo-secret-CHANGE-ME"),
        help="Shared HMAC secret used to verify X-Kernel-Signature (env: MOCK_WEBHOOK_SECRET). Must match the agent's --secret.",
    )
    p.add_argument(
        "--cert-file",
        type=Path,
        default=Path(tempfile.gettempdir()) / "mock-customer-cert.pem",
        help="Path to TLS cert (auto-generated via openssl if missing)",
    )
    p.add_argument(
        "--key-file",
        type=Path,
        default=Path(tempfile.gettempdir()) / "mock-customer-key.pem",
        help="Path to TLS key (auto-generated via openssl if missing)",
    )
    p.add_argument("--log-file", type=Path, default=None, help="Append each request's JSON record to this file too")
    p.add_argument(
        "--failure-status",
        type=int,
        default=None,
        help="If set, return this HTTP status on every request (e.g. 500). Useful for QA failure-mode tests.",
    )
    p.add_argument(
        "--fail-every-n",
        type=int,
        default=0,
        help="0 = never. N>0 = return 503 on every Nth request. Mutually exclusive with --failure-status.",
    )
    args = p.parse_args()

    if args.failure_status is not None and args.fail_every_n > 0:
        sys.exit("✗ pick at most one of --failure-status and --fail-every-n")

    _Config.secret = args.secret
    _Config.failure_status = args.failure_status
    _Config.fail_every_n = args.fail_every_n

    if args.log_file is not None:
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        _Config.log_file = open(args.log_file, "a", encoding="utf-8")  # noqa: SIM115 — kept open for the server lifetime

    _ensure_cert(args.cert_file, args.key_file, args.host)

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(certfile=str(args.cert_file), keyfile=str(args.key_file))

    httpd = _ThreadedHTTPSServer((args.host, args.port), WebhookHandler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    url = f"https://{args.host}:{args.port}"
    print(f"  ▶ mocked-customer-endpoint listening on {url}")
    print(f"    secret-prefix:        {args.secret[:6]}***  (len={len(args.secret)})")
    print(f"    cert-file:            {args.cert_file}")
    print(f"    log-file:             {args.log_file or '(stdout only)'}")
    if args.failure_status is not None:
        print(f"    failure-mode:         always return {args.failure_status}")
    if args.fail_every_n > 0:
        print(f"    failure-mode:         every {args.fail_every_n}th request → 503")
    print(f"    point the mock agent here with:")
    print(f"      python payment_agent.py --target-url {url}/webhook --secret <same-secret> --no-verify-tls")
    print()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  ▶ shutting down")
    finally:
        if _Config.log_file is not None:
            _Config.log_file.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
