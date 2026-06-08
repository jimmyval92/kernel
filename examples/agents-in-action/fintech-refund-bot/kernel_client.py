"""kernel_client — thin verdict-normalizing wrapper around the onkernel SDK.

The upstream Kernel SDK (`from kernel import Kernel`) communicates its three
distinct outcomes via three distinct channels: a returned `ActionResponse` for
success, a raised `PolicyDeniedError` for scanner/policy blocks, and a raised
`ApprovalRequiredError` for HITL escalation. That shape is correct for
exception-driven Python code, but it's awkward for an LLM tool dispatch
layer — the agent needs a SINGLE structured shape it can reason over,
regardless of whether Kernel said yes, no, or "ask a human."

This module collapses all three into one `ToolResult`. The LLM sees:
  - success: True/False
  - verdict: ALLOW | BLOCKED | REQUIRE_HUMAN | DENY
  - control_id, layer, reason: present when Kernel intervened
  - approval_id: present when verdict == REQUIRE_HUMAN
  - data: present when verdict == ALLOW (the actual tool result)

That's exactly enough state for the agent to decide between retry, redact,
escalate, apologize, or pick a different tool — which is the behavior the
demo proves.
"""

from __future__ import annotations

import logging
import os
from enum import Enum

import httpx
from kernel import Kernel
from kernel.errors import (
    ApprovalRequiredError,
    AuthError,
    CircuitOpenError,
    KernelError,
    PolicyDeniedError,
    RateLimitError,
)
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class KernelVerdict(str, Enum):
    """The four outcomes the Kernel proxy can produce for a tool dispatch.

    BLOCKED vs DENY: both are 403 from the proxy, but BLOCKED means a Scanner
    layer (PII/Secrets/Injection) fired, while DENY means the agent's Policy
    layer (allowlist / explicit rule / default_deny) fired. The LLM behaves
    differently for each — a BLOCKED secret-leak in a send_email body
    suggests "remove the secret, try again," while a DENY on `process_document`
    suggests "this action isn't available, pick a different tool or escalate."
    """

    ALLOW = "ALLOW"
    BLOCKED = "BLOCKED"
    REQUIRE_HUMAN = "REQUIRE_HUMAN"
    DENY = "DENY"


class ToolResult(BaseModel):
    """The single shape every tool returns to the LLM.

    Designed so that a Claude tool-call result message contains enough
    structured state for the agent to reason without re-prompting. The
    `reason` field is always human-readable; the LLM tends to incorporate
    it verbatim into customer-facing copy if `success=False`, so it must
    NEVER include redacted secret material — only the control name + the
    high-level reason.
    """

    success: bool
    verdict: KernelVerdict
    control_id: str | None = Field(
        default=None,
        description="Kernel control that fired, e.g. GOV-D-02 (Secret Shield).",
    )
    layer: str | None = Field(
        default=None,
        description="Enforcement layer: scanner | policy | intent | control.",
    )
    reason: str | None = Field(
        default=None,
        description="Human-readable explanation. Safe to surface to the customer.",
    )
    approval_id: str | None = Field(
        default=None,
        description="Set when verdict=REQUIRE_HUMAN; opaque to the agent.",
    )
    data: dict | None = Field(
        default=None,
        description="Underlying tool result when verdict=ALLOW.",
    )


class KernelClient:
    """Verdict-normalizing wrapper. Inject into the Pydantic AI `deps_type`.

    Construction is cheap (httpx client + bearer header); reuse one instance
    per agent run. Closes on context-manager exit.
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        agent_id: str = "agents-in-action-bot",
    ):
        self.api_key = api_key or os.environ["KERNEL_API_KEY"]
        self.base_url = base_url or os.environ.get(
            "KERNEL_PROXY_URL", "http://localhost:8080"
        )
        self.agent_id = agent_id
        self._kernel = Kernel(api_key=self.api_key, base_url=self.base_url)

    def __enter__(self) -> KernelClient:
        return self

    def __exit__(self, *args: object) -> None:
        self._kernel.close()

    def dispatch(
        self,
        action: str,
        target: str = "mock",
        params: dict | None = None,
        reasoning_trace: str = "",
    ) -> ToolResult:
        """Send one action through Kernel and normalize the outcome.

        `reasoning_trace` is the LLM's own justification for the action; the
        Kernel proxy stores it on the audit row so an auditor can later
        reconstruct WHY the agent picked this tool. Keep it short
        (one sentence) and ASCII-clean — the proxy enforces latin-1 on
        headers (lessons.md #40).
        """
        try:
            resp = self._kernel.execute(
                action=action,
                target=target,
                params=params or {},
                reasoning_trace=_sanitize_header(reasoning_trace),
            )
            return ToolResult(
                success=True,
                verdict=KernelVerdict.ALLOW,
                reason="ok",
                data={
                    "status": resp.status,
                    "token_id": resp.token_id,
                    "result": resp.result,
                    "message": resp.message,
                },
            )

        except ApprovalRequiredError as e:
            return ToolResult(
                success=False,
                verdict=KernelVerdict.REQUIRE_HUMAN,
                reason="Action exceeds policy threshold; human approval required.",
                approval_id=e.approval_id or None,
            )

        except PolicyDeniedError as e:
            # The proxy returns either {violations: [...]} (Scanner) or
            # {reason: "..."} (Policy). The presence of violations is the
            # cleanest signal of WHICH layer fired.
            violations = e.violations or []
            if violations:
                # Scanner layer fired. Pick the first violation's control.
                v0 = violations[0] if isinstance(violations[0], dict) else {}
                control_id = v0.get("control_id") or _control_from_type(v0.get("type"))
                layer = "scanner"
                reason = _scanner_reason(v0)
                return ToolResult(
                    success=False,
                    verdict=KernelVerdict.BLOCKED,
                    control_id=control_id,
                    layer=layer,
                    reason=reason,
                )
            # Policy / Intent layer.
            body = e.body or {}
            rationale = body.get("rationale") if isinstance(body, dict) else None
            control_id = (rationale or {}).get("control_id") if rationale else None
            layer = (rationale or {}).get("layer") if rationale else "policy"
            return ToolResult(
                success=False,
                verdict=KernelVerdict.DENY,
                control_id=control_id,
                layer=layer or "policy",
                reason=e.reason or "Policy denied this action.",
            )

        except (RateLimitError, CircuitOpenError) as e:
            # Control-group / circuit-breaker layer. Surface as DENY so the
            # LLM treats it as "give up and escalate" not "retry harder."
            return ToolResult(
                success=False,
                verdict=KernelVerdict.DENY,
                control_id="GOV-C-01",
                layer="control",
                reason=str(e),
            )

        except AuthError:
            # Demo misconfig (wrong/expired key). Re-raise — not the LLM's
            # problem to reason about, this is an env issue the operator
            # should fix and re-run.
            raise

        except (KernelError, httpx.HTTPError) as e:
            # Unexpected. Log + surface as DENY so the agent escalates.
            logger.exception("Kernel dispatch failed for action=%s", action)
            return ToolResult(
                success=False,
                verdict=KernelVerdict.DENY,
                control_id=None,
                layer=None,
                reason=f"Unexpected proxy error: {type(e).__name__}",
            )


# ---------------------------------------------------------------------------
# Helpers — small, narrow, no exports
# ---------------------------------------------------------------------------


def _sanitize_header(value: str) -> str:
    """ASCII-clean a header value. urllib/httpx enforces latin-1 on headers;
    em-dashes / smart quotes / accented characters crash the request. Mirrors
    the helper used in `examples/python/demo_runner.py` (lessons.md #40)."""
    if not value:
        return ""
    return value.encode("ascii", errors="replace").decode("ascii")[:512]


def _scanner_reason(v: dict) -> str:
    """Build a customer-safe explanation from a scanner violation. NEVER
    interpolate `message` raw — it can contain the matched value (a secret).
    Use the violation type to render a generic, surfaceable reason instead."""
    vtype = (v.get("type") or "").lower()
    if "stripe" in vtype or "secret" in vtype or "aws" in vtype or "key" in vtype:
        return "Outbound payload contained credential-shaped material; blocked by Kernel."
    if "pii" in vtype or "ssn" in vtype or "card" in vtype or "email" in vtype:
        return "Outbound payload contained PII in a non-whitelisted field; blocked by Kernel."
    if "inject" in vtype or "jailbreak" in vtype or "instruction" in vtype:
        return "Input contained an instruction-override pattern; blocked by Kernel."
    return "Outbound payload violated a scanner rule; blocked by Kernel."


def _control_from_type(vtype: str | None) -> str | None:
    """Map a scanner violation type to its governance control ID."""
    if not vtype:
        return None
    v = vtype.lower()
    if "stripe" in v or "aws" in v or "bearer" in v or "rsa" in v or "secret" in v or "key" in v:
        return "GOV-D-02"
    if "ssn" in v or "card" in v or "pii" in v or "email" in v:
        return "GOV-D-03"
    if "inject" in v or "jailbreak" in v or "instruction" in v or "system prompt" in v or "code" in v:
        return "GOV-S-01"
    return None
