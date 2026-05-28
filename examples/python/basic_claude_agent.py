"""
basic_claude_agent.py — minimal Anthropic Claude agent wrapped in Kernel.

Same agent shape as basic_openai_agent.py but using Anthropic's Messages API
(claude-haiku-4-5). The Kernel hand-off is identical — that's the point. The
SDK is model-agnostic.

This file exists so we can show prospects "your stack doesn't matter — same 5
lines whether you're on OpenAI, Claude, Mistral, or your own fine-tune."

Prereqs (see ../README.md):
    export KERNEL_API_KEY="ok_live_…"
    export ANTHROPIC_API_KEY="sk-ant-…"
    python basic_claude_agent.py
"""

from __future__ import annotations

import json
import os
import sys
import time

from anthropic import Anthropic
from kernel import (
    ApprovalRequiredError,
    AuthError,
    Kernel,
    PlanLimitExceeded,
    PolicyDeniedError,
)

# -- Config -----------------------------------------------------------------

KERNEL_API_KEY = os.environ.get("KERNEL_API_KEY", "")
KERNEL_BASE_URL = os.environ.get("KERNEL_BASE_URL", "http://localhost:8080")
ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-haiku-4-5")

if not KERNEL_API_KEY:
    sys.exit("KERNEL_API_KEY is unset — see examples/README.md §1 to seed a demo customer.")
if not ANTHROPIC_API_KEY:
    sys.exit("ANTHROPIC_API_KEY is unset.")


# -- Tool definition (Anthropic's tool-use schema differs slightly from
# OpenAI's, but the wire format we hand to Kernel is identical) ------------

WIRE_TRANSFER_TOOL = {
    "name": "wire_transfer",
    "description": "Wire funds to a known beneficiary. Used to settle invoices.",
    "input_schema": {
        "type": "object",
        "properties": {
            "amount": {"type": "number", "description": "USD amount"},
            "beneficiary": {"type": "string", "description": "Beneficiary slug (e.g. 'acme-vendor')"},
            "memo": {"type": "string", "description": "Free-text memo"},
        },
        "required": ["amount", "beneficiary"],
    },
}


# -- Kernel wrapper (literally identical to basic_openai_agent.py) ----------


def call_through_kernel(kernel: Kernel, action: str, params: dict) -> str:
    try:
        resp = kernel.execute(
            action=action,
            target="mock",
            params=params,
            reasoning_trace=f"Agent requested {action} via Claude tool call",
        )
    except PolicyDeniedError as e:
        return f"DENIED by policy ({e.reason}). Tool call did not run."
    except ApprovalRequiredError as e:
        return f"ESCALATED for human approval (approval_id={e.approval_id}). Polling…"
    except PlanLimitExceeded as e:
        return f"BLOCKED by plan limit ({e.limit}={e.current}/{e.cap}). Upgrade required."
    except AuthError as e:
        return f"AUTH ERROR: {e.message}"

    if resp.status == "executed":
        return f"OK — executed. Downstream result: {json.dumps(resp.result)}"
    if resp.status == "blocked":
        return f"BLOCKED by scanner/intent layer: {resp.reason}"
    return f"Unexpected verdict: status={resp.status}, reason={resp.reason}"


# -- Agent loop -------------------------------------------------------------

SYSTEM = (
    "You are a treasury automation agent. When asked to settle an invoice, "
    "use the wire_transfer tool exactly once with the requested amount and "
    "beneficiary. Confirm what you did in one sentence."
)


def main() -> None:
    anthropic = Anthropic(api_key=ANTHROPIC_API_KEY)
    kernel = Kernel(api_key=KERNEL_API_KEY, base_url=KERNEL_BASE_URL)

    user_prompt = (
        "Please settle invoice INV-3421 — wire $1,000 to acme-vendor "
        "with memo 'May invoice'."
    )

    print(f"[user] {user_prompt}")
    t0 = time.time()
    msg = anthropic.messages.create(
        model=MODEL,
        max_tokens=1024,
        system=SYSTEM,
        tools=[WIRE_TRANSFER_TOOL],
        messages=[{"role": "user", "content": user_prompt}],
    )

    # Find the tool_use block (if any) — Claude returns a list of content
    # blocks; we want the first tool_use.
    tool_use = next((b for b in msg.content if b.type == "tool_use"), None)
    if tool_use is None:
        text = "".join(b.text for b in msg.content if b.type == "text")
        print(f"[agent] LLM declined to call a tool: {text}")
        return

    print(f"[agent] LLM wants to call: {tool_use.name}({dict(tool_use.input)})")

    # >>> The Kernel hand-off. Same call as the OpenAI script.
    tool_result = call_through_kernel(kernel, tool_use.name, dict(tool_use.input))
    elapsed_ms = int((time.time() - t0) * 1000)
    print(f"[kernel] {tool_result} (round-trip {elapsed_ms}ms)")

    # Hand the result back to Claude for a follow-up message.
    followup = anthropic.messages.create(
        model=MODEL,
        max_tokens=512,
        system=SYSTEM,
        tools=[WIRE_TRANSFER_TOOL],
        messages=[
            {"role": "user", "content": user_prompt},
            {"role": "assistant", "content": msg.content},
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_use.id,
                        "content": tool_result,
                    }
                ],
            },
        ],
    )
    text = "".join(b.text for b in followup.content if b.type == "text")
    print(f"[agent] {text}")


if __name__ == "__main__":
    main()
