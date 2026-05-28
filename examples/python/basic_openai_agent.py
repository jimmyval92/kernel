"""
basic_openai_agent.py — minimal OpenAI agent wrapped in Kernel.

Wire a one-tool OpenAI agent (gpt-4o-mini, single `wire_transfer` tool) and
route every tool call through Kernel.execute() before it would touch a live
system. ~70 lines including the LLM glue.

The headline pitch we sell off this file:

    "Take whatever agent you've already built, and wrap one function call
     around its tool calls. That's it. You now have policy + scanning +
     audit + tamper-evident logging in front of every action your agent
     takes."

What this script does NOT show: streaming, multi-turn conversations, retry
on plan-limit warnings, encrypted result decryption. Each of those is a
~5-line addition on top of this skeleton — see docs/integrations/openai.md
(forthcoming) for the full reference.

Prereqs (see ../README.md for the long form):
    export KERNEL_API_KEY="ok_live_…"
    export OPENAI_API_KEY="sk-…"
    python basic_openai_agent.py
"""

from __future__ import annotations

import json
import os
import sys
import time

from kernel import (
    ApprovalRequiredError,
    AuthError,
    Kernel,
    PlanLimitExceeded,
    PolicyDeniedError,
)
from openai import OpenAI

# -- Config -----------------------------------------------------------------

KERNEL_API_KEY = os.environ.get("KERNEL_API_KEY", "")
KERNEL_BASE_URL = os.environ.get("KERNEL_BASE_URL", "http://localhost:8080")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")

if not KERNEL_API_KEY:
    sys.exit("KERNEL_API_KEY is unset — see examples/README.md §1 to seed a demo customer.")
if not OPENAI_API_KEY:
    sys.exit("OPENAI_API_KEY is unset.")


# -- Tool definition (only one — keeps the demo readable) -------------------
#
# The schema we hand to OpenAI is independent of Kernel. The Kernel.execute()
# call below is what enforces governance regardless of what the LLM emits.

WIRE_TRANSFER_TOOL = {
    "type": "function",
    "function": {
        "name": "wire_transfer",
        "description": "Wire funds to a known beneficiary. Used to settle invoices.",
        "parameters": {
            "type": "object",
            "properties": {
                "amount": {"type": "number", "description": "USD amount"},
                "beneficiary": {"type": "string", "description": "Beneficiary slug (e.g. 'acme-vendor')"},
                "memo": {"type": "string", "description": "Free-text memo"},
            },
            "required": ["amount", "beneficiary"],
        },
    },
}


# -- Kernel wrapper ---------------------------------------------------------
#
# `call_through_kernel` is the only Kernel-specific code in this whole file.
# It takes the tool-call shape OpenAI emits and routes it through the proxy.
# All the verdict mapping (allow / escalate / deny / blocked) is here so the
# rest of the agent loop just sees a normal return value or an exception.


def call_through_kernel(kernel: Kernel, action: str, params: dict) -> str:
    """Send a tool call through Kernel. Returns a string the LLM can read.

    Maps Kernel verdicts to human-readable strings so the LLM can write a
    sensible follow-up message. Real production code would raise / branch
    on the typed exceptions instead.
    """
    try:
        resp = kernel.execute(
            action=action,
            target="mock",  # matches the seeded webhook target name
            params=params,
            reasoning_trace=f"Agent requested {action} via OpenAI tool call",
        )
    except PolicyDeniedError as e:
        return f"DENIED by policy ({e.reason}). Tool call did not run."
    except ApprovalRequiredError as e:
        return f"ESCALATED for human approval (approval_id={e.approval_id}). Polling…"
    except PlanLimitExceeded as e:
        return f"BLOCKED by plan limit ({e.limit}={e.current}/{e.cap}). Upgrade required."
    except AuthError as e:
        return f"AUTH ERROR: {e.message}"

    # Status-string branching for verdicts that come back inside a 200/202
    # body rather than as exceptions (status="blocked", etc).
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
    openai = OpenAI(api_key=OPENAI_API_KEY)
    kernel = Kernel(api_key=KERNEL_API_KEY, base_url=KERNEL_BASE_URL)

    user_prompt = (
        "Please settle invoice INV-3421 — wire $1,000 to acme-vendor "
        "with memo 'May invoice'."
    )

    print(f"[user] {user_prompt}")
    t0 = time.time()
    completion = openai.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": user_prompt},
        ],
        tools=[WIRE_TRANSFER_TOOL],
        tool_choice="auto",
    )

    msg = completion.choices[0].message
    if not msg.tool_calls:
        print(f"[agent] LLM declined to call a tool: {msg.content}")
        return

    tc = msg.tool_calls[0]
    args = json.loads(tc.function.arguments)
    print(f"[agent] LLM wants to call: {tc.function.name}({args})")

    # >>> The Kernel hand-off. One function call.
    tool_result = call_through_kernel(kernel, tc.function.name, args)
    elapsed_ms = int((time.time() - t0) * 1000)
    print(f"[kernel] {tool_result} (round-trip {elapsed_ms}ms)")

    # Hand the result back to the LLM for a follow-up message.
    followup = openai.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": user_prompt},
            msg,
            {"role": "tool", "tool_call_id": tc.id, "content": tool_result},
        ],
    )
    print(f"[agent] {followup.choices[0].message.content}")


if __name__ == "__main__":
    main()
