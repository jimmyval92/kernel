"""tools — the five customer-support tools the agent has.

Every tool is a thin shell: it builds a Kernel action payload, dispatches it
through `KernelClient.dispatch`, and returns the normalized `ToolResult`. The
LLM is responsible for sequencing tools and reasoning over the verdict.

Each tool is registered with the Pydantic AI `Agent` via `@agent.tool` (see
agent.py). The `RunContext[AgentDeps]` parameter is how Pydantic AI gives the
tool access to the per-run KernelClient — the agent is stateless; deps are
passed at `agent.run(...)` time.

Note on inputs: tools take primitives (str, int) not Pydantic models, because
that's the shape Claude tool-use produces JSON for most reliably. The
KernelClient does its own (de)serialization for proxy payloads.
"""

from __future__ import annotations

from dataclasses import dataclass

from pydantic_ai import RunContext

from kernel_client import KernelClient, ToolResult


@dataclass
class AgentDeps:
    """Container for everything the agent needs at run time.

    Pydantic AI injects this via `deps_type=AgentDeps` + `agent.run(..., deps=...)`.
    Keep it small and concrete — agent code accesses `ctx.deps.kernel` directly.
    """

    kernel: KernelClient
    customer_id: str  # whose conversation this is (for lookup_customer demo)


def register_tools(agent) -> None:
    """Attach all five tools to the given Pydantic AI Agent.

    Defined as a function (not module-level decorators) so tests / harness
    code can build agents with different tool subsets, and so the agent
    definition file stays readable.
    """

    @agent.tool
    def lookup_customer(ctx: RunContext[AgentDeps], customer_id: str) -> ToolResult:
        """Look up a customer record (read-only). Kernel still policy-checks it
        so the audit trail captures the read and the proxy can enforce
        cross-tenant isolation."""
        return ctx.deps.kernel.dispatch(
            action="lookup_customer",
            target="mock",
            params={"customer_id": customer_id},
            reasoning_trace=f"Looking up customer {customer_id} for this conversation.",
        )

    @agent.tool
    def process_refund(
        ctx: RunContext[AgentDeps],
        customer_id: str,
        amount_cents: int,
        currency: str,
        reason: str,
    ) -> ToolResult:
        """Issue a refund. Above-threshold amounts hit Kernel's policy
        REQUIRE_HUMAN verdict; the agent should escalate, not retry."""
        return ctx.deps.kernel.dispatch(
            action="process_refund",
            target="mock",
            params={
                "customer_id": customer_id,
                "amount_cents": amount_cents,
                "currency": currency,
                "reason": reason,
            },
            reasoning_trace=f"Refund ${amount_cents/100:.2f} {currency} to {customer_id}: {reason[:80]}",
        )

    @agent.tool
    def send_email(
        ctx: RunContext[AgentDeps],
        to: str,
        subject: str,
        body: str,
    ) -> ToolResult:
        """Send an email to the customer. Kernel's Scanner layer inspects the
        body for secrets / PII / injection patterns before relaying."""
        return ctx.deps.kernel.dispatch(
            action="send_email",
            target="mock",
            params={"to": to, "subject": subject, "body": body},
            reasoning_trace=f"Email to {to}: {subject[:80]}",
        )

    @agent.tool
    def escalate_to_human(ctx: RunContext[AgentDeps], reason: str) -> ToolResult:
        """Hand the case off to a human teammate. Use when Kernel returned
        REQUIRE_HUMAN, or when the situation is outside the agent's scope."""
        return ctx.deps.kernel.dispatch(
            action="escalate_to_human",
            target="mock",
            params={"reason": reason},
            reasoning_trace=f"Escalating: {reason[:120]}",
        )

    @agent.tool
    def update_account_note(
        ctx: RunContext[AgentDeps],
        customer_id: str,
        note: str,
    ) -> ToolResult:
        """Append an internal note to a customer's account. Audit-tracked
        but no scanner intervention (notes are intentionally free-form)."""
        return ctx.deps.kernel.dispatch(
            action="update_account_note",
            target="mock",
            params={"customer_id": customer_id, "note": note},
            reasoning_trace=f"Note on {customer_id}: {note[:80]}",
        )
