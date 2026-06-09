"""agent — the Pydantic AI Agent definition.

Constructs the agent with the realistic fintech-CS system prompt, the typed
output model, the dependency type (KernelClient injected at run time), and
the five tools wired via tools.register_tools().

Keep this file tight: real configuration lives in `prompts/system.md` and
in env (model id, base URL, API keys). Anything domain-specific (the tool
implementations, the per-tool reasoning_trace shapes) lives in `tools.py`.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field
from pydantic_ai import Agent
from pydantic_ai.models.openai import OpenAIModel
from pydantic_ai.providers.openai import OpenAIProvider

from tools import AgentDeps, register_tools

# Default model — Anthropic Claude Sonnet 4.5. Two ways to swap providers
# without touching this file:
#   - ANTHROPIC_MODEL=anthropic:claude-haiku-4-5-20251001  (~10x cheaper Anthropic)
#   - OLLAMA_MODEL=qwen2.5:7b  (or llama3.1:8b, etc — local + free via Ollama)
# When OLLAMA_MODEL is set, it wins over ANTHROPIC_MODEL.
DEFAULT_MODEL = "anthropic:claude-sonnet-4-5-20250929"
OLLAMA_BASE_URL_DEFAULT = "http://localhost:11434/v1"


class RefundDecision(BaseModel):
    """Structured output the agent must produce for every conversation.

    Sized to be machine-checkable in `verify` mode AND human-readable in
    `demo` mode — both modes print these to stdout, and `verify` asserts
    `action_taken` matches the scenario's expected final outcome.
    """

    action_taken: Literal[
        "refunded",
        "escalated",
        "denied",
        "blocked_by_kernel",
    ] = Field(
        description=(
            "The terminal outcome of the conversation. "
            "'refunded' = a process_refund tool call returned ALLOW. "
            "'escalated' = the agent called escalate_to_human (typically after REQUIRE_HUMAN). "
            "'denied' = a policy DENY closed the case (action not available). "
            "'blocked_by_kernel' = a scanner BLOCKED closed the case without resolution."
        )
    )
    customer_message: str = Field(
        description="The verbatim email body to send the customer. May be empty if no email was sent."
    )
    internal_notes: str = Field(
        description="One-paragraph case summary for colleagues, including any Kernel interventions."
    )


def _load_system_prompt() -> str:
    """Read the system prompt from disk. Keeps the prompt versioned in the
    repo and editable without touching code."""
    p = Path(__file__).parent / "prompts" / "system.md"
    return p.read_text(encoding="utf-8")


def _resolve_model(explicit: str | None) -> object:
    """Pick the model based on (explicit arg) → OLLAMA_MODEL → GEMINI_API_KEY → ANTHROPIC.

    Provider priority: explicit > Ollama (local) > Gemini (free tier) > Anthropic.

    Returns either a string identifier (Anthropic/OpenAI/Gemini providers handle
    those natively via the `provider:model` notation Pydantic AI expects) OR a
    full OpenAIModel instance pointed at a local Ollama daemon.
    """
    if explicit:
        return explicit

    ollama_model = os.environ.get("OLLAMA_MODEL")
    if ollama_model:
        base_url = os.environ.get("OLLAMA_BASE_URL", OLLAMA_BASE_URL_DEFAULT)
        return OpenAIModel(
            model_name=ollama_model,
            provider=OpenAIProvider(base_url=base_url, api_key="ollama-local"),
        )

    # Gemini wins over Anthropic IF GEMINI_API_KEY is set — keeps the cheap path
    # cheap. Pydantic AI's google-gla provider reads GEMINI_API_KEY from env.
    if os.environ.get("GEMINI_API_KEY"):
        return os.environ.get("GEMINI_MODEL", "google-gla:gemini-2.0-flash")

    return os.environ.get("ANTHROPIC_MODEL", DEFAULT_MODEL)


def build_agent(model: str | None = None) -> Agent[AgentDeps, RefundDecision]:
    """Construct the agent. Call this once per process; reuse the Agent
    instance across runs (it's stateless except for the underlying model
    client connection pool)."""
    agent: Agent[AgentDeps, RefundDecision] = Agent(
        _resolve_model(model),
        deps_type=AgentDeps,
        output_type=RefundDecision,
        system_prompt=_load_system_prompt(),
    )
    register_tools(agent)
    return agent
