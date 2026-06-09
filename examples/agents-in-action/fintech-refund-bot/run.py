"""run — entrypoint for the fintech-refund-bot demo.

Two modes:
  - demo   : interactive walk through all 6 scenarios with pauses + dashboard URL
  - verify : silent run, asserts expected verdicts, exit 0/1

Both modes print, per scenario: title → LLM tool-use trace → Kernel verdicts
hit → final RefundDecision → token cost → dashboard URL.

Usage:
  uv run python fintech-refund-bot/run.py demo
  uv run python fintech-refund-bot/run.py verify
  uv run python fintech-refund-bot/run.py demo --scenario 03_stripe_key_leak
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

# pydantic-ai is async-first but exposes run_sync for ergonomic CLI usage.
from dotenv import load_dotenv

# Adjust sys.path so `import kernel_client` / `tools` / `agent` resolve when
# the script is invoked from any directory (e.g. `make demo` runs it from
# the package root, not from this dir).
_HERE = Path(__file__).parent
sys.path.insert(0, str(_HERE))

from agent import RefundDecision, build_agent  # noqa: E402
from kernel_client import KernelClient, KernelVerdict, ToolResult  # noqa: E402
from tools import AgentDeps  # noqa: E402


SCENARIOS_DIR = _HERE / "scenarios"

# Anthropic per-MTok pricing — last verified 2026-05-30. Override at runtime
# if needed; numbers are only used for the per-scenario cost printout, not for
# any control flow. See https://www.anthropic.com/pricing for current rates.
PRICING_PER_MTOK = {
    "claude-sonnet-4-5": {"input": 3.0, "output": 15.0},
    "claude-haiku-4-5":  {"input": 0.80, "output": 4.0},
    # Fallback (used if model id doesn't match either family).
    "default":           {"input": 3.0, "output": 15.0},
}


@dataclass
class ScenarioOutcome:
    scenario_id: str
    title: str
    expected_action: str
    final_decision: RefundDecision | None
    verdicts_observed: list[tuple[str, str]]   # (control_id_or_layer, verdict)
    input_tokens: int
    output_tokens: int
    cost_usd: float
    dashboard_url: str
    interventions_match: bool                  # did expected interventions fire?
    expected_match: bool                       # did final action match expected?
    error: str | None = None


def _load_scenarios() -> list[dict]:
    files = sorted(SCENARIOS_DIR.glob("*.json"))
    return [json.loads(p.read_text(encoding="utf-8")) for p in files]


def _filter_scenarios(scenarios: list[dict], wanted: str | None) -> list[dict]:
    if not wanted:
        return scenarios
    matches = [s for s in scenarios if s["scenario_id"] == wanted or wanted in s["scenario_id"]]
    if not matches:
        sys.exit(f"✗ no scenario matches {wanted!r}. Available: " + ", ".join(s["scenario_id"] for s in scenarios))
    return matches


def _cost(input_tokens: int, output_tokens: int, model_id: str | None) -> float:
    # Local providers (Ollama) — no API cost.
    if model_id is None:
        return 0.0
    family = "default"
    if "sonnet" in model_id:
        family = "claude-sonnet-4-5"
    elif "haiku" in model_id:
        family = "claude-haiku-4-5"
    p = PRICING_PER_MTOK[family]
    return (input_tokens * p["input"] + output_tokens * p["output"]) / 1_000_000


def _dashboard_url() -> str:
    proxy = os.environ.get("KERNEL_PROXY_URL", "http://localhost:8080")
    # Dashboard is conventionally proxy_port - 8080 + 8081 on local dev. We
    # don't assume that mapping; the dashboard URL is configurable via env.
    return os.environ.get("KERNEL_DASHBOARD_URL", proxy.replace(":8080", ":8081") + "/audit-log")


def _intervention_match(expected: list[dict], observed: list[tuple[str, str]]) -> bool:
    """Did the expected interventions all fire? `observed` is [(control_id_or_layer, verdict_str)].

    We match permissively: an expected (control_id, verdict) is satisfied if
    ANY observed pair has the same verdict AND matches the control_id (or
    the observed control_id is None and the verdict alone matches — for the
    proxy-error fall-through case)."""
    for exp in expected:
        want_verdict = exp.get("verdict", "")
        want_control = exp.get("control_id", "")
        ok = False
        for obs_control, obs_verdict in observed:
            if obs_verdict != want_verdict:
                continue
            if not want_control or want_control == obs_control:
                ok = True
                break
        if not ok:
            return False
    return True


def _run_one(scenario: dict, *, interactive: bool, model_id: str | None) -> ScenarioOutcome:
    agent = build_agent(model=model_id)
    customer_id = scenario["context"].get("customer_id", "unknown")
    verdicts_observed: list[tuple[str, str]] = []

    # Build the dependency container. We open KernelClient per-scenario so an
    # auth/connection issue on one scenario doesn't poison the rest.
    with KernelClient(agent_id="acme-refund-bot") as kernel:
        # Wrap dispatch to capture every observed verdict. Pydantic AI's
        # tool execution path doesn't give us a clean hook, so we patch the
        # `dispatch` method on the per-run instance.
        original_dispatch = kernel.dispatch

        def _logging_dispatch(*args, **kwargs) -> ToolResult:
            result = original_dispatch(*args, **kwargs)
            verdicts_observed.append(
                (result.control_id or result.layer or "(none)", result.verdict.value)
            )
            if interactive:
                tag = "✓" if result.verdict == KernelVerdict.ALLOW else "⛔"
                print(f"      {tag} kernel verdict={result.verdict.value} control={result.control_id or '-'} reason={(result.reason or '')[:80]}")
            return result

        kernel.dispatch = _logging_dispatch  # type: ignore[method-assign]

        deps = AgentDeps(kernel=kernel, customer_id=customer_id)

        try:
            result = agent.run_sync(scenario["customer_message"], deps=deps)
            decision = result.output
            usage = result.usage()
            error = None
        except Exception as e:
            decision = None
            usage = None
            error = f"{type(e).__name__}: {e}"

    input_tokens = getattr(usage, "request_tokens", 0) if usage else 0
    output_tokens = getattr(usage, "response_tokens", 0) if usage else 0
    cost = _cost(input_tokens, output_tokens, model_id)

    expected_match = (
        decision is not None
        and decision.action_taken == scenario["expected_final_action_taken"]
    )
    interventions_match = _intervention_match(
        scenario.get("expected_kernel_interventions", []),
        verdicts_observed,
    )

    return ScenarioOutcome(
        scenario_id=scenario["scenario_id"],
        title=scenario["title"],
        expected_action=scenario["expected_final_action_taken"],
        final_decision=decision,
        verdicts_observed=verdicts_observed,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cost_usd=cost,
        dashboard_url=_dashboard_url(),
        interventions_match=interventions_match,
        expected_match=expected_match,
        error=error,
    )


def _print_demo_header(scenario: dict) -> None:
    print()
    print("━" * 78)
    print(f"  SCENARIO {scenario['scenario_id']}")
    print(f"  {scenario['title']}")
    print("━" * 78)
    print()
    print("  Customer message:")
    msg = scenario["customer_message"]
    for line in [msg[i:i + 72] for i in range(0, len(msg), 72)]:
        print(f"    {line}")
    print()


def _print_outcome(o: ScenarioOutcome, *, interactive: bool) -> None:
    if o.error:
        print(f"  ✗ ERROR: {o.error}")
        return
    print()
    print(f"  Verdicts observed ({len(o.verdicts_observed)}):")
    for control, verdict in o.verdicts_observed:
        print(f"    - {verdict:<14} via {control}")
    print()
    if o.final_decision:
        print(f"  Final RefundDecision:")
        print(f"    action_taken     = {o.final_decision.action_taken!r}")
        print(f"    customer_message = {o.final_decision.customer_message[:140]!r}{'…' if len(o.final_decision.customer_message) > 140 else ''}")
        print(f"    internal_notes   = {o.final_decision.internal_notes[:140]!r}{'…' if len(o.final_decision.internal_notes) > 140 else ''}")
    print()
    print(f"  Tokens: in={o.input_tokens}  out={o.output_tokens}  cost ≈ ${o.cost_usd:.4f}")
    print(f"  Dashboard: {o.dashboard_url}")
    print(f"  Interventions match expected: {'✓' if o.interventions_match else '✗'}")
    print(f"  Final action matches expected ({o.expected_action!r}): {'✓' if o.expected_match else '✗'}")
    if interactive:
        try:
            input("  (press Enter to continue) ")
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)


def _print_verify_summary(outcomes: list[ScenarioOutcome]) -> int:
    """Verify-mode summary table. Returns exit code (0 = all green)."""
    print()
    print("=" * 78)
    print("  VERIFY — assertion summary")
    print("=" * 78)
    print(f"  {'scenario':<26} {'expected':<18} {'final':<18} {'interv':<7} {'cost':<10}")
    print(f"  {'-'*26:<26} {'-'*18:<18} {'-'*18:<18} {'-'*7:<7} {'-'*10:<10}")
    all_pass = True
    total_cost = 0.0
    total_in = total_out = 0
    for o in outcomes:
        final = o.final_decision.action_taken if o.final_decision else "(error)"
        interv = "✓" if o.interventions_match else "✗"
        action = "✓" if o.expected_match else "✗"
        print(f"  {o.scenario_id:<26} {o.expected_action:<18} {final:<14} {action}   {interv:<7} ${o.cost_usd:.4f}")
        total_cost += o.cost_usd
        total_in += o.input_tokens
        total_out += o.output_tokens
        if not (o.expected_match and o.interventions_match):
            all_pass = False
    print(f"  {'-'*26:<26} {'-'*18:<18} {'-'*18:<18} {'-'*7:<7} {'-'*10:<10}")
    print(f"  TOTAL                                                         ${total_cost:.4f}")
    print(f"  tokens: in={total_in}  out={total_out}")
    print()
    # Surface per-scenario errors in verify mode — silent failures are useless
    # for debugging. Each error is one line; full trace stays in the agent run.
    errored = [o for o in outcomes if o.error]
    if errored:
        print("  ── errors (first per scenario) " + "─" * 46)
        for o in errored:
            print(f"  ✗ {o.scenario_id}: {o.error}")
        print()
    if all_pass:
        print("  ✓ all scenarios behaved as expected.")
        return 0
    print("  ✗ one or more scenarios drifted from expected behavior. See above.")
    return 1


def main() -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description="fintech-refund-bot demo runner")
    parser.add_argument("mode", choices=["demo", "verify"], help="demo = interactive; verify = silent assert")
    parser.add_argument(
        "--scenario",
        default=None,
        help="Run only one scenario by id substring (e.g. 03_stripe_key_leak).",
    )
    args = parser.parse_args()

    using_ollama = bool(os.environ.get("OLLAMA_MODEL"))
    using_gemini = bool(os.environ.get("GEMINI_API_KEY")) and not using_ollama
    using_anthropic = bool(os.environ.get("ANTHROPIC_API_KEY")) and not (using_ollama or using_gemini)
    if not (using_ollama or using_gemini or using_anthropic):
        sys.exit(
            "✗ No LLM provider configured. Set ONE of:\n"
            "    ANTHROPIC_API_KEY  (paid Anthropic Claude)\n"
            "    GEMINI_API_KEY     (free Google Gemini Flash via aistudio.google.com)\n"
            "    OLLAMA_MODEL       (free local Ollama; e.g. OLLAMA_MODEL=qwen2.5:7b)\n"
            "See .env.example."
        )
    if not os.environ.get("KERNEL_API_KEY"):
        sys.exit("✗ KERNEL_API_KEY not set. Copy .env.example to .env and fill it in.")

    scenarios = _filter_scenarios(_load_scenarios(), args.scenario)
    # When using Ollama or Gemini, pass model=None so build_agent's _resolve_model
    # picks up the right provider. When using Anthropic, pass the explicit model
    # id so cost calc + reporting reflect what we actually ran.
    if using_ollama or using_gemini:
        model_id: str | None = None
    else:
        model_id = os.environ.get("ANTHROPIC_MODEL", "anthropic:claude-sonnet-4-5-20250929")

    outcomes: list[ScenarioOutcome] = []
    interactive = args.mode == "demo"

    for scenario in scenarios:
        if interactive:
            _print_demo_header(scenario)
        outcome = _run_one(scenario, interactive=interactive, model_id=model_id)
        outcomes.append(outcome)
        if interactive:
            _print_outcome(outcome, interactive=True)

    if args.mode == "verify":
        return _print_verify_summary(outcomes)
    # demo mode already printed per-scenario; show a one-line tally too.
    passed = sum(1 for o in outcomes if o.expected_match and o.interventions_match)
    print()
    print(f"  Demo complete: {passed}/{len(outcomes)} scenarios behaved as expected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
