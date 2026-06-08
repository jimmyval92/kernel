"""runner — concurrent harness driver. Fills the dashboard with realistic events.

Spawns the three personas (customer_support, trading_assistant, account_manager)
concurrently via asyncio.gather. Each runs its 2 scenarios → 6 total agent
runs. Goal: ~30-50 audit events on the dashboard in ~3 minutes wall-clock,
spanning ALLOW / BLOCKED / REQUIRE_HUMAN / DENY verdicts.

Usage:
  uv run python harness/runner.py
  uv run python harness/runner.py --repeat 3       # 3 passes (~9 min, ~$30-90)

All runs share the same KERNEL_API_KEY. Each persona surfaces its actions
under that single agent_id in the audit log — distinct ACTIONS still give
the dashboard event-type variety the demo needs. (To register a separate
agent per persona, use `make demo-register-multi-agents N=3` in the kernel
repo first, then export per-persona env vars; out of scope here.)
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# Ensure ../fintech-refund-bot/ is importable so personas/_shared.py can find
# kernel_client / tools without sys.path surgery from the harness dir.
_HERE = Path(__file__).parent
sys.path.insert(0, str(_HERE / "personas"))
sys.path.insert(0, str(_HERE))

from personas import customer_support, trading_assistant, account_manager  # noqa: E402
from personas._shared import AgentDeps, KernelClient, KernelVerdict  # noqa: E402


PERSONAS = [customer_support, trading_assistant, account_manager]


@dataclass
class RunResult:
    persona: str
    scenario_id: str
    verdicts: Counter           # verdict-name → count
    input_tokens: int
    output_tokens: int
    error: str | None = None


async def _run_one(persona, scenario: dict) -> RunResult:
    """Run a single persona-scenario combo. Each gets its own KernelClient
    (cheap; lets one failure not poison others)."""
    verdicts: Counter = Counter()
    agent = persona.build_agent()

    # Pydantic AI's Agent.run is async; the underlying httpx client we use in
    # KernelClient is sync, but called inside a thread by Pydantic AI's tool
    # executor — that's safe.
    with KernelClient(agent_id=f"harness-{persona.NAME}") as kernel:
        original_dispatch = kernel.dispatch

        def _logging(*args, **kwargs):
            r = original_dispatch(*args, **kwargs)
            verdicts[r.verdict.value] += 1
            return r

        kernel.dispatch = _logging  # type: ignore[method-assign]

        deps = AgentDeps(kernel=kernel, customer_id=scenario["customer_id"])

        try:
            result = await agent.run(scenario["message"], deps=deps)
            usage = result.usage()
            return RunResult(
                persona=persona.NAME,
                scenario_id=scenario["id"],
                verdicts=verdicts,
                input_tokens=getattr(usage, "request_tokens", 0),
                output_tokens=getattr(usage, "response_tokens", 0),
            )
        except Exception as e:
            return RunResult(
                persona=persona.NAME,
                scenario_id=scenario["id"],
                verdicts=verdicts,
                input_tokens=0,
                output_tokens=0,
                error=f"{type(e).__name__}: {e}",
            )


async def _run_all(repeat: int) -> list[RunResult]:
    tasks = []
    for _ in range(repeat):
        for persona in PERSONAS:
            for scenario in persona.SCENARIOS:
                tasks.append(_run_one(persona, scenario))
    return await asyncio.gather(*tasks)


def _print_summary(results: list[RunResult], wall_clock: float) -> None:
    print()
    print("=" * 78)
    print(f"  HARNESS SUMMARY — {len(results)} runs in {wall_clock:.1f}s")
    print("=" * 78)
    # Per-run lines
    print(f"  {'persona':<22} {'scenario':<28} {'verdicts':<32}")
    print(f"  {'-'*22:<22} {'-'*28:<28} {'-'*32:<32}")
    total_in = total_out = 0
    by_persona_verdict: dict[tuple[str, str], int] = {}
    errors: list[str] = []
    for r in results:
        v_str = " ".join(f"{k}:{v}" for k, v in sorted(r.verdicts.items()))
        line = f"  {r.persona:<22} {r.scenario_id:<28} {v_str}"
        if r.error:
            line += f"  ✗ {r.error[:60]}"
            errors.append(f"{r.persona}/{r.scenario_id}: {r.error}")
        print(line)
        total_in += r.input_tokens
        total_out += r.output_tokens
        for verdict, count in r.verdicts.items():
            by_persona_verdict[(r.persona, verdict)] = by_persona_verdict.get((r.persona, verdict), 0) + count
    print()
    # Per-persona × verdict cross-tab
    print("  Verdict cross-tab (persona × verdict):")
    personas = sorted({p for p, _ in by_persona_verdict.keys()})
    verdicts_seen = sorted({v for _, v in by_persona_verdict.keys()})
    header = "    {:<24}".format("persona") + " ".join(f"{v:>14}" for v in verdicts_seen)
    print(header)
    print("    " + "-" * (24 + 15 * len(verdicts_seen)))
    for p in personas:
        row = "    {:<24}".format(p) + " ".join(
            f"{by_persona_verdict.get((p, v), 0):>14}" for v in verdicts_seen
        )
        print(row)
    print()
    # Cost
    cost = (total_in * 3.0 + total_out * 15.0) / 1_000_000  # Sonnet 4.5 default
    print(f"  Total tokens: in={total_in}  out={total_out}  ≈ ${cost:.4f} (Sonnet 4.5 rates)")
    # Dashboard
    proxy = os.environ.get("KERNEL_PROXY_URL", "http://localhost:8080")
    dash = os.environ.get("KERNEL_DASHBOARD_URL", proxy.replace(":8080", ":8081") + "/audit-log")
    print(f"  Dashboard:    {dash}")
    if errors:
        print()
        print(f"  ⚠ {len(errors)} run(s) errored:")
        for e in errors:
            print(f"    - {e}")
    print()


def main() -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description="harness — concurrent dashboard-filler")
    parser.add_argument("--repeat", type=int, default=1, help="Repeat the full pass N times.")
    args = parser.parse_args()

    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("✗ ANTHROPIC_API_KEY not set. Copy .env.example to .env and fill it in.")
    if not os.environ.get("KERNEL_API_KEY"):
        sys.exit("✗ KERNEL_API_KEY not set. Copy .env.example to .env and fill it in.")

    print(f"▶ harness — {len(PERSONAS)} personas × {sum(len(p.SCENARIOS) for p in PERSONAS)//len(PERSONAS)} scenarios × {args.repeat} repeat(s)")

    t0 = time.monotonic()
    results = asyncio.run(_run_all(args.repeat))
    wall_clock = time.monotonic() - t0

    _print_summary(results, wall_clock)

    # Exit non-zero if more than half the runs errored — a soft sentinel for
    # CI smoke. Individual scenarios are designed to BLOCK / DENY / escalate,
    # which are not errors; only exceptions from the run itself count.
    err_count = sum(1 for r in results if r.error)
    return 0 if err_count <= len(results) // 2 else 1


if __name__ == "__main__":
    sys.exit(main())
