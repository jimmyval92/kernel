# agents-in-action — make targets for the public demo + verification suite.
#
# All targets run from `.` (this directory). They assume `uv venv && uv sync`
# has been run at least once. `make install` does that for you.

.PHONY: install demo verify harness clean help

help:
	@echo "agents-in-action — real LLM agents exercising the Kernel SDK"
	@echo ""
	@echo "Setup (one-time):"
	@echo "  make install         uv venv + uv sync (resolves deps from pyproject.toml)"
	@echo ""
	@echo "Run:"
	@echo "  make demo            fintech-refund-bot, interactive, 6 scenarios"
	@echo "                       (live LLM + live Kernel proxy; ~2-3 min, ~\$0.30-1.20)"
	@echo "  make verify          fintech-refund-bot, silent, asserts expected verdicts"
	@echo "                       (CI-runnable; exit 0 = all expected interventions fired)"
	@echo "  make harness         3-persona warm-up runner — fills the dashboard with"
	@echo "                       30+ realistic events in ~3 min (~\$10-30)"
	@echo ""
	@echo "Cleanup:"
	@echo "  make clean           removes .venv and caches (keeps your .env)"
	@echo ""
	@echo "Prereqs:"
	@echo "  - ANTHROPIC_API_KEY in .env (cp .env.example .env, fill in)"
	@echo "  - KERNEL_API_KEY    in .env (ok_sand_... — mint via 'make sandbox-agent' in the kernel repo)"
	@echo "  - A running Kernel proxy at \$\$KERNEL_PROXY_URL (default http://localhost:8080)"

install:
	@command -v uv >/dev/null || { echo "✗ uv not installed. Install: curl -LsSf https://astral.sh/uv/install.sh | sh"; exit 1; }
	uv venv
	uv sync

demo:
	uv run python fintech-refund-bot/run.py demo

verify:
	uv run python fintech-refund-bot/run.py verify

harness:
	uv run python harness/runner.py

clean:
	rm -rf .venv __pycache__ */__pycache__ */*/__pycache__ */*/*/__pycache__
	rm -rf .pytest_cache .ruff_cache .mypy_cache
