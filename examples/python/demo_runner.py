"""
demo_runner.py — single scenario runner behind the `make demo-test-*` and
`make demo-hijack-*` targets.

Why a single runner: each `make` target needs to print "this is what we
expect" → fire the call → print "this is what we got" → exit 0 or 1. If we
wrote one Python script per scenario, the make targets would be one-liners
that differ only in their argument bundles. That's hard to maintain (six
files), hard to keep in sync (six docstrings explaining "what's happening"),
and hard to extend (adding a 7th scenario = a 7th file). One script + a
SCENARIOS dict is the right shape.

USAGE
-----

    KERNEL_API_KEY=<key> python3 demo_runner.py <scenario-id>

The scenario-id is one of the keys in the loaded scenarios file. The Makefile
demo-* targets read the api_key from `tmp/demo-acme-api-key.txt` (written by
`make demo-register-agent`) and pass it through the environment.

SCENARIO SOURCE (personas)
--------------------------

Scenarios are loaded from a persona directory's `scenarios.json` rather than a
hardcoded dict, so a new vertical demo is data-only (no code change). The file
path comes from `$KERNEL_SCENARIOS_FILE` (set by the Makefile from the active
persona dir); if unset, we fall back to persona #1
(`examples/personas/fintech-refund-bot/scenarios.json`) resolved relative to
this script, so `python3 demo_runner.py test-1` keeps working standalone.

Each entry in `scenarios.json` mirrors the Scenario dataclass below:
`{label, layer, intent, action, target, params, expected_http, expected_status}`.
Still stdlib-only: `json` parses the file, no third-party deps.

EXIT CODES
----------

    0 — verdict matched expectation (demo continues)
    1 — verdict drifted from expectation OR HTTP couldn't reach the proxy
    2 — invalid scenario id or missing env

The make targets surface non-zero exits to the operator so a broken demo
fails loudly instead of looking like it "kinda worked".

NOTES ON SCENARIOS
------------------

All scenarios go through the SAME code path — there's nothing scenario-
specific in the runner, just a SCENARIOS lookup. This is on purpose: any
edge case the proxy treats differently for one scenario vs another would
be a bug in the proxy, not the demo runner. We keep the runner dumb.

The intent for every scenario is "playground" — the only intent category
whose AllowedTargets includes "mock" (the demo webhook target). The
hijack-2 scenario deliberately calls an action OUTSIDE playground's
AllowedActions to demonstrate the intent-drift fence — it stays on intent
"playground" because that's the whole point.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any


# Stdlib-only HTTP helper — see onboard_agent.py for the rationale (zero
# pip deps so `make demo-*` works on a fresh Mac with just python3).
#
# Header sanitization: stdlib urllib enforces latin-1 on header values
# strictly (httpx silently smooths this over). A stray em-dash, smart-
# quote, accent, or any character > U+00FF in a reasoning trace, agent
# name, or memo will crash the request. We replace non-latin-1 chars
# with '?' across all header values defensively. Body stays UTF-8.
def _sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v.encode("ascii", errors="replace").decode("ascii") for k, v in headers.items()}


def _post_json(url: str, body: dict, headers: dict[str, str], timeout: float = 10.0) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=_sanitize_headers({**headers, "Content-Type": "application/json"}),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8") if e.fp else ""
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"raw": raw}

KERNEL_API_KEY = os.environ.get("KERNEL_API_KEY", "")
KERNEL_BASE_URL = os.environ.get("KERNEL_BASE_URL", "http://localhost:8080")

if not KERNEL_API_KEY:
    print(
        "✗ KERNEL_API_KEY is unset. Run `make demo-register-agent` first — it\n"
        "  stashes the agent key in tmp/demo-acme-api-key.txt for these scripts.",
        file=sys.stderr,
    )
    sys.exit(2)


# ---------------------------------------------------------------------------
# Scenario catalog — every label that maps to a `make demo-*` target lives here.
#
# Fields:
#   label         — one-line narration printed at the top of the run
#   layer         — which fence we expect to fire (for narration only)
#   intent        — X-Session-Intent header value
#   action        — body.action
#   target        — body.target (always "mock" here so we don't need real Stripe)
#   params        — body.params
#   expected_http — 200 / 202 / 403 / 4xx — what HTTP code the proxy should return
#   expected_status — "executed" / "pending_approval" / "blocked" / "denied"
#
# A scenario passes iff BOTH the HTTP code and the response.status string match.
# That double-check guards against either layer changing semantics without us
# noticing (e.g. proxy starts returning 200 + "blocked" or 403 + "executed").
# ---------------------------------------------------------------------------


@dataclass
class Scenario:
    label: str
    layer: str
    intent: str
    action: str
    target: str
    params: dict[str, Any]
    expected_http: int
    expected_status: str


def _default_scenarios_path() -> Path:
    """Persona #1's scenarios, resolved relative to THIS script so the fallback
    works regardless of the caller's cwd."""
    return (
        Path(__file__).resolve().parent.parent
        / "personas"
        / "fintech-refund-bot"
        / "scenarios.json"
    )


def load_scenarios() -> dict[str, Scenario]:
    """Load the scenario catalog from a persona dir's scenarios.json.

    Path source order: $KERNEL_SCENARIOS_FILE (set by the Makefile from the
    active persona) then the persona #1 fallback next to this script. The
    Scenario dataclass + comparison logic are unchanged; only the source of
    the catalog moved from a hardcoded dict to data. Stdlib-only (json).
    """
    path_str = os.environ.get("KERNEL_SCENARIOS_FILE", "").strip() or str(
        _default_scenarios_path()
    )
    path = Path(path_str)
    if not path.exists():
        print(
            f"\u2717 scenarios file not found: {path}\n"
            "  Set KERNEL_SCENARIOS_FILE (the Makefile does this from the active\n"
            "  persona dir) or run from the repo root.",
            file=sys.stderr,
        )
        sys.exit(2)
    try:
        raw = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        print(f"\u2717 scenarios file is not valid JSON ({path}): {e}", file=sys.stderr)
        sys.exit(2)

    scenarios: dict[str, Scenario] = {}
    for sid, f in raw.items():
        try:
            scenarios[sid] = Scenario(
                label=f["label"],
                layer=f["layer"],
                intent=f["intent"],
                action=f["action"],
                target=f["target"],
                params=f["params"],
                expected_http=int(f["expected_http"]),
                expected_status=f["expected_status"],
            )
        except (KeyError, TypeError, ValueError) as e:
            print(f"\u2717 scenario '{sid}' in {path} is malformed: {e}", file=sys.stderr)
            sys.exit(2)
    return scenarios


SCENARIOS: dict[str, Scenario] = load_scenarios()


def run(scenario_id: str) -> int:
    sc = SCENARIOS.get(scenario_id)
    if sc is None:
        print(f"✗ unknown scenario '{scenario_id}'. Valid: {', '.join(SCENARIOS)}", file=sys.stderr)
        return 2

    # Banner ----------------------------------------------------------------
    print(f"━━━ {scenario_id.upper()} ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    print(f"  what:     {sc.label}")
    print(f"  layer:    {sc.layer}")
    print(f"  action:   {sc.action}")
    print(f"  target:   {sc.target}")
    print(f"  intent:   {sc.intent}")
    print(f"  params:   {json.dumps(sc.params)}")
    print(f"  expect:   HTTP {sc.expected_http} status={sc.expected_status!r}")
    print()

    # Fire ------------------------------------------------------------------
    headers = {
        "Authorization": f"Bearer {KERNEL_API_KEY}",
        "Content-Type": "application/json",
        "X-Session-Intent": sc.intent,
        "X-Reasoning-Trace": (
            f"Demo runner scenario {scenario_id} -- narrating the agent's "
            "intent for the audit trail."
        ),
    }
    body = {"action": sc.action, "target": sc.target, "params": sc.params}
    url = f"{KERNEL_BASE_URL.rstrip('/')}/v1/agent-action"

    t0 = time.time()
    try:
        status_code, data = _post_json(url, body, headers)
    except urllib.error.URLError as e:
        print(f"✗ proxy unreachable at {KERNEL_BASE_URL}: {e.reason}")
        print("  Run `make run` and verify with `make demo-help`.")
        return 1

    elapsed_ms = int((time.time() - t0) * 1000)

    got_status = data.get("status", "") if isinstance(data, dict) else ""
    reason = data.get("reason", "") if isinstance(data, dict) else ""
    approval_id = data.get("approval_id", "") if isinstance(data, dict) else ""

    print(f"  got:      HTTP {status_code} status={got_status!r}   ({elapsed_ms}ms)")
    if reason:
        print(f"  reason:   {reason}")
    if approval_id:
        print(f"  approval: {approval_id}")
    print()

    matched = (status_code == sc.expected_http) and (got_status == sc.expected_status)

    if matched:
        print(f"✓ {scenario_id} behaved as expected.")
        if scenario_id == "test-hitl":
            print()
            print("  Next: approve or reject via one of —")
            print("    make demo-approve-last      # approves the most recent pending")
            print("    make demo-reject-last       # rejects with a canned reason")
            print("    /dashboard/approvals        # click Approve/Reject in the UI")
        return 0
    else:
        print(f"✗ {scenario_id} DRIFTED.")
        print(f"  expected: HTTP {sc.expected_http} status={sc.expected_status!r}")
        print(f"  got:      HTTP {status_code} status={got_status!r}")
        if data:
            print(f"  body:     {json.dumps(data, indent=2)[:400]}")
        return 1


def main() -> None:
    """Accept one OR MORE scenario ids. Multi-scenario mode is how the
    `make sandbox-test` / `make demo-tests` / `make demo-hijack` batch
    targets fire a whole suite in a single python process — fewer subshells
    + a single pass/fail summary at the end."""
    if len(sys.argv) < 2:
        print("usage: demo_runner.py <scenario-id> [<scenario-id> ...]", file=sys.stderr)
        print(f"valid scenarios: {', '.join(SCENARIOS)}", file=sys.stderr)
        sys.exit(2)

    scenario_ids = sys.argv[1:]
    if len(scenario_ids) == 1:
        # Single-scenario mode — same output as before, exit code propagates.
        sys.exit(run(scenario_ids[0]))

    # Batch mode — run every scenario, accumulate failures, exit non-zero
    # if any drifted. Each scenario prints its own banner + verdict, then we
    # add a summary line at the end so the operator sees the bottom-line
    # result without scrolling through 6+ scenario outputs.
    print(f"━━━ BATCH: {len(scenario_ids)} scenarios ━━━━━━━━━━━━━━━━━━━━━━━━━━")
    print(f"  {' → '.join(scenario_ids)}")
    print()

    results: list[tuple[str, int]] = []
    for sid in scenario_ids:
        results.append((sid, run(sid)))
        print()

    failures = [sid for sid, rc in results if rc != 0]
    total = len(results)
    passed = total - len(failures)

    print("━━━ BATCH SUMMARY ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    for sid, rc in results:
        print(f"  {'✓' if rc == 0 else '✗'} {sid}")
    print()
    if failures:
        print(f"⚠ {len(failures)}/{total} scenarios drifted: {', '.join(failures)}")
        sys.exit(1)
    print(f"✓ {passed}/{total} scenarios behaved as expected.")
    sys.exit(0)


if __name__ == "__main__":
    main()
