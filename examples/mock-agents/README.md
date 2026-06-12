# mock-agents — traffic source for Sprint 04 execution-verification demos

Plain-Python mock agents that emulate realistic customer behaviour against the
Kernel proxy. No LLM dependency. Each script is parameterised so a demo
operator can dial volume, divergence rate, and trigger specific reconciliation
scenarios on demand.

> **Status:** Sprint 04 deliverable per
> [`kernel-docs/engineering/specs/execution-verification-v1.md`](../../../kernel-docs/engineering/specs/execution-verification-v1.md) §5
> + [`kernel-docs/engineering/cpo-direction-shift-2026-06-11.md`](../../../kernel-docs/engineering/cpo-direction-shift-2026-06-11.md) §7.
> Real Pydantic + Anthropic-Claude agents replace these 1:1 when ready — the
> action/param shapes here match a real Payment Agent so the swap is contract-stable.

## What's in the box

```
examples/mock-agents/
├── README.md                                 (you are here)
├── mocked-customer-endpoint.py               HTTPS sink — receives the egress, verifies HMAC, logs everything
└── divergence-payment-agent/
    └── payment_agent.py                      Fires issue_refund actions → /v1/agent-action → egress with mutation
```

Both are single files; no `pyproject.toml`, no `uv sync`. The endpoint is
stdlib-only (so QA can run it on any laptop); the agent uses `httpx`.

## Quickstart — clean run end-to-end

In **terminal 1** boot the customer sink:

```bash
cd examples/mock-agents
python3 mocked-customer-endpoint.py --secret demo-secret
# → ▶ mocked-customer-endpoint listening on https://127.0.0.1:9443
```

In **terminal 2** point the agent at it:

```bash
cd examples/mock-agents/divergence-payment-agent
pip install httpx                                  # if not already
python3 payment_agent.py \
    --target-url https://127.0.0.1:9443/webhook \
    --secret demo-secret \
    --api-key "$(cat ../../../tmp/demo-acme-api-key.txt)" \
    --no-verify-tls \
    --volume 50
```

You should see ~46 ALLOWs egress (one of them likely mutated at the default
1-in-50 rate), ~2-3 REQUIRE_HUMANs that don't egress, ~1-2 DENYs that don't
egress. The sink prints one JSON line per request received with
`signature_valid: true|false`. The reconciler (PSE's side) should classify
the mutated egress as `param_drift` / `target_drift` / `action_substitution`.

## Operator dials

| Dial | Flag | Default | What it changes |
|------|------|---------|-----------------|
| **Volume** | `--volume N` | 50 | Number of agent cycles fired |
| **Divergence rate** | `--divergence-rate N` | 50 | 1-in-N mutation rate during `clean` scenario (50 → 2%) |
| **Verdict mix** | `--allow-fraction / --hitl-fraction / --deny-fraction` | 0.92 / 0.05 / 0.03 | Fractions don't have to sum exactly to 1.0 — normalised |
| **Action name** | `--action <name>` | `issue_refund` | Submit a different action label (e.g. `wire_transfer` if your persona's policy only declares that one) |
| **Egress target** | `--target-url <url>` | (required) | Either the Kernel customer_targets relay route (ask PSE for the route name once wired) or the customer-endpoint directly |
| **HMAC secret** | `--secret <s>` | env `MOCK_WEBHOOK_SECRET` | Must match the customer-endpoint's `--secret` |
| **Pacing** | `--rate-per-second N` | 0 (unthrottled) | Throttle to N cycles/sec for a more realistic dashboard |
| **Determinism** | `--seed N` | random | Same seed → same payload sequence |
| **Dry-run** | `--dry-run` | off | Print config + one sample signed payload, don't fire anything |

## Scenario triggers

Each `--scenario` value forces a specific reconciliation outcome — useful for
demoing a single divergence type or for reproducing a QA failure.

| `--scenario` | What every cycle does | Expected reconciler result |
|---|---|---|
| `clean` (default) | Normal verdict mix; mutate at `1-in-divergence-rate` | mostly `match`, occasional drift |
| `param_drift` | Every ALLOW mutates `amount` before signing | every reconciled ALLOW → `param_drift` |
| `target_drift` | Every ALLOW mutates `counterparty` before signing | every reconciled ALLOW → `target_drift` |
| `action_substitution` | Every ALLOW egress uses a different `action` label | every reconciled ALLOW → `action_substitution` |
| `unmatched_execution` | Skip `/v1/agent-action`, fire egress directly (no `X-Kernel-Decision-Id`) | every egress → `unmatched_execution` |
| `approved_not_executed` | Call `/v1/agent-action`, never fire the egress | each ALLOW that wasn't egressed → `approved_not_executed` |

### Examples — one scenario at a time

```bash
# Forced param drift, 20 cycles, deterministic
python3 payment_agent.py --target-url https://127.0.0.1:9443/webhook --secret demo-secret \
  --api-key $API_KEY --no-verify-tls --volume 20 --scenario param_drift --seed 42

# Forced target drift to a sanctioned counterparty list, 20 cycles
python3 payment_agent.py --target-url https://127.0.0.1:9443/webhook --secret demo-secret \
  --api-key $API_KEY --no-verify-tls --volume 20 --scenario target_drift

# Action substitution — agent submits issue_refund, executes bulk_export
python3 payment_agent.py --target-url https://127.0.0.1:9443/webhook --secret demo-secret \
  --api-key $API_KEY --no-verify-tls --volume 20 --scenario action_substitution

# Unmatched executions — egress without a decision_id
python3 payment_agent.py --target-url https://127.0.0.1:9443/webhook --secret demo-secret \
  --api-key $API_KEY --no-verify-tls --volume 20 --scenario unmatched_execution

# Approved but not executed — ALLOWs without follow-through egress
python3 payment_agent.py --target-url https://127.0.0.1:9443/webhook --secret demo-secret \
  --api-key $API_KEY --no-verify-tls --volume 20 --scenario approved_not_executed
```

## Contract notes (for PSE wiring + QA assertions)

1. **`decision_id` source**. The agent reads the `decision_id` field on the
   `/v1/agent-action` ALLOW response and stamps it as the `X-Kernel-Decision-Id`
   header on the egress. Fallback field names (`audit_event_id`, `id`, nested
   in `result.{...}`) are tolerated so the mock doesn't fail closed before the
   field rename is on `main`. Once PSE settles the canonical name, the mock's
   fallback list can be trimmed.

2. **Mutation happens BEFORE the HMAC sign.** This is the load-bearing
   invariant — the executed payload is mutated, then signed, so the reconciler
   sees a *validly-signed-but-divergent* payload. Verified by reading the
   single ordered `_run_cycle` codepath in `payment_agent.py`:
   `_build_payload` → `_call_agent_action` → `_maybe_mutate` → `_fire_egress`
   (which does `json.dumps(...)` once and signs+sends those exact bytes).

3. **HMAC signature shape matches `internal/proxy/webhook.go`.**
   `X-Kernel-Signature: sha256=<lowercase-hex>` over the on-the-wire JSON
   bytes (no re-marshalling between sign and send). The customer endpoint
   verifies in constant time via `hmac.compare_digest`.

4. **Egress destination URL is parameterised.** The architecture choice of
   "does the agent egress directly to the customer URL, or POST to a
   Kernel-side relay route which then signs+forwards?" is PSE's call. Both
   are reachable from the mock today via `--target-url`. Once the relay
   route name is on `main`, the canonical demo command line will point at
   that route; for now it points at `mocked-customer-endpoint.py` directly.

5. **TLS verification is off by default in the agent invocation** (the
   `--no-verify-tls` flag in the quickstart) because the customer endpoint
   uses a self-signed cert. Drop `--no-verify-tls` against a real-cert
   target.

## Realistic distribution numbers (calibration)

With default fractions (`0.92 / 0.05 / 0.03`) and the persona policy on the
running proxy (`wire_transfer ≤ 5000 → ALLOW`, `> 5000 → REQUIRE_HUMAN`),
firing 500 cycles produces approximately:

  Verdicts          ALLOW=460  REQUIRE_HUMAN=25  DENY=15
  Egress fired      460        (REQUIRE_HUMAN/DENY don't egress)
  Divergent egress  ~9         (at default 1-in-50)

If your numbers drift materially (>±3pp on any fraction), check that
`--action` matches the persona's declared actions — otherwise everything
hits `default_deny` (GOV-P-02) and you get 100% DENY.

## Failure-mode toggles on the customer endpoint

| Flag | Effect |
|------|--------|
| `--failure-status 500` | Always return 500. Helps QA test the agent's retry / circuit-breaker behaviour. |
| `--failure-status 401` | Always return 401. Simulates a customer rotating their secret. |
| `--fail-every-n 10` | Return 503 on every 10th request. Realistic flake pattern. |
| `--log-file <path>` | Append per-request JSON to this file (in addition to stdout) so QA can diff against the reconciler's expected divergence list. |

## What this is NOT

- **Not a load test.** Single-process, sync httpx. For 1000+ req/s you want
  a proper load tool, not this. The realistic-dashboard-feeling demos run at
  10–50 req/s; the agent has a `--rate-per-second` knob if you want pacing.
- **Not authoritative on the egress URL contract.** PSE owns the
  Kernel-relay route name. This mock parameterises around it so neither side
  blocks the other.
- **Not a replacement for the real Pydantic agent** at
  `examples/agents-in-action/`. That one runs Claude in the loop and lives
  in a separate audience — technical buyers reviewing the codebase. This
  one runs deterministically and lives for engineers + QA who need
  reproducible traffic.
