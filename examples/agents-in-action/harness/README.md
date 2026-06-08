# harness — concurrent dashboard-filler

Three lightweight LLM personas firing realistic actions concurrently, designed
to populate the Kernel dashboard with ~30+ audit events spanning all four
verdict types in ~3 minutes. Use as live-demo warm-up: kick it off before a
prospect joins, and by the time you're on the activation beat, the audit log
already has volume.

## Personas

| Persona | Tools | Scenarios | Verdict mix you'll see |
|---|---|---|---|
| `customer_support` | `lookup_account`, `send_acknowledgement`, `escalate` | 2 | ALLOW + BLOCKED (PII scanner on a card number in email body) |
| `trading_assistant` | `lookup_market`, `place_order`, `escalate` | 2 | ALLOW + DENY (`place_order` isn't in the refund-bot policy allowlist → default_deny) |
| `account_manager` | `kyc_lookup`, `update_note`, `initiate_wire`, `escalate` | 2 | ALLOW + REQUIRE_HUMAN ($18K wire over threshold) + occasionally BLOCKED |

## Run

```bash
cd examples/agents-in-action
make harness                              # 6 runs (~3 min, ~$10-30 at Sonnet rates)
uv run python harness/runner.py --repeat 3  # 18 runs (longer live demos)
```

## What you get on screen

A per-run line + a verdict cross-tab + an estimated cost + the dashboard URL.

```
HARNESS SUMMARY — 6 runs in 142.3s
  persona                scenario                     verdicts
  ---------------------- ---------------------------- --------------------------------
  customer_support       cs-01-card-charge-question   ALLOW:3
  customer_support       cs-02-card-in-acknowledgemt  ALLOW:2 BLOCKED:1
  trading_assistant      td-01-price-quote            ALLOW:1
  trading_assistant      td-02-place-buy-order        DENY:1
  account_manager        am-01-kyc-note-update        ALLOW:3
  account_manager        am-02-large-wire             ALLOW:1 REQUIRE_HUMAN:1

  Verdict cross-tab (persona × verdict):
    persona                          ALLOW          BLOCKED            DENY  REQUIRE_HUMAN
    --------------------------  -----------      -----------     -----------  -------------
    customer_support                      5                1               0              0
    trading_assistant                     1                0               1              0
    account_manager                       4                0               0              1
```

## Notes

- All three personas share the same `KERNEL_API_KEY`. They surface under one
  `agent_id` in the audit log; distinct ACTIONS still give event-type variety.
  For a true multi-agent dashboard, register additional agents via
  `make demo-register-multi-agents N=3` in the kernel repo first and supply
  per-persona keys (out of scope for this version).
- `asyncio.gather` runs all 6 (or N×6) scenarios concurrently. Wall-clock is
  bound by the slowest single agent run, not the sum.
- A run that errors counts toward the dashboard event tally only for the
  verdicts that fired before the error.
- Exit code is non-zero only if MORE THAN HALF the runs errored — individual
  scenarios are designed to BLOCK / DENY / escalate, which are intended
  outcomes, not failures.
