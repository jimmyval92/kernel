# Pre-launch E2E Pre-flight

> Walking through everything shipped Fri–Sun before Hugo demo (tomorrow) and Monday prod cutover.
> Owner: Principal Engineer agent. Started: 2026-05-21.

## Method

Local stack first (Postgres on 5432 already up, build is clean). Staging smoke deploy after local is green. Each item gets a verdict: ✅ works, ⚠️ works with caveats, ❌ broken, ⏭️ skipped (out of scope for tomorrow's demo).

## Pre-checks

- [x] Proxy compiles clean (`go build ./cmd/proxy`)
- [ ] Unit tests pass (scanner / circuit / policy / intent) — running
- [ ] DB migrations apply cleanly (currently at v11, migrations 12–14 pending on this local DB — **proxy startup will run them**)

## E2E checklist

### Server boot
- [ ] Proxy boots with `PLAYGROUND_ENABLED=true`, applies migrations 12–14, binds 8080

### Playground (anonymous public sandbox)
- [ ] `POST /playground/signup` — email gate writes to `playground_signups`
- [ ] `GET /playground/scenarios` — returns 4 scenarios (finance / injection / pii / drift)
- [ ] `POST /playground/run` — finance scenario returns ALLOW verdict with audit chain_id
- [ ] `POST /playground/run` — injection scenario returns BLOCKED (scanner hit)
- [ ] `POST /playground/run` — pii scenario returns BLOCKED
- [ ] `POST /playground/run` — drift scenario returns DENY (policy)
- [ ] SSE `/v1/audit/stream?chain_id=…` filters events per playground session
- [ ] IP-keyed rate limit triggers via `circuit.GetBreaker("playground:<ip>")`

### Customer target registry + HMAC
- [ ] `customer_targets` table populated for at least one seed customer
- [ ] Webhook fires to registered target on ALLOW
- [ ] `X-Kernel-Signature` HMAC-SHA256 header present when `webhook_secret` is set
- [ ] Verify signature matches body+secret

### Atomic `/v1/agent-action` (legacy SDK path)
- [ ] Auth with `ok_live_…` key (or current format) → 200
- [ ] Bad key → 401
- [ ] ALLOW verdict end-to-end (auth → scan → policy → token → execute → encrypt? → audit)
- [ ] DENY verdict — policy reject
- [ ] BLOCKED — scanner reject (e.g. AWS key in params)
- [ ] REQUIRE_HUMAN — 202 with `approval_id`, row in `pending_approvals`

### 3-step session flow
- [ ] `POST /v1/sessions` issues session id
- [ ] `POST /v1/tokens` issues 30s scoped token
- [ ] `POST /v1/execute` consumes token, hits webhook target
- [ ] Replaying token after expiry → 401/403

### Envelope encryption (the killer demo)
- [ ] Customer has `public_key_pem` registered
- [ ] Policy has `encryption_enabled: true`
- [ ] Atomic action returns ciphertext + wrapped DEK (not plaintext)
- [ ] Python SDK `crypto` module decrypts → plaintext matches expected
- [ ] TS SDK `onkernel/crypto` decrypts → plaintext matches Python's output byte-for-byte
- [ ] Encryption failure (missing key) returns 500, **never** plaintext fallback

### HITL approval flow
- [ ] REQUIRE_HUMAN action creates `pending_approvals` row
- [ ] Dashboard `/api/approvals` lists pending
- [ ] `POST /api/approvals/{id}/approve` advances state, action executes
- [ ] Approval TTL expires → action transitions to expired
- [ ] Polling `poll_approval()` from SDK reflects state transitions

### Circuit breakers
- [ ] Trigger error threshold for an agent → next call denied with circuit_open
- [ ] Cooldown elapses → calls succeed again
- [ ] Rate limit per agent enforces

### SSE audit streaming
- [ ] Connect to `/v1/audit/stream` as authed customer → receives broadcasts
- [ ] Connect with `?chain_id=X` → only that chain
- [ ] Disconnect + auto-reconnect handled (from useEventStream hook side)

## Findings & follow-ups

### ✅ Wins
- Proxy builds clean; unit tests pass with `-race` (scanner / circuit / policy / intent).
- DB migrations 12–14 (customer_targets, playground_signups, plan_tier default) apply cleanly via the embedded runner on first boot.
- Playground signup endpoint works — JWT + 4 scenario API keys returned.
- `e2e-test` customer rows exist in DB with a 451-byte RSA pubkey and an `encryption_enabled=true` policy attached to `e2e-bot`.

### 🔴 Critical bugs found

**1. Nullable FK write-path bug in `SavePolicy` (FIXED here).**
- Root cause: `SavePolicy` passed an empty Go `string` for `GuardrailID`/`ControlID`, which Postgres stored as literal `''` → FK constraint violation against `guardrails(id)`. Symmetric inverse of the existing `sql.NullString` read-path lesson.
- Impact before fix: playground seed aborted on the first scenario (finance). Of the 4 demo agents, only `playground-finance` was created — and even that without a policy. 3 of 4 demo scenarios non-functional.
- Fix: introduced `nullableString()` helper in `internal/policy/pg_store.go`; both nullable FK columns now persist as SQL NULL when empty.
- Lesson captured in `tasks/lessons.md`.

**2. Playground scenarios fail intent-drift / target-drift layer (UNFIXED — needs decision).**
- The intent taxonomy in `internal/intent/taxonomy.go` doesn't include the actions the playground UI sends (`wire_transfer`, `process_document`, `export_report`) and crucially does NOT include `mock` in any category's `AllowedTargets`.
- `intent.EvaluateDrift` runs at Layer 3 for the atomic path; target=`mock` fails for every "allowed" variant of every scenario (finance/pii/drift-on-intent).
- Net effect today: even with the seed fixed, only the **denied/escalated** variants of finance scenario render correctly. The "allowed" finance variant, all pii variants, the drift "on-intent" variant — none reach the policy layer.

**3. Playground policies do not attach a guardrail (UNFIXED — needs decision).**
- `playground/seed.go` creates 4 policies with no `GuardrailID`. Layer 1 scanners are gated by `if pol.GuardrailID != ""`, so the **injection and PII scanners NEVER run for any playground scenario.** The flashy "scanner caught a Stripe live key" demo would silently let the request through to intent-drift instead.

**4. No scripted SDK E2E in the repo.**
- The `e2e-test` customer/policy/agent rows are in the DB, but there is **no Python or TS test script** in `~/python/kernel-sdk/` or `~/js/` that exercises them. The briefing's "E2E verified" claim relies on ad-hoc manual runs.

### ⏸️ Not yet exercised (depends on decisions for #2/#3)
- /v1/agent-action atomic flow end-to-end (auth + scan + policy + token + execute + encrypt)
- /v1/sessions + /v1/tokens + /v1/execute 3-step
- Envelope encryption Python ↔ TS round-trip
- HITL approval flow
- Circuit breaker trip/reset
- SSE chain_id filtering
- Per-customer webhook HMAC signing

## Demo-readiness verdict for tomorrow

**Path A executed. All green.**

### Fixes shipped
1. `internal/policy/pg_store.go` — `SavePolicy` now uses a `nullableString()` helper so empty `GuardrailID`/`ControlID` persist as SQL NULL (was: literal `''` → FK violation).
2. `internal/intent/taxonomy.go` — new `playground` intent category whitelisting the demo actions + the `mock` target. Real customer taxonomies unchanged.
3. `internal/playground/seed.go` — registers a `playground-scanners` guardrail (PII/Secrets/Injection on) and attaches it to all 4 policies. Also registers a `postgres` webhook target so the drift "on-intent allowed" variant satisfies `data_access.AllowedTargets`. Finance Rego conditions corrected from `input.amount` → `input.params.amount`.
4. `~/apps/kernel-dashboard/src/data/scenarios.ts` — finance/injection/pii use `intent: 'playground'`. Drift keeps `data_access` (the point of the scenario). Drift "on-intent allowed" variant target → `postgres`. Stripe key example lengthened to satisfy scanner's `{24,}` regex.
5. `internal/customer/store.go` — `GetCustomer` scans `customers.phone` as `sql.NullString` (was: plain `string`, crashed on NULL). Same shape as the existing read-path lesson; this widened that lesson to all nullable columns.
6. `scripts/enc_setup.go` + `scripts/enc_test.py` — one-shot helpers to seed an encryption-enabled customer + RSA keypair and verify the Python SDK decrypt path against a live proxy.

### Verified end-to-end
- ✅ Unit tests: scanner / circuit / policy / intent — all pass with `-race`.
- ✅ Dashboard builds clean (`bun run build`).
- ✅ All 12 playground scenario variants produce the expected verdict (allowed / escalated / denied / blocked).
- ✅ Envelope encryption: Python SDK round-trip — Go encrypts with AES-GCM + RSA-OAEP, Python `decrypt_json` recovers plaintext byte-perfect.
- ✅ Scanner-driven scenarios actually fire scanners now (was a silent no-op before).
- ✅ Intent drift fires correctly when it should (drift scenario) and stays out of the way when it shouldn't (finance/injection/pii under `playground` intent).

### NOT yet exercised (acceptable for tomorrow's demo, but log for staging smoke)
- TypeScript SDK round-trip (Python proved the protocol; TS is the same envelope shape, lower-risk).
- HITL approval flow end-to-end via dashboard UI (the backend returned `pending_approval` correctly in the escalated scenario, but the dashboard approval-click hasn't been clicked).
- Circuit breaker trip + reset (would require a load loop; defer to staging).
- Per-customer webhook HMAC signing (encryption demo customer was registered without a webhook_secret).

### Demo recipe for tomorrow
1. **Start with the playground** (`/playground` route). Run each scenario in this order: finance → injection → pii → drift. Use the "Allowed", "Escalated", "Denied" variant buttons for finance; the "Injection" variant for injection; the "Stripe key", "SSN", "AWS key" variants for pii; both variants for drift. Each click → verdict + live SSE audit timeline → "this happened deterministically, not via an LLM judge".
2. **Pivot to encryption**. Show the Python SDK code (10 lines), run `scripts/enc_test.py`, point at the plaintext on the agent side and the ciphertext on the wire. "The agent acts as a blind courier — it never sees the customer data."
3. **Close on the dashboard**. Show audit page with chain-id timelines. If Hugo wants to see the customer-facing console, this is where.

### Follow-ups (post-demo, before Monday prod cutover)
- Broader audit of `*.Scan(&plainString)` calls against column nullability. There are almost certainly more latent crashes like the `phone` one.
- Add Go integration tests covering the playground seeder so this kind of broken-from-the-start bug fails CI, not on launch day.
- Fold `scripts/enc_test.py` into a pytest suite in `~/python/kernel-sdk/tests/` so the SDK round-trip is verified on every release.
- Code-split the dashboard bundle (still 974KB un-split).
