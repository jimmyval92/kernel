# Local development — running Kernel

Concise operator's guide. If you can read this and run the system without asking, the doc works. Anything confusing or missing → ping PSE.

---

## What's running and where

After `make run`, three things are alive on your Mac:

| Process | Port | What |
|---|---|---|
| Postgres (you already had this) | 5432 | DB `onkernel_db` — schema auto-migrates on proxy boot |
| Kernel proxy (Go binary, `cmd/proxy`) | 8080 | The actual product — SDK endpoints (`/v1/*`), dashboard API (`/api/*`), playground (`/internal/playground-echo`), audit-key well-known (`/.well-known/kernel-audit-signing-key.pem`) |
| Kernel dashboard (Vite dev server) | 8081 | Customer-facing UI at `~/apps/kernel-dashboard`. In dev mode this is Vite's hot-reload server. In production the Go binary serves the built `dist/` via `DASHBOARD_DIST_PATH`. |

`make stop` kills both.

---

## First-time setup (one-off)

```bash
# 1. Make sure Postgres is up + onkernel_db exists.
createdb onkernel_db   # if not already

# 2. Generate the audit signing key (one-time, persists across reboots).
make gen-audit-key
# → writes tmp/audit-priv.pem + tmp/audit-priv-pub.pem.
# 'make run' picks the private key up automatically next time.

# 3. Boot everything.
make run
# → migrations auto-apply (000001 → 000028)
# → playground tenant auto-seeds (12 demo scenarios at /playground)
# → audit chain active — every audit_events row gets chain_seq + chain_hash + Ed25519 signature
```

That's it. Open <http://localhost:8081> for the dashboard, <http://localhost:8080/playground> for the public sandbox demo.

---

## Env vars — what's set, what to set

Most defaults are sane. Override on the command line when you need to.

### Already handled by `make run`

| Var | Default | What it does |
|---|---|---|
| `DATABASE_URL` | `postgres://postgres:postgres@127.0.0.1:5432/onkernel_db?sslmode=disable` | The Postgres the proxy connects to. |
| `PLAYGROUND_ENABLED` | `true` | Seeds the public playground tenant + serves `/playground` routes. |
| `KERNEL_ADMIN_EMAILS` | `dev@onkernel.ai,hugo@onkernel.ai` | Comma-separated email allowlist for `/api/admin/*` endpoints. Override: `make run KERNEL_ADMIN_EMAILS=you@onkernel.ai`. |
| `KERNEL_AUDIT_SIGNING_KEY_PRIVATE` | Loaded from `tmp/audit-priv.pem` if present, else ephemeral | Ed25519 private key for the audit chain. Without it the chain breaks across restarts (loud warning at boot). |

### Set yourself when you need them

| Var | Set when | What it does |
|---|---|---|
| `KERNEL_INTEGRATIONS_KEY` | You want Slack OAuth working | AES-256 key (64 hex chars) for encrypting Slack bot tokens at rest. Boot fail-closes if absent AND any Slack integration row exists. |
| `KERNEL_SLACK_CLIENT_ID` / `_SECRET` / `_SIGNING_SECRET` / `_REDIRECT_URL` | You want Slack approval routing demo'd | OAuth credentials for the Kernel-owned single Slack app. All four needed for the OAuth flow to be reachable. |
| `JWT_SECRET` | Production | HMAC secret for dashboard auth JWTs. Without it, dev mode generates a random one on every boot (tokens invalidate on restart). |
| `CORS_ORIGIN` | Dashboard not at `localhost:3000` | Cross-origin allowlist for `/api/*` endpoints. Defaults to `http://localhost:3000`. |
| `DASHBOARD_DIST_PATH` | Serving production build via Go binary | Path to the built dashboard `dist/`. Defaults to `./dashboard/dist/`. |

---

## Demo customer states

Three Makefile targets create three demo customers at the three lifecycle states. Run them after `make run`.

### Production-ready customer

```bash
make seed-prod-customer NAME=acme EMAIL=admin@acme.com PASSWORD=demopass12
```

Creates:
- Active customer `acme` on the Pro tier
- Admin user (`admin@acme.com` / `demopass12`) — log into the dashboard with these
- Demo agent `acme-demo-bot` in the **prod** workspace
- API key prefixed `ok_live_…` (printed on stdout — save it, bcrypt-only after)
- Always-allow policy + default Kernel scanner guardrail (W1.10 mandatory)
- Webhook target `mock` pointing at the playground echo handler

Test the API key immediately:

```bash
curl -X POST http://localhost:8080/v1/agent-action \
  -H "Authorization: Bearer ok_live_acme_acm_<rest>" \
  -H "Content-Type: application/json" \
  -H "X-Session-Intent: playground" \
  -d '{"action":"send_email","target":"mock","params":{"to":"hi@acme.com","subject":"hello"}}'
```

This produces ~6 audit_events rows with full chain values populated.

### Sandbox-ready customer

```bash
make seed-sandbox-customer NAME=acme-test EMAIL=admin@acme.com PASSWORD=demopass12
```

Same shape as prod but: Sandbox tier, **sandbox** workspace, API key prefixed `ok_sand_…`. Demos the workspace-scoped key namespacing + the Sandbox tier quotas (5k actions/mo, 5 agents, 7-day audit retention).

### Empty customer (admin activation demo)

```bash
make seed-empty-customer NAME=widgetco EMAIL=admin@widgetco.com PASSWORD=demopass12
```

Creates:
- **Inactive** customer (`active=FALSE`)
- Admin user (`admin@widgetco.com` / `demopass12`)
- **No agent, no policy, no target** — just the customer record

To demo the full first-login flow:
1. Log into the dashboard at <http://localhost:8081> as `admin@widgetco.com` / `demopass12`. You see an empty dashboard (no agents, no audit events).
2. Log out, log in as `dev@onkernel.ai` (or whatever's on `KERNEL_ADMIN_EMAILS`).
3. Navigate to `/admin` — `widgetco` appears in the customer table with an **Activate** button (red-flagged because `active=FALSE`).
4. Click Activate. The Activate response surfaces seeded agent API keys (1Password-style click-to-reveal modal).
5. Behind the scenes: `customer.SeedSandbox()` fires → creates 3 demo agents + 2 policies + 50 audit events spread across the last 7 days + 1 pending approval awaiting human review.
6. Log back in as `admin@widgetco.com` → dashboard is populated with realistic test data.

This is the "new paying customer's first day" demo.

---

## Audit chain — tamper-evident demo

The headline compliance feature. Run it tonight to convince yourself it's real.

```bash
# 1. Set up: fresh DB, key, prod customer, fire some traffic.
make reset-db
make gen-audit-key
make run                                                         # in one terminal
make seed-prod-customer NAME=acme EMAIL=admin@acme.com PASSWORD=demopass12
# → save the API key from the output
curl -X POST http://localhost:8080/v1/agent-action \
  -H "Authorization: Bearer <the API key>" \
  -H "Content-Type: application/json" \
  -H "X-Session-Intent: playground" \
  -d '{"action":"send_email","target":"mock","params":{"to":"a@acme.com","subject":"hi"}}'
# repeat 2-3 times for more chain rows

# 2. Verify the chain is intact:
make verify-chain CUSTOMER=acme
# → ✓ chain intact: 18 rows verified for customer "acme", all signatures valid

# 3. Tamper with a row directly in psql (this is what a malicious insider would try):
psql onkernel_db -c "UPDATE audit_events SET result_json = '{\"tampered\":true}'::jsonb WHERE customer_id = 'acme' AND chain_seq = 3"

# 4. Re-verify:
make verify-chain CUSTOMER=acme
# → ✗ TAMPER DETECTED at chain_seq=3
#   expected chain_hash: a8f3...
#   stored   chain_hash: 9c12...
#   event=guardrails_checked action=send_email — most likely a column in this row was mutated post-write.
```

The `verify-chain` script fetches the public key from `http://localhost:8080/.well-known/kernel-audit-signing-key.pem` — the same flow an external auditor would use. **Nothing about the verification requires trusting our infrastructure** — you can re-implement the script in any language using only the published public key and the canonical-JSON form (see `internal/audit/chain.go::CanonicalEntryJSON`).

The full `onkernel-verify` CLI ships as an npm package in W2.8 (next week). This Makefile target is the prototype.

---

## Reset / clean slate

```bash
make cleanup     # wipe customer data, keep DB + schema. Quick way to clear demo customers.
make reset-db    # nuke the whole database. Next 'make run' re-applies every migration. Use when schema piles up.
```

---

## Running tests

```bash
make test                              # unit tests, no DB
make test-integration                  # full suite, needs onkernel_test DB
# Pass count benchmark (Wed 2026-05-27): 92 PASS across 5 packages.
```

If `make test-integration` fails because the test DB doesn't exist:

```bash
createdb onkernel_test
make test-integration
```

The test DB is destroyed + re-migrated on every run.

---

## Common things people miss

- **The dashboard runs on `:8081`, not `:8080`.** :8080 is the proxy (Go binary). :8081 is the Vite dev server. The proxy can ALSO serve the dashboard if you set `DASHBOARD_DIST_PATH`, but that's for production-style runs.
- **`/admin` only shows up in the sidebar if your JWT email is on `KERNEL_ADMIN_EMAILS`.** Otherwise the route renders a "Not an admin" lock card. By default the allowlist is `dev@onkernel.ai,hugo@onkernel.ai`. Set yours via `make run KERNEL_ADMIN_EMAILS=...`.
- **Sandbox vs. playground are not the same thing.** "Playground" is the public anonymous tenant at `/playground` (one shared customer ID = `playground`). "Sandbox" is a per-customer workspace kind (`<customer_id>-sandbox`) used to test against a real customer account before flipping to prod.
- **The audit signing key is sensitive.** `tmp/audit-priv.pem` is chmod 600. Do not commit it. The matching `*-pub.pem` is fine to share — auditors need it to verify chains offline.
- **Self-serve registration (`/api/customers/register`) lands inactive.** This is intentional — admin activation via `/admin` is the canonical path before SDK + billing flows engage. The `seed-prod-customer` and `seed-sandbox-customer` Makefile targets bypass this by force-activating.
- **The chain breaks if you rotate the audit signing key.** Existing rows were signed with the old key; they'll fail verification with the new key. For dev, this is acceptable (run `make reset-db` after `make gen-audit-key -force`). For production, key rotation is a separate procedure documented at `kernel-docs/security/audit-signing-key-rotation.md` (CPO writes).

---

## Where things live

| Thing | Path |
|---|---|
| Backend Go code | `~/go/src/github.com/onkerneldev/kernel/` |
| Dashboard (React/Vite/Tailwind) | `~/apps/kernel-dashboard/` |
| Python SDK | `~/python/kernel-sdk/` |
| TypeScript SDK | `~/js/` |
| Live engineering execution | `~/go/src/github.com/kernel-docs/engineering/{tasks.md,master-roadmap.md,daily/}` |
| Lessons learned (read before any DB-touching PR) | `~/go/src/github.com/onkerneldev/kernel/tasks/lessons.md` |
| Architecture truth + conventions | `~/go/src/github.com/onkerneldev/kernel/AGENT_BRIEFING.md` |

— PSE, last updated W2.1 Day 1 (2026-05-27)
