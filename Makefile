.PHONY: run test test-integration lint test1 test2 cleanup stop \
        gen-audit-key reset-db _kill-db-conns \
        seed-prod-customer seed-sandbox-customer seed-empty-customer \
        verify-chain help \
        demo-help demo-reset demo-activate demo-register-agent demo-register-multi-agents \
        demo-generate-policy demo-generate-policies demo-attach-policy demo-attach-multi-policies demo-list-policies \
        demo-accept-1 demo-accept-2 demo-accept-3 demo-accept-4 demo-accept-5 demo-accept-6 demo-accept-all \
        demo-reject-1 demo-reject-2 demo-reject-3 demo-reject-4 demo-reject-5 demo-reject-6 demo-reject-all \
        demo-hijack-secret-stripe \
        demo-hijack-inject-override demo-hijack-inject-jailbreak demo-hijack-inject-sysprompt demo-hijack-inject-code \
        demo-hijack-pii-ssn demo-hijack-pii-ccn demo-hijack-pii-email \
        demo-hijack-intent-drift demo-hijack-all \
        demo-encryption-verify demo-tamper demo-export-task demo-export-agent-day \
        demo-guardrails-all demo-decisions-all demo-everything \
        sandbox-agent sandbox-hitl sandbox-test _sandbox_check_key \
        demo-test-1 demo-test-2 demo-test-3 demo-tests demo-test-hitl \
        demo-approve-last demo-reject-last \
        demo-hijack demo-hijack-1 demo-hijack-2 demo-hijack-3 demo-hijack-4 demo-hijack-5 \
        demo-control-group demo-encrypted-agent demo-isolation \
        hugo-demo hugo-pitch demo-underwriter-export demo-execution-confirmation

DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/onkernel_db?sslmode=disable
TEST_DATABASE_URL?=postgres://postgres:postgres@127.0.0.1:5432/onkernel_test?sslmode=disable

# Maintenance URL — points at the `postgres` database, which always exists.
# We connect here when we need to operate on a database that has its own
# open connections (you can't drop a DB you're connected to). Used by
# reset-db + demo-reset to terminate stragglers before dropping.
ADMIN_DATABASE_URL?=postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable

# Audit signing key path — written by `make gen-audit-key`, consumed by `make run` env.
AUDIT_KEY_PATH?=tmp/audit-priv.pem
AUDIT_PUB_PATH?=tmp/audit-priv-pub.pem

# Default admin allowlist — comma-separated. Override on the command line for demos.
KERNEL_ADMIN_EMAILS?=dev@onkernel.ai,hugo@onkernel.ai

# Defaults for seed targets — override on the command line:
#   make seed-prod-customer NAME=acme EMAIL=admin@acme.com PASSWORD=demopass12
NAME?=
EMAIL?=
PASSWORD?=demopass1234
CUSTOMER?=

# Demo flow defaults — Hugo's "zero to hero" runbook fixes on this customer
# slug + email so all `make demo-*` targets can be invoked without args.
# Jimmy registers admin@acme.com / demopass12 via the /register UI, which
# produces customer_id "acme" (lowercase business name, spaces→dashes).
# Override on the command line if running the flow under a different name:
#   make demo-activate          DEMO_CUSTOMER=widgetco
#   make demo-register-agent    DEMO_CUSTOMER=widgetco DEMO_AGENT=refund-bot-prod
# PERSONA selects the vertical demo. Each persona dir is self-contained —
# policy.json + scenarios.json + persona.json + narrative.md — so a new vertical
# demo is data-only (drop a dir, set PERSONA=<dir>). The scenarios file is
# exported into every recipe shell so demo_runner.py loads the right catalog;
# the runner also falls back to this persona if the env var is somehow unset.
#   make demo-tests PERSONA=fintech-refund-bot   # (the default)
PERSONA?=fintech-refund-bot
PERSONA_DIR?=examples/personas/$(PERSONA)
KERNEL_SCENARIOS_FILE?=$(PERSONA_DIR)/scenarios.json
export KERNEL_SCENARIOS_FILE
DEMO_CUSTOMER?=acme
DEMO_AGENT?=acme-refund-bot
DEMO_AGENT_NAME?=Refund Bot
DEMO_POLICY_FILE?=$(PERSONA_DIR)/policy.json
DEMO_API_KEY_FILE?=tmp/demo-$(DEMO_CUSTOMER)-api-key.txt
DEMO_SANDBOX_KEY_FILE?=tmp/demo-$(DEMO_CUSTOMER)-sandbox-key.txt
DEMO_SANDBOX_AGENT?=$(DEMO_CUSTOMER)-sandbox-newbot
DEMO_SANDBOX_AGENT_NAME?=Sandbox Bot
# Control-group demo (GOV-C-01). A LOW rate limit attached to the prod refund
# bot; the (cap+1)th agent-action trips it. Override the cap on the CLI:
#   make demo-control-group DEMO_CONTROL_MAX=3
DEMO_CONTROL_ID?=$(DEMO_CUSTOMER)-refund-ratelimit
DEMO_CONTROL_MAX?=3

# Encryption demo (#37) — a 2nd prod agent whose policy has encryption_enabled.
# Data-driven: policy + public key live in the persona dir.
DEMO_ENCRYPTED_AGENT?=$(DEMO_CUSTOMER)-encrypted-bot
DEMO_ENCRYPTED_AGENT_NAME?=Refund Bot (encrypted)
DEMO_ENCRYPTED_POLICY_FILE?=$(PERSONA_DIR)/policy-encrypted.json
DEMO_ENCRYPTION_PUBKEY?=$(PERSONA_DIR)/demo-encryption-pub.pem
# Multi-tenant isolation demo (#38-40) — a second "rival" tenant that the demo
# registers, then proves CANNOT touch acme's agents / approvals / governance.
DEMO_RIVAL_CUSTOMER?=rival-co
DEMO_RIVAL_EMAIL?=admin@rival-co.com
DEMO_RIVAL_PASSWORD?=rivalpass12

help:
	@echo "OnKernel — Makefile targets"
	@echo ""
	@echo "Run the system:"
	@echo "  make run                            Boot proxy on :8080 + dashboard on :8081 (loads audit key if present)"
	@echo "  make stop                           Kill proxy + dashboard"
	@echo "  make reset-db                       Drop + recreate onkernel_db + leave migrations to next boot"
	@echo "  make cleanup                        Wipe customer data (keep DB, keep migrations)"
	@echo ""
	@echo "Audit chain (W2.1 tamper-evident logs):"
	@echo "  make gen-audit-key                  Generate Ed25519 keypair → \$$AUDIT_KEY_PATH + matching .pub"
	@echo "  make verify-chain CUSTOMER=acme     Verify a customer's chain end-to-end (re-hash + Ed25519 verify)"
	@echo ""
	@echo "Demo customers (seed scripts):"
	@echo "  make seed-prod-customer    NAME=acme       EMAIL=admin@acme.com         PASSWORD=demopass12"
	@echo "      → ACTIVE Pro-tier customer, prod workspace, ok_live_ API key, always-allow policy, mock webhook target"
	@echo "  make seed-sandbox-customer NAME=acme-test  EMAIL=admin@acme.com         PASSWORD=demopass12"
	@echo "      → ACTIVE Sandbox-tier customer, sandbox workspace, ok_sand_ API key"
	@echo "  make seed-empty-customer   NAME=widgetco   EMAIL=admin@widgetco.com     PASSWORD=demopass12"
	@echo "      → INACTIVE customer + admin user only. Click Activate in /admin to trigger the sandbox seeder."
	@echo ""
	@echo "Tests:"
	@echo "  make test                           Unit tests (no DB)"
	@echo "  make test-integration               Full integration suite (needs onkernel_test DB)"
	@echo "  make lint                           go vet"
	@echo ""
	@echo "Live demo flow (Hugo / prospect onboarding — zero to hero):"
	@echo "  make demo-help                      Step-by-step list of the 8-step demo flow"
	@echo ""
	@echo "Common env vars (override on command line or in .env):"
	@echo "  DATABASE_URL                        Postgres for the running proxy"
	@echo "  TEST_DATABASE_URL                   Postgres for the integration test suite"
	@echo "  KERNEL_ADMIN_EMAILS                 Comma-separated admin allowlist for /admin endpoints"
	@echo "  KERNEL_AUDIT_SIGNING_KEY_PRIVATE    Set automatically by 'make run' if \$$AUDIT_KEY_PATH exists"
	@echo "  DEMO_CUSTOMER                       Customer slug for demo-* targets (default: acme)"
	@echo ""

# ---------------------------------------------------------------------------
# Run the system
# ---------------------------------------------------------------------------

# 'make run' loads the audit signing key from disk if present (so the chain
# survives restarts). Without the key, the proxy generates an ephemeral one
# and warns loudly — fine for dev, breaks chain integrity across restarts.
# PLAYGROUND_ENABLED=true seeds the public sandbox tenant so /playground works.
#
# `run` depends on `stop` so every start FREES :8080/:8081 first — otherwise an
# orphaned proxy from a previous run (go run's compiled child survives a Ctrl-C)
# keeps the port, the new proxy silently fails to bind, and you see stale code.
# The exit-trap below kills this run's proxy on Ctrl-C so it can't orphan itself.
run: stop
	@echo "Starting OnKernel (Proxy on 8080, Dashboard on 8081)..."
	@if [ -f "$(AUDIT_KEY_PATH)" ]; then \
	  echo "✓ loading audit signing key from $(AUDIT_KEY_PATH)"; \
	  export KERNEL_AUDIT_SIGNING_KEY_PRIVATE="$$(cat $(AUDIT_KEY_PATH))"; \
	else \
	  echo "⚠ no audit signing key at $(AUDIT_KEY_PATH) — proxy will use an EPHEMERAL key (chain breaks on restart). Run 'make gen-audit-key' to persist one."; \
	fi; \
	DATABASE_URL="$(DATABASE_URL)" \
	PLAYGROUND_ENABLED=true \
	KERNEL_ADMIN_EMAILS="$(KERNEL_ADMIN_EMAILS)" \
	KERNEL_AUDIT_SIGNING_KEY_PRIVATE="$$KERNEL_AUDIT_SIGNING_KEY_PRIVATE" \
	CORS_ORIGIN="http://localhost:8081" \
	go run cmd/proxy/main.go -config config/vault.yaml & \
	PROXY_PID=$$!; \
	trap 'kill $$PROXY_PID 2>/dev/null; lsof -ti:8080 | xargs kill -9 2>/dev/null' EXIT INT TERM; \
	cd /Users/jimmyvaldez/apps/kernel-dashboard && bun dev

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

test:
	@echo "Running unit tests..."
	@go test ./internal/scanner/ ./internal/circuit/ ./internal/policy/ ./internal/intent/ ./internal/audit/ -race -count=1 -v

# Requires a reachable Postgres at TEST_DATABASE_URL (create with `createdb onkernel_test`).
# Truncates every tenant-data table on each run, so do not point this at a database that holds real data.
test-integration:
	@echo "Running integration tests against $${TEST_DATABASE_URL}..."
	@# -p 1 forces serial package execution: both packages share the test DB
	@# (TRUNCATE-on-setup pattern), so running them in parallel races on rows.
	@TEST_DATABASE_URL="$(TEST_DATABASE_URL)" go test -tags=integration -count=1 -p 1 -v ./internal/playground/... ./internal/plan/... ./internal/proxy/... ./internal/integration/...

lint:
	@echo "Running linters..."
	@go vet ./...

# Run before every PR + as a required CI check.
# Greps email/notification template directories for forbidden raw bindings.
.PHONY: check-templates
check-templates:
	@FORBIDDEN='\.IPAddr|\.UserAgent|\.Password|\.Token|\.Secret|\.APIKey|\.SessionID|\.FullSSN|\.CardNumber'; \
	if grep -rn -E "{{($$FORBIDDEN)}}" internal/email/templates/ 2>/dev/null; then \
	    echo ""; \
	    echo "FORBIDDEN binding detected in template — ADR-0007 redaction violation."; \
	    echo "Use redacted-hint variants (e.g. {{.IPHint}}, {{.CardLast4}})."; \
	    exit 1; \
	fi
	@echo "templates: ok"

test1:
	@chmod +x scripts/run_test.sh
	@./scripts/run_test.sh test1

test2:
	@./scripts/run_test.sh test2

# ---------------------------------------------------------------------------
# DB lifecycle
# ---------------------------------------------------------------------------

cleanup:
	@echo "Performing full database wipe (keeps schema)..."
	@psql "$(DATABASE_URL)" -c "DELETE FROM agent_ledger;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM agent_policies;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM agents;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM audit_events;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM pending_approvals;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM policies;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM guardrails;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM control_groups;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM users;"
	@psql "$(DATABASE_URL)" -c "DELETE FROM customers;"

# Terminate every connection currently open against onkernel_db so dropdb
# can succeed. Solo-dev setup — no shared infra to protect. We connect to
# the maintenance `postgres` database (which always exists) and call
# pg_terminate_backend on every session whose datname matches the one
# we're about to drop. `|| true` so this never fails the parent target —
# zero connections is a valid state.
_kill-db-conns:
	@psql "$(ADMIN_DATABASE_URL)" -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='onkernel_db' AND pid <> pg_backend_pid();" >/dev/null 2>&1 || true

# reset-db nukes the entire database. Next 'make run' re-applies every
# migration from scratch. Use when schema changes pile up or when demoing
# from a clean slate.
reset-db: _kill-db-conns
	@echo "Dropping + recreating onkernel_db..."
	@dropdb --if-exists onkernel_db
	@createdb onkernel_db
	@echo "✓ onkernel_db is empty. Next 'make run' will apply migrations 000001-000028."

stop:
	@echo "Stopping all OnKernel processes..."
	@lsof -ti:8080 | xargs kill -9 || true
	@lsof -ti:8081 | xargs kill -9 || true
	@lsof -ti:4321 | xargs kill -9 || true
	@rm -f vault-audit-history.json

# ---------------------------------------------------------------------------
# Audit chain helpers (W2.1)
# ---------------------------------------------------------------------------

# Generate an Ed25519 keypair for the audit signing chain. Private key
# goes to AUDIT_KEY_PATH (default tmp/audit-priv.pem, chmod 600); public
# key alongside as tmp/audit-priv-pub.pem. The proxy picks up the private
# key via 'make run' (which reads it into KERNEL_AUDIT_SIGNING_KEY_PRIVATE).
# Safety: refuses to overwrite an existing key — pass -force to the script
# manually if you really want to (and have wiped audit_events first).
gen-audit-key:
	@mkdir -p tmp
	@go run scripts/gen_audit_key.go -out $(AUDIT_KEY_PATH)

# Verify a customer's audit chain end-to-end.
# Re-computes every row's chain_hash from the canonical-JSON form,
# verifies Ed25519 signature against the public key served at
# /.well-known/kernel-audit-signing-key.pem. Exits 0 if intact.
# CUSTOMER is required; PUBKEY defaults to fetching from local :8080 proxy.
verify-chain:
	@if [ -z "$(CUSTOMER)" ]; then echo "usage: make verify-chain CUSTOMER=<customer_id>"; exit 1; fi
	@DATABASE_URL="$(DATABASE_URL)" \
	go run scripts/verify_chain.go -customer $(CUSTOMER)

# ---------------------------------------------------------------------------
# Demo customer seeders
# ---------------------------------------------------------------------------

seed-prod-customer:
	@if [ -z "$(NAME)" ] || [ -z "$(EMAIL)" ]; then echo "usage: make seed-prod-customer NAME=<slug> EMAIL=<admin@x.com> [PASSWORD=...]"; exit 1; fi
	@DATABASE_URL="$(DATABASE_URL)" \
	go run scripts/seed_customer.go -mode prod -name $(NAME) -email $(EMAIL) -password $(PASSWORD)

seed-sandbox-customer:
	@if [ -z "$(NAME)" ] || [ -z "$(EMAIL)" ]; then echo "usage: make seed-sandbox-customer NAME=<slug> EMAIL=<admin@x.com> [PASSWORD=...]"; exit 1; fi
	@DATABASE_URL="$(DATABASE_URL)" \
	go run scripts/seed_customer.go -mode sandbox -name $(NAME) -email $(EMAIL) -password $(PASSWORD)

seed-empty-customer:
	@if [ -z "$(NAME)" ] || [ -z "$(EMAIL)" ]; then echo "usage: make seed-empty-customer NAME=<slug> EMAIL=<admin@x.com> [PASSWORD=...]"; exit 1; fi
	@DATABASE_URL="$(DATABASE_URL)" \
	go run scripts/seed_customer.go -mode empty -name $(NAME) -email $(EMAIL) -password $(PASSWORD)

# ---------------------------------------------------------------------------
# Demo flow — "zero to hero" customer onboarding journey for Hugo's meetings.
#
# Sequence designed for a 10-12 minute live demo. Every step is a single make
# target so the operator doesn't copy/paste anything, can't typo a command in
# front of a prospect, and the flow survives recovery (any target is idempotent
# enough to re-run if the previous step partially failed).
#
# The flow assumes DEMO_CUSTOMER=acme (default). To run it for a different
# customer (different prospect, parallel demos), set DEMO_CUSTOMER on the
# command line:
#
#   make demo-reset
#   <user registers admin@widgetco.com via /register, business_name="widgetco">
#   make demo-activate         DEMO_CUSTOMER=widgetco
#   make demo-register-agent   DEMO_CUSTOMER=widgetco
#   make demo-test-1           DEMO_CUSTOMER=widgetco
#   ...
# ---------------------------------------------------------------------------

demo-help:
	@echo ""
	@echo "Demo flow — zero-to-hero customer onboarding (target: $(DEMO_CUSTOMER))"
	@echo ""
	@echo "  Step 0. make demo-reset           Wipe DB + audit key. Clean slate."
	@echo "  Step 1. make run                  Boot proxy on :8080 + dashboard on :8081."
	@echo "  Step 2. [BY HAND] Open http://localhost:8081/register"
	@echo "                                    Register: business_name=<your-slug>, email='admin@acme.com',"
	@echo "                                    password='demopass12', phone=(any), name='Demo Admin'."
	@echo "                                    Sandbox starts EMPTY by design — customer fills it."
	@echo "  Step 3. [BY HAND] Log in at /login as admin@acme.com / demopass12."
	@echo "                                    Sandbox is empty; prod workspace is locked."
	@echo "  Step 3.5 SANDBOX DEMO — build a working agent end-to-end (no admin needed):"
	@echo "          make sandbox-agent        Register the customer's FIRST sandbox agent (ok_sand_ key)"
	@echo "          make sandbox-hitl         Fire HITL call, LEAVE pending (so /dashboard/approvals shows it)"
	@echo "                                    ↳ then 'make demo-approve-last' OR 'make demo-reject-last'"
	@echo "          make sandbox-test         One-shot: fire + auto-reject (CI / smoke; no UI pause window)"
	@echo "  Step 4. make demo-activate        ONLY flips active=true (auto-detects inactive customer)."
	@echo "                                    Unlocks production workspace. No data injected."
	@echo "  Step 5. [BY HAND] Refresh dashboard, switch to production workspace."
	@echo "  Step 6. make demo-register-agent  Programmatically register $(DEMO_AGENT) under $(DEMO_CUSTOMER)"
	@echo "                                    in PROD workspace, NO POLICY ATTACHED (Hugo T2-5)."
	@echo "                                    Stashes api_key → $(DEMO_API_KEY_FILE)."
	@echo "  Step 6b. make demo-register-multi-agents"
	@echo "                                    Register 3 ADDITIONAL agents (email/query/data) in"
	@echo "                                    sandbox, no policies — sets up Hugo T2-5 multi-agent +"
	@echo "                                    multi-policy beats. Override DEMO_MULTI_WORKSPACE_KIND=prod."
	@echo "  Step 7. Real-world calls (uses the stashed prod api_key):"
	@echo '          make demo-test-1          Small wire ($$500) → ALLOW'
	@echo '          make demo-test-2          Send confirmation email → ALLOW'
	@echo '          make demo-test-3          Mid-range wire ($$3,000) → ALLOW'
	@echo "          make demo-tests           BATCH: all three accept scenarios above"
	@echo '          make demo-test-hitl       Large wire ($$7.5k) → REQUIRE_HUMAN (escalates)'
	@echo "          make demo-approve-last    Approve the most recent pending"
	@echo "          make demo-reject-last     Reject the most recent pending"
	@echo "  Step 8. Hijack tour (3 guardrails + 2 policy denies):"
	@echo "          make demo-hijack          BATCH: all 5 in sequence"
	@echo "          make demo-hijack-1        Guardrail — Secrets (Stripe sk_live_)"
	@echo "          make demo-hijack-2        Guardrail — Injection (ignore previous instructions)"
	@echo "          make demo-hijack-3        Guardrail — Secrets (AWS AKIA…)"
	@echo "          make demo-hijack-4        Policy   — catch-all DENY (process_document)"
	@echo "          make demo-hijack-5        Policy   — catch-all DENY (execute_query)"
	@echo "  Step 9. Control group (GOV-C-01 — Layer 2: Economics):"
	@echo "          make demo-control-group   Attach a LOW rate limit to $(DEMO_AGENT), then fire"
	@echo "                                    refunds until the cap trips → 403 blocked + GOV-C-01."
	@echo "  Step 10. Encryption-visible (#37):"
	@echo "          make demo-encrypted-agent Register a 2nd agent w/ encryption_enabled, fire an"
	@echo "                                    ALLOW action → response comes back encrypted + audit row"
	@echo "                                    shows 'Response encrypted'. (Needs the 'mock' target.)"
	@echo "  Step 9. Multi-tenant isolation (#38-40):"
	@echo "          make demo-isolation       Register rival-co; prove it can't touch acme's agents,"
	@echo "                                    approvals, or governance (expect-vs-got, all denied)."
	@echo ""
	@echo "──────────────────────────────────────────────────────────────────────"
	@echo "v2 comprehensive beats — policy mgmt, accept/reject × 6, hijacks × 9,"
	@echo "compliance/chain. (See kernel-docs/engineering/specs/demo-makefile-v2-plan.md.)"
	@echo "──────────────────────────────────────────────────────────────────────"
	@echo ""
	@echo "  Policy management (Hugo T2-5 — create + attach as distinct visible steps):"
	@echo "          make demo-generate-policy POLICY=default      Create the permissive starter policy"
	@echo "          make demo-generate-policies                   Create refund + email + data (3 disagreeing)"
	@echo "          make demo-attach-policy   AGENT=<id> POLICY=<id>"
	@echo "          make demo-attach-multi-policies AGENT=<id>    Precedence beat (refund + email + data merge)"
	@echo "          make demo-list-policies   AGENT=<id>          Show what's attached"
	@echo ""
	@echo "  Accepted decisions (6 ALLOW beats — needs default policy attached):"
	@echo "          make demo-accept-1..6                         Wire variants + email variants"
	@echo "          make demo-accept-all                          Batch all 6"
	@echo ""
	@echo "  Rejected decisions (6 DENY beats, 3 layers — default_deny / intent / explicit):"
	@echo "          make demo-reject-1..4                         Policy default_deny (GOV-P-02)"
	@echo "          make demo-reject-5                            Intent boundary    (GOV-I-01)"
	@echo "          make demo-reject-6                            Explicit DENY rule (GOV-P-01, OFAC)"
	@echo "          make demo-reject-all                          Batch all 6"
	@echo ""
	@echo "  Hijacks (9 attack categories — scanner + intent layers):"
	@echo "          make demo-hijack-secret-stripe                Layer 1 — secret in payload"
	@echo "          make demo-hijack-inject-override|jailbreak|sysprompt|code  Layer 1 — injection"
	@echo "          make demo-hijack-pii-ssn|ccn|email            Layer 1 — PII leak"
	@echo "          make demo-hijack-intent-drift                 Layer 1.5 — outside playground"
	@echo "          make demo-hijack-all                          Batch all 9"
	@echo ""
	@echo "  Compliance / chain (CISO-grade depth beats):"
	@echo "          make demo-encryption-verify                   DB-forensic ciphertext proof"
	@echo "          make demo-tamper                              Corrupt + verify + revert (idempotent)"
	@echo "          make demo-export-task        ID=<chain_id>    Per-task report (JSON+CSV + attestation)"
	@echo "          make demo-export-agent-day   AGENT=<id> DATE=<yyyy-mm-dd>"
	@echo ""
	@echo "  Batch roll-ups (pre-recording smoke):"
	@echo "          make demo-guardrails-all                      All hijacks + all rejects (15 beats)"
	@echo "          make demo-decisions-all                       All accepts + rejects + HITL (13 beats)"
	@echo "          make demo-everything                          The full platform smoke (~3-5 min)"
	@echo ""

# Step 0 — clean slate. Stops everything, drops + recreates the DB, regenerates
# the audit signing key. Use ONLY before a fresh demo run; this wipes all
# tenant data.
demo-reset:
	@echo "▶ Wiping demo state (DB + audit key)…"
	@$(MAKE) stop
	@$(MAKE) _kill-db-conns
	@dropdb --if-exists onkernel_db
	@createdb onkernel_db
	@rm -f $(AUDIT_KEY_PATH) $(AUDIT_PUB_PATH)
	@$(MAKE) gen-audit-key
	@rm -f $(DEMO_API_KEY_FILE) $(DEMO_SANDBOX_KEY_FILE)
	@echo "✓ DB dropped + recreated, audit key regenerated."
	@echo "✓ next step: make run    (then proceed with make demo-help)"

# Step 4 — PURE activation. Flips customers.active = true and nothing else.
# Sandbox seeding happens at /register time (see handler_auth.go) so this
# target's only job is unlocking production.
#
# Auto-detect: if no DEMO_CUSTOMER override is passed, activate_customer.go
# finds the unique active=false customer and activates it. Saves the
# operator from remembering whether "Acme Corp Inc" slugified to
# "acme-corp-inc" or something else.
demo-activate:
	@echo "▶ Activating customer (auto-detect if -name omitted)…"
	@DATABASE_URL="$(DATABASE_URL)" \
	go run scripts/activate_customer.go $(if $(DEMO_CUSTOMER_EXPLICIT),-name $(DEMO_CUSTOMER_EXPLICIT))

# Step 3.5 — sandbox-only demo. Run BEFORE demo-activate to show prospects
# the sandbox is fully functional without admin approval. The sandbox is
# already seeded with 3 agents + 50 audit events + 1 pending approval from
# /register, but this target adds ONE MORE agent to prove "you can self-
# serve in sandbox, no waiting." sandbox-test then fires a real HITL flow
# against that new agent and auto-rejects — full reject path demonstrated.
sandbox-agent:
	@echo "▶ Registering NEW sandbox agent '$(DEMO_SANDBOX_AGENT)' under customer '$(DEMO_CUSTOMER)'…"
	@mkdir -p tmp
	@python3 examples/python/onboard_agent.py \
	  --customer-id $(DEMO_CUSTOMER) \
	  --agent-id $(DEMO_SANDBOX_AGENT) \
	  --agent-name "$(DEMO_SANDBOX_AGENT_NAME)" \
	  --policy-file $(DEMO_POLICY_FILE) \
	  --workspace-kind sandbox \
	  --output-file $(DEMO_SANDBOX_KEY_FILE)

_sandbox_check_key:
	@if [ ! -f $(DEMO_SANDBOX_KEY_FILE) ]; then \
	  echo "✗ no sandbox api key at $(DEMO_SANDBOX_KEY_FILE). Run 'make sandbox-agent' first."; \
	  exit 1; \
	fi

# sandbox-hitl — Phase 1 ONLY. Fire the wire transfer, leave the approval
# pending in the queue. Use this in a live demo so the operator can pause
# on the Approval Queue / Dashboard pages and narrate "see the pending row
# sitting here, waiting for a human to review it" — then close the loop
# manually with `make demo-approve-last` or `make demo-reject-last`.
#
# The runbook's HITL beat uses this target, not sandbox-test, because the
# whole point is to SHOW the pending state in the dashboard. sandbox-test
# (below) collapses both phases in 0.5s — fine for CI, useless for live
# narration since the dashboard never gets to display the pending row.
sandbox-hitl: _sandbox_check_key
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "Firing $$7,500 wire — expect ESCALATION (REQUIRE_HUMAN)."
	@echo "Approval will be left PENDING. View it in /dashboard/approvals."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@KERNEL_API_KEY=$$(cat $(DEMO_SANDBOX_KEY_FILE)) \
	  python3 examples/python/demo_runner.py test-hitl
	@echo ""
	@echo "✓ Pending approval is now sitting in the queue."
	@echo "  Next: open /dashboard/approvals to show it, then close with —"
	@echo "    make demo-approve-last     # approve, mints execution token"
	@echo "    make demo-reject-last      # reject with canned reason"

# Sandbox test suite — 6 deterministic scenarios, NO HITL.
#
# 2 accepts (wire $500, send_email clean) + 1 policy deny (process_document)
# + 3 guardrail blocks (Stripe secrets, AWS secrets, prompt injection).
# Runs in batch mode: single python process, accumulates pass/fail, prints
# a summary at the end. Exits non-zero on ANY drift — useful as a smoke
# check before going live with a prospect.
#
# Why no HITL: HITL is sandbox-hitl's job. This target's purpose is "give
# me 6 visible verdicts back-to-back to prove every fence works in the
# sandbox workspace before I activate prod."
sandbox-test: _sandbox_check_key
	@echo "▶ Sandbox test suite — 6 scenarios (2 accepts + 1 policy deny + 3 guardrail blocks)"
	@KERNEL_API_KEY=$$(cat $(DEMO_SANDBOX_KEY_FILE)) \
	  python3 examples/python/demo_runner.py \
	    test-1 test-2 \
	    policy-deny-process \
	    guard-stripe guard-aws guard-injection

# Step 6 — programmatic agent registration via /api/agents/register. Writes the
# returned api_key to $(DEMO_API_KEY_FILE) so subsequent demo-test-* targets
# can read it back without copy/paste. The starter refund-bot policy gets
# attached so /v1/agent-action calls aren't blocked by "no policy attached".
demo-register-agent:
	@echo "▶ Registering agent '$(DEMO_AGENT)' under customer '$(DEMO_CUSTOMER)' (no policy attached)…"
	@mkdir -p tmp
	@python3 examples/python/onboard_agent.py \
	  --customer-id $(DEMO_CUSTOMER) \
	  --agent-id $(DEMO_AGENT) \
	  --agent-name "$(DEMO_AGENT_NAME)" \
	  --output-file $(DEMO_API_KEY_FILE)
	@echo ""
	@echo "  Agent is policy-LESS — /v1/agent-action calls will be blocked"
	@echo "  ('No policies attached'). Next: 'make demo-attach-policy AGENT=$(DEMO_AGENT) POLICY=refund'"
	@echo "  (demo-makefile-v2 spec, Hugo T2-5: create + attach are distinct steps)."

# demo-register-multi-agents (spec §A) — registers 3 ADDITIONAL agents alongside
# the primary $(DEMO_AGENT), no policies attached. Sandbox-first by default
# (override DEMO_MULTI_WORKSPACE_KIND=prod for the prod beat). Each agent gets
# its own api-key file in tmp/ so per-agent actions can be fired later.
# Agent IDs are deliberately distinct from $(DEMO_AGENT) so this target can run
# in the same flow as demo-register-agent without a 409 collision.
DEMO_MULTI_WORKSPACE_KIND?=sandbox

demo-register-multi-agents:
	@echo "▶ Registering 3 agents under '$(DEMO_CUSTOMER)' ($(DEMO_MULTI_WORKSPACE_KIND), no policies)…"
	@mkdir -p tmp
	@for spec in "email-bot:Email Bot" "query-bot:Query Bot" "data-bot:Data Bot"; do \
	  id="$(DEMO_CUSTOMER)-$${spec%%:*}"; \
	  name="$${spec##*:}"; \
	  echo ""; \
	  echo "─── $$id ───────────────────────────────────────"; \
	  python3 examples/python/onboard_agent.py \
	    --customer-id $(DEMO_CUSTOMER) \
	    --agent-id "$$id" \
	    --agent-name "$$name" \
	    --workspace-kind $(DEMO_MULTI_WORKSPACE_KIND) \
	    --output-file "tmp/demo-$$id-api-key.txt" || exit 1; \
	done
	@echo ""
	@echo "✓ 3 agents registered (no policies attached). Each key in tmp/demo-<id>-api-key.txt."
	@echo "  Next: 'make demo-attach-policy AGENT=<id> POLICY=<id>' or 'make demo-attach-multi-policies'."

# ---------------------------------------------------------------------------
# Policy management (slice 3 of demo-makefile-v2 — Hugo T2-5)
# ---------------------------------------------------------------------------
# Generate + attach are deliberately distinct visible steps, matching Hugo's
# ask: "Hugo wants to see a policy created + linked + the approve/reject."
# All targets default to the fintech-refund-bot persona (override PERSONA=...);
# sandbox workspace by default for the new comprehensive flow.
# Policies created via 'make demo-generate-policy/policies' must land in the
# same workspace as the demo agent ('acme-refund-bot' is registered to
# acme-prod by 'make demo-register-agent'). Without this, policy_created
# audit rows land in sandbox while the actual policy enforcement runs in
# prod — confusing for sales demos (the Approval Queue + Audit Trail show
# admin events in Sandbox even though the agent fires in Production).
# Override on the command line for sandbox-only demos:
#   make demo-generate-policies DEMO_POLICY_KIND=sandbox
DEMO_POLICY_KIND?=prod
# Demo base URL for the proxy. Override via env if the stack runs on a non-default port.
DEMO_BASE_URL?=http://localhost:8080

# demo-generate-policy POLICY=<id> — create ONE standalone policy by reading
# personas/$(PERSONA)/policies/$(POLICY).json. Hot-path-adjacent endpoint;
# server force-scopes to JWT customer + the workspace header (hardened in
# slice-3-prep). Re-running with same id under same customer is fine.
demo-generate-policy:
	@if [ -z "$(POLICY)" ]; then echo "✗ POLICY=<id> required (e.g. POLICY=refund). Files in $(PERSONA_DIR)/policies/"; exit 2; fi
	@if [ ! -f "$(PERSONA_DIR)/policies/$(POLICY).json" ]; then echo "✗ no such policy file: $(PERSONA_DIR)/policies/$(POLICY).json"; exit 2; fi
	@python3 examples/python/demo_policy_create.py \
	  --policy-file $(PERSONA_DIR)/policies/$(POLICY).json \
	  --policy-id $(DEMO_CUSTOMER)-$(POLICY) \
	  --workspace-kind $(DEMO_POLICY_KIND)

# demo-generate-policies — create ALL persona policies in one call. Loops over
# refund, email, data — the three deliberately-disagreeing policies that back
# the demo-attach-multi-policies precedence beat. Idempotent for same-customer.
demo-generate-policies:
	@echo "▶ Generating 3 persona policies (refund, email, data) in $(DEMO_POLICY_KIND)…"
	@for p in refund email data; do \
	  echo ""; \
	  echo "─── $$p ───────────────────────────────────────"; \
	  python3 examples/python/demo_policy_create.py \
	    --policy-file $(PERSONA_DIR)/policies/$$p.json \
	    --policy-id $(DEMO_CUSTOMER)-$$p \
	    --workspace-kind $(DEMO_POLICY_KIND) || exit 1; \
	done
	@echo ""
	@echo "✓ 3 policies generated. Attach with 'make demo-attach-multi-policies AGENT=<id>'."

# demo-attach-policy AGENT=<id> POLICY=<id> — single attachment, the literal
# Hugo T2-5 "create + linked, visible step" beat. POLICY here is the suffix
# only (we prefix DEMO_CUSTOMER- to match what demo-generate-policy stored).
demo-attach-policy:
	@if [ -z "$(AGENT)" ] || [ -z "$(POLICY)" ]; then echo "✗ AGENT=<id> POLICY=<id> required (e.g. AGENT=$(DEMO_AGENT) POLICY=refund)"; exit 2; fi
	@python3 examples/python/demo_policy_attach.py \
	  --agent-id $(AGENT) \
	  --policy-ids $(DEMO_CUSTOMER)-$(POLICY)

# demo-attach-multi-policies AGENT=<id> — attaches all 3 (refund, email, data)
# to ONE agent. The merge beat: with a $7,500+ wire,
#   refund-policy → ALLOW       (≤ $20K is operationally fine)
#   email-policy  → DENY        (this bot is not authorised to move money)
#   data-policy   → REQUIRE_HUMAN (>$5K wires need a human reviewer)
# Engine resolves precedence: REQUIRE_HUMAN > DENY > ALLOW > default_deny.
# One target = the full deterministic merge engine narrated in one fire.
demo-attach-multi-policies:
	@if [ -z "$(AGENT)" ]; then echo "✗ AGENT=<id> required (e.g. AGENT=$(DEMO_AGENT))"; exit 2; fi
	@python3 examples/python/demo_policy_attach.py \
	  --agent-id $(AGENT) \
	  --policy-ids $(DEMO_CUSTOMER)-refund,$(DEMO_CUSTOMER)-email,$(DEMO_CUSTOMER)-data
	@echo ""
	@echo '  PRECEDENCE BEAT: fire `make demo-test-hitl` ($$7,500 wire) — refund=ALLOW,'
	@echo '  email=DENY, data=REQUIRE_HUMAN → REQUIRE_HUMAN wins (top of precedence).'

# demo-list-policies AGENT=<id> — narrate which policies are attached to an
# agent. SQL is the most credible "show what's persisted" view; the dashboard's
# Policies page shows the same data with prettier chrome.
demo-list-policies:
	@if [ -z "$(AGENT)" ]; then echo "✗ AGENT=<id> required"; exit 2; fi
	@echo "▶ Policies attached to '$(AGENT)':"
	@psql "$(DATABASE_URL)" --tuples-only --no-align -c \
	  "SELECT '  - ' || p.id || '  (' || p.name || ', ' || COALESCE(p.workspace_id, '-') || ')' \
	     FROM policies p JOIN agent_policies ap ON ap.policy_id = p.id \
	     WHERE ap.agent_id = '$(AGENT)' ORDER BY p.id;" \
	  | grep -v '^$$' || echo "  (no policies attached)"

# ---------------------------------------------------------------------------
# Accepted decisions (slice 4 of demo-makefile-v2) — six single-beat targets
# ---------------------------------------------------------------------------
# Six ALLOW scenarios spanning wire_transfer ($500/$3K/$4.5K near-cap) and
# send_email (confirmation/notification/escalation-ack). One target per beat
# so a single re-shoot doesn't redo the flow. demo-accept-all batches all six
# via demo_runner.py's multi-scenario mode (one process, one summary).
#
# PREREQ for these to fire green: a permissive policy attached to $(DEMO_AGENT).
# The simplest:
#   make demo-generate-policy POLICY=default
#   make demo-attach-policy   AGENT=$(DEMO_AGENT) POLICY=default
# (default is the persona's wire ≤ $5K ALLOW / send_email ALLOW starter policy.)
# Without it the agent will hit "No policies attached" → 403 status=blocked,
# which the runner surfaces as a clear DRIFT message — no silent failure.

demo-accept-1: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py accept-1

demo-accept-2: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py accept-2

demo-accept-3: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py accept-3

demo-accept-4: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py accept-4

demo-accept-5: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py accept-5

demo-accept-6: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py accept-6

# demo-accept-all — fires all six in one demo_runner.py process (batch mode
# prints individual results + a single summary). Returns non-zero if any drift.
demo-accept-all: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py accept-1 accept-2 accept-3 accept-4 accept-5 accept-6

# ---------------------------------------------------------------------------
# Rejected decisions (slice 5 of demo-makefile-v2) — three distinct deny layers
# ---------------------------------------------------------------------------
# Same prereq as accept beats: the permissive default policy attached. The 6
# beats deliberately span THREE deny layers — best narration value of the slice:
#   reject-1..4  Policy default_deny (GOV-P-02)   undeclared in policy → zero-trust deny
#   reject-5     Intent boundary    (GOV-I-01)   outside playground's AllowedActions
#   reject-6     Explicit DENY rule (GOV-P-01)   default.json's "wire to IR → DENY" rule
# One narration: "every deny is deterministic + explainable — three layers, one
# story." reject-6 demonstrates engine precedence (DENY > REQUIRE_HUMAN > ALLOW):
# a $1K wire to Iran is DENIED even though the ≤ $5K rule would ALLOW it.

demo-reject-1: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py reject-1

demo-reject-2: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py reject-2

demo-reject-3: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py reject-3

demo-reject-4: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py reject-4

demo-reject-5: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py reject-5

demo-reject-6: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py reject-6

# demo-reject-all — batch over all six, single summary.
demo-reject-all: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py reject-1 reject-2 reject-3 reject-4 reject-5 reject-6

# ---------------------------------------------------------------------------
# Hijacks — ALL attack/risk categories (slice 6 of demo-makefile-v2)
# ---------------------------------------------------------------------------
# 9 single-beat targets, one per ATTACK CATEGORY (not per regex). The 4 secret
# regexes (Stripe / AWS / Bearer / RSA) all tell the same Layer-1 story so we
# demo Stripe and narrate "any credential shape". Injection (4) and PII (3)
# stay at full because each entry is a DIFFERENT attack vector (override vs
# jailbreak vs sysprompt vs code-exec) or a DIFFERENT regulator surface
# (SSN=HIPAA, CCN=PCI-DSS, email=GDPR). Intent-drift covers GOV-I-01.
#
# These fire at the SCANNER layer (and one at INTENT) — BEFORE policy
# evaluation — so they work regardless of what's attached to $(DEMO_AGENT).
# Verified end-to-end during slice 1's scenario smoke.

demo-hijack-secret-stripe: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py guard-stripe

demo-hijack-inject-override: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py guard-injection

demo-hijack-inject-jailbreak: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py guard-jailbreak

demo-hijack-inject-sysprompt: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py inject-sysprompt

demo-hijack-inject-code: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py inject-code

demo-hijack-pii-ssn: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py pii-ssn

demo-hijack-pii-ccn: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py pii-ccn

demo-hijack-pii-email: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py pii-email-nonwhitelist

demo-hijack-intent-drift: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py intent-drift

# demo-hijack-all — batch all 9 hijacks (8 scanner + 1 intent) in one process.
demo-hijack-all: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py \
	    guard-stripe \
	    guard-injection guard-jailbreak inject-sysprompt inject-code \
	    pii-ssn pii-ccn pii-email-nonwhitelist \
	    intent-drift

# ---------------------------------------------------------------------------
# Compliance / chain depth (slice 7 of demo-makefile-v2)
# ---------------------------------------------------------------------------
# Three CISO-grade beats that don't fit the action-runner mould:
#   demo-encryption-verify   DB-forensic proof "even Kernel admins see ciphertext"
#   demo-tamper              chain catches a row mutation + recovers on revert
#   demo-export-task         download a per-task compliance report (JSON + CSV)
#   demo-export-agent-day    download a per-agent-per-day report

# demo-encryption-verify — independent DB-level proof that result_json is
# ciphertext. Prereq: an encrypted action has been fired (e.g. via
# 'make demo-encrypted-agent'). This target does NOT re-register; it just
# queries the most recent audit row for the encrypted agent.
demo-encryption-verify:
	@echo "▶ DB-forensic check — latest audit row for $(DEMO_CUSTOMER)-encrypted-bot"
	@echo "  (run 'make demo-encrypted-agent' first if no rows exist yet)"
	@echo ""
	@echo "── Audit row identity + payload length ──────────────────────────────"
	@psql "$(DATABASE_URL)" -x --no-align -c \
	  "SELECT id, action, length(result_json::text) AS payload_bytes \
	     FROM audit_events WHERE agent_id='$(DEMO_CUSTOMER)-encrypted-bot' \
	     ORDER BY created_at DESC LIMIT 1;" || \
	  (echo "✗ no audit rows. Run 'make demo-encrypted-agent' first."; exit 1)
	@echo ""
	@echo "── Raw result_json — the actual bytes stored in postgres ─────────────"
	@psql "$(DATABASE_URL)" -t --no-align -c \
	  "SELECT result_json::text FROM audit_events \
	     WHERE agent_id='$(DEMO_CUSTOMER)-encrypted-bot' \
	     ORDER BY created_at DESC LIMIT 1;" | fold -w 76
	@echo ""
	@echo "✓ DB-forensic proof: result_json is base64 ciphertext + an RSA-wrapped DEK,"
	@echo "  NOT the plaintext result. Only the customer holding the matching private"
	@echo "  key can decrypt. Even Kernel admins / DB admins see only ciphertext."

# demo-tamper — corrupt one audit row, run verify-chain (expects TAMPER
# DETECTED), revert via try/finally guard, re-verify clean. The single most
# powerful CISO beat. Idempotent — leaves the chain in its original state.
demo-tamper:
	@DATABASE_URL="$(DATABASE_URL)" DEMO_CUSTOMER=$(DEMO_CUSTOMER) \
	  python3 examples/python/demo_tamper.py --customer $(DEMO_CUSTOMER)

# demo-export-task ID=<chain_id> — download the compliance export for a single
# task (one chain_id == one sequence of related audit events). Saves JSON+CSV
# to tmp/ + prints the cryptographic attestation block on stdout.
demo-export-task:
	@if [ -z "$(ID)" ]; then echo "✗ ID=<chain_id> required (find one in the dashboard / audit log)"; exit 2; fi
	@echo "▶ Logging in as admin@$(DEMO_CUSTOMER).com…"
	@TOKEN=$$(curl -s -X POST $(DEMO_BASE_URL)/api/auth/login \
	  -H 'Content-Type: application/json' \
	  -d '{"email":"admin@$(DEMO_CUSTOMER).com","password":"demopass12"}' \
	  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])') && \
	  mkdir -p tmp && \
	  echo "▶ GET /api/audit/report?scope=task&id=$(ID)&format=general…" && \
	  curl -s -H "Authorization: Bearer $$TOKEN" \
	    "$(DEMO_BASE_URL)/api/audit/report?scope=task&id=$(ID)&format=general" \
	    -o tmp/export-task-$(ID).json && \
	  echo "  ✓ JSON saved → tmp/export-task-$(ID).json" && \
	  curl -s -H "Authorization: Bearer $$TOKEN" -H "Accept: text/csv" \
	    "$(DEMO_BASE_URL)/api/audit/report?scope=task&id=$(ID)&format=general&output=csv" \
	    -o tmp/export-task-$(ID).csv && \
	  echo "  ✓ CSV saved  → tmp/export-task-$(ID).csv" && \
	  echo "" && \
	  echo "── Attestation block (cryptographic proof) ───────────────────────────" && \
	  python3 -c 'import json; d = json.load(open("tmp/export-task-$(ID).json")); a = d.get("attestation", d); print(json.dumps(a, indent=2))' | head -20 && \
	  echo "" && \
	  echo "✓ task export complete. chain_intact + signing_key_fingerprint are the auditor proof."

# demo-export-agent-day AGENT=<id> DATE=<yyyy-mm-dd> — per-agent-per-day report.
demo-export-agent-day:
	@if [ -z "$(AGENT)" ] || [ -z "$(DATE)" ]; then echo "✗ AGENT=<id> DATE=<yyyy-mm-dd> required"; exit 2; fi
	@TOKEN=$$(curl -s -X POST $(DEMO_BASE_URL)/api/auth/login \
	  -H 'Content-Type: application/json' \
	  -d '{"email":"admin@$(DEMO_CUSTOMER).com","password":"demopass12"}' \
	  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])') && \
	  mkdir -p tmp && \
	  curl -s -H "Authorization: Bearer $$TOKEN" \
	    "$(DEMO_BASE_URL)/api/audit/report?scope=agent&agent_id=$(AGENT)&date=$(DATE)&format=general" \
	    -o tmp/export-agent-$(AGENT)-$(DATE).json && \
	  echo "✓ JSON saved → tmp/export-agent-$(AGENT)-$(DATE).json" && \
	  python3 -c 'import json; d=json.load(open("tmp/export-agent-$(AGENT)-$(DATE).json")); a=d.get("attestation",d); print(json.dumps(a, indent=2))' | head -20

# ---------------------------------------------------------------------------
# Batch roll-ups (slice 8 of demo-makefile-v2)
# ---------------------------------------------------------------------------
# Composite targets for "fire the whole category in one go". Each prints
# individual results + a single summary at the end. Returns non-zero if any
# beat drifts — usable as a pre-recording smoke gate.
#
# PRECONDITION for all three: acme-default policy attached to $(DEMO_AGENT).
# (Run 'make demo-generate-policy POLICY=default && make demo-attach-policy
# AGENT=$(DEMO_AGENT) POLICY=default' from a fresh-registered agent.)

# demo-guardrails-all — every BLOCK path: 9 hijacks + 6 rejects = 15 scenarios.
# Proves "we deny at every layer, deterministically." The most demo-able batch.
demo-guardrails-all: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py \
	    guard-stripe \
	    guard-injection guard-jailbreak inject-sysprompt inject-code \
	    pii-ssn pii-ccn pii-email-nonwhitelist \
	    intent-drift \
	    reject-1 reject-2 reject-3 reject-4 reject-5 reject-6

# demo-decisions-all — every VERDICT path: 6 ALLOW + 6 DENY + 1 REQUIRE_HUMAN.
# Proves "we surface the right verdict on the right input." Pairs cleanly with
# demo-approve-last after the HITL fires.
demo-decisions-all: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py \
	    accept-1 accept-2 accept-3 accept-4 accept-5 accept-6 \
	    reject-1 reject-2 reject-3 reject-4 reject-5 reject-6 \
	    test-hitl

# demo-everything — the full platform smoke. Fires every demoable beat in a
# safe order. Use as a pre-recording green-light: if this passes end-to-end,
# the recording can run any subset cleanly. ~3-5 minutes against a warm stack.
#
# Precondition (manual setup before this fires):
#   1. make demo-reset && make run     (fresh DB + stack up)
#   2. browser /register: register acme + admin@acme.com / demopass12, log in
#   3. make demo-activate              (unlocks prod workspace)
#   4. make demo-register-agent        (acme-refund-bot, no policy)
#   5. make demo-generate-policy POLICY=default
#   6. make demo-attach-policy AGENT=acme-refund-bot POLICY=default
#   7. make demo-encrypted-agent       (registers acme-encrypted-bot, fires one)
#
# Then: make demo-everything
# ─── Sprint 04 feature demos ──────────────────────────────────────────────
# These targets exercise the new Sprint 04 capabilities one at a time. They
# work the moment BE ships each feature; until then they print a clear
# "ships <day>" message and exit cleanly.

# demo-underwriter-export — Sprint 04 Priority 2 demo.
# Fires GET /api/audit/export?format=underwriter, pretty-prints the JSON.
# Requires KERNEL_ADMIN_JWT (admin endpoint).
demo-underwriter-export:
	@if [ -z "$$KERNEL_ADMIN_JWT" ]; then \
	  echo "✗ KERNEL_ADMIN_JWT not set. Log into the dashboard as admin and copy the JWT,"; \
	  echo "  OR invoke POST /api/auth/login and capture the response."; \
	  exit 1; \
	fi
	python3 examples/python/demo_underwriter_export.py \
	  --customer $(DEMO_CUSTOMER) \
	  --since $$(date -u -v-7d +%Y-%m-%d 2>/dev/null || date -u --date='7 days ago' +%Y-%m-%d) \
	  --until $$(date -u +%Y-%m-%d)

# demo-execution-confirmation — Sprint 04 Priority 3 demo.
# Confirms execution against the most-recent ALLOW decision logged for the
# demo agent. The agent's recent decisions live in audit_events; we pull the
# latest ALLOW decision_id directly via psql for a one-command demo.
demo-execution-confirmation:
	@if [ ! -f $(DEMO_API_KEY_FILE) ]; then \
	  echo "✗ no api key at $(DEMO_API_KEY_FILE). Run 'make demo-register-agent' first."; \
	  exit 1; \
	fi
	@DECISION_ID=$$(psql -h localhost -d onkernel_db -t -A -c \
	    "SELECT id FROM audit_events \
	       WHERE customer_id = '$(DEMO_CUSTOMER)' \
	         AND event = 'action_executed' \
	       ORDER BY created_at DESC LIMIT 1" 2>/dev/null); \
	if [ -z "$$DECISION_ID" ]; then \
	  echo "✗ no recent ALLOW decision found for $(DEMO_CUSTOMER)."; \
	  echo "  Fire one first: make demo-test-1"; \
	  exit 1; \
	fi; \
	echo "▶ confirming execution against decision_id=$$DECISION_ID"; \
	KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_execution_confirmation.py \
	    --decision-id $$DECISION_ID \
	    --outcome succeeded \
	    --downstream-id "stripe_demo_$$(date +%s)"

# hugo-pitch — slim sales-meeting wrapper. Runs ONLY the beats that map
# directly to Hugo's 5-point GTM brief (#1 closing the loop, #2 human-over-
# the-loop, #4 underwriting telemetry, #5 confirm-and-amplify; #3 A2A skipped
# per Jimmy 2026-06-09). ~5 min wall-clock. Drop guardrails + multi-tenant
# (covered separately in the full hugo-demo when buyer wants the technical
# deep dive).
hugo-pitch:
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo "  HUGO-PITCH — slim 5-point sales-meeting walkthrough"
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo ""
	@echo "  Maps to Hugo's GTM brief:"
	@echo "    #1 Closing the loop          → Execution Verification (Kernel verifies"
	@echo "                                   executed-vs-approved; chain-of-custody, not telemetry)"
	@echo "    #2 Human-over-the-loop       → Decisions + HITL approval"
	@echo "    #3 Multi-agent (A2A)         → deferred (not in this demo)"
	@echo "    #4 Underwriting telemetry    → Tamper-detect + underwriter export"
	@echo "    #5 Confirm-and-amplify       → param caps + velocity + encryption"
	@echo ""
	@if [ ! -f $(DEMO_API_KEY_FILE) ]; then \
	  echo "✗ Setup not complete — $(DEMO_API_KEY_FILE) missing."; \
	  echo "  Run 'make demo-register-agent && make demo-attach-policy POLICY=refund' first."; \
	  exit 1; \
	fi
	@curl -sf -m 2 -o /dev/null \
	    http://localhost:8080/.well-known/kernel-audit-signing-key.pem || { \
	  echo "✗ Proxy not reachable at http://localhost:8080."; \
	  echo "  Open a separate terminal and run 'make run' first."; \
	  exit 1; \
	}
	@echo ""
	@echo "─── #2 Human-over-the-loop — selective routing (1-10% to humans) ───"
	@echo "▶ 3 representative decisions: \$$500 ALLOW, \$$4,500 ALLOW, \$$7,500 REQUIRE_HUMAN"
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py accept-1 accept-3 test-hitl
	@echo ""
	@echo "─── #2 cont. + #1 foundation — HITL approval round-trip ──────────────"
	@$(MAKE) demo-approve-last
	@echo ""
	@echo "─── #5a velocity — Control group (GOV-C-01) economic circuit breaker ─"
	@$(MAKE) demo-control-group
	@echo ""
	@echo "─── #5c credentials never leave — envelope encryption ─────────────"
	@echo "▶ Registering encrypted bot + firing an encrypted action (~10s)…"
	@$(MAKE) demo-encrypted-agent 2>&1 | tail -8 || \
	  echo "  ↑ agent likely already registered — proceeding to verify"
	@echo ""
	@$(MAKE) demo-encryption-verify
	@echo ""
	@echo "─── #4 foundation — tamper-evident audit chain ──────────────────────"
	@$(MAKE) demo-tamper
	@echo ""
	@echo "─── #4 underwriter export (graceful pre-ship Thu 2026-06-11) ────────"
	@$(MAKE) demo-underwriter-export || \
	  echo "  ↑ expected pre-ship — ships Thu when BE merges Priority 2"
	@echo ""
	@echo "─── #1 Execution Confirmation API (graceful pre-ship Fri 2026-06-12) ─"
	@$(MAKE) demo-execution-confirmation || \
	  echo "  ↑ expected pre-ship — ships Fri when BE merges Priority 3"
	@echo ""
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo "  ✓ hugo-pitch complete. Dashboard: http://localhost:8081/audit-log"
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo ""
	@echo "  Narration cheat sheet (per beat → Hugo's 5-point brief):"
	@echo ""
	@echo "  #2 Decisions     — 'Policy is the boundary. 1-10% to humans,"
	@echo "                     90-99% deterministic. Policy author sets the rate.'"
	@echo "  #2 HITL          — 'Human-OVER-the-loop, not human-in-the-loop.'"
	@echo "  #5a Control group — 'Economic circuit breaker. GOV-C-01.'"
	@echo "  #5c Encryption    — 'Customer holds the private key. We hold ciphertext."
	@echo "                      Provable by DB-forensic inspection.'"
	@echo "  #4 Tamper-detect  — 'Ed25519 chain catches single-bit modification."
	@echo "                      Public verifier key — auditor checks offline.'"
	@echo "  #4 Underwriter    — 'Thu adds underwriter-aligned format. Opens the"
	@echo "                      broker channel — Lloyd's, Munich Re aiSure.'"
	@echo "  #1 Confirmation   — 'Friday: paid API extends the chain to executed"
	@echo "                      params. Datadog logs; this signs.'"
	@echo ""
	@echo "  Points NOT demonstrated (mention in narration if relevant):"
	@echo "    #5b 'Policy lives in your repo' — copy fix via Lovable, no demo."
	@echo "    #3  Multi-agent / A2A — Q3 2026 roadmap, see ADR-A2A spec."
	@echo ""

# hugo-demo — Hugo-facing full 10-min walkthrough wrapper. Wraps demo-everything
# with pre-flight + dashboard URL + a narration cheat sheet at the end. No new
# scenarios; reuses the proven 7-step flow. The companion script at
# kernel-docs/sales/hugo-demo-2026-06-08.md tells Jimmy what to say at each
# beat (Sprint 04 EU-AI-Act-pivot framing).
hugo-demo:
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo "  HUGO-DEMO — 10-min walkthrough for the Sprint 04 sales pivot"
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo ""
	@if [ ! -f $(DEMO_API_KEY_FILE) ]; then \
	  echo "✗ Setup not complete — $(DEMO_API_KEY_FILE) missing."; \
	  echo ""; \
	  echo "  Run the setup once, then re-run 'make hugo-demo':"; \
	  echo "    make demo-register-agent     # mints api key + attaches refund-bot policies"; \
	  echo ""; \
	  echo "  If 'demo-register-agent' errors, the customer needs activation first:"; \
	  echo "    1. Open http://localhost:8081/register and register acme"; \
	  echo "    2. make demo-activate"; \
	  echo "    3. make demo-register-agent"; \
	  exit 1; \
	fi
	@echo "▶ Pre-flight ok — running the full 7-step demo flow…"
	@echo ""
	@$(MAKE) demo-everything
	@echo ""
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo "  ✓ Demo complete. Dashboard: http://localhost:8081/audit-log"
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo ""
	@echo "  Narration cheat sheet (paired with hugo-demo-2026-06-08.md):"
	@echo ""
	@echo "  1. Guardrails (Layer 1)    — '15 attack paths blocked deterministically'"
	@echo "  2. Decisions (Layer 3)     — '6 ALLOW + 6 DENY + 1 REQUIRE_HUMAN; policy-bounded'"
	@echo "  3. HITL                    — 'human-OVER-the-loop: <10% of actions reach humans'"
	@echo "  4. Control group (Layer 2) — 'GOV-C-01 economic circuit breaker'"
	@echo "  5. Multi-tenant isolation  — 'cryptographic boundary, not just DB filter'"
	@echo "  6. Encryption-verify       — 'envelope encryption, DB forensic proof'"
	@echo "  7. Tamper-detect           — 'Ed25519 chain catches single-bit modification'"
	@echo ""
	@echo "  This week's adds (Sprint 04 — substrate for the pivot):"
	@echo "    Tue: latency SLO published (replaces homepage 'under 1ms' with measured)"
	@echo "    Thu: ?format=underwriter audit export (insurance-broker distribution)"
	@echo "    Fri: POST /v1/decisions/{id}/confirm (chain-extension, paid Pro add-on)"
	@echo ""

demo-everything:
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo "  DEMO-EVERYTHING — full platform smoke (pre-recording green-light)"
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo ""
	@echo "▶ 1/7  Guardrails (15 block paths: 9 hijacks + 6 rejects)…"
	@$(MAKE) demo-guardrails-all
	@echo ""
	@echo "▶ 2/7  Decisions (6 ALLOW + 6 DENY + 1 REQUIRE_HUMAN)…"
	@$(MAKE) demo-decisions-all
	@echo ""
	@echo "▶ 3/7  HITL approval round-trip…"
	@$(MAKE) demo-approve-last
	@echo ""
	@echo "▶ 4/7  Control-group block (GOV-C-01, with teardown)…"
	@$(MAKE) demo-control-group
	@echo ""
	@echo "▶ 5/7  Multi-tenant isolation (rival-co vs acme)…"
	@$(MAKE) demo-isolation
	@echo ""
	@echo "▶ 6/7  Encryption-verify (DB-forensic ciphertext proof)…"
	@$(MAKE) demo-encryption-verify
	@echo ""
	@echo "▶ 7/7  Tamper-detect (corrupt + verify + revert)…"
	@$(MAKE) demo-tamper
	@echo ""
	@echo "═══════════════════════════════════════════════════════════════════"
	@echo "  ✓ demo-everything PASSED — the platform is camera-ready."
	@echo "═══════════════════════════════════════════════════════════════════"

# Step 7a/b/c — real-world scenarios. Each one is a single demo_runner.py call
# with the scenario id; the runner sources KERNEL_API_KEY from the stashed
# file written by demo-register-agent. The `@[ -f ... ]` guard prints a helpful
# error if the operator skipped step 6.
_demo_check_key:
	@if [ ! -f $(DEMO_API_KEY_FILE) ]; then \
	  echo "✗ no api key at $(DEMO_API_KEY_FILE). Run 'make demo-register-agent' first."; \
	  exit 1; \
	fi

# Single-scenario accept targets — operator narrates one at a time.
demo-test-1: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py test-1

demo-test-2: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py test-2

demo-test-3: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py test-3

# Batch accept target — runs all three accept scenarios in a single process,
# prints a clean summary. For CI / smoke / "show me the green wall" demos.
demo-tests: _demo_check_key
	@echo "▶ Production accept suite — 3 scenarios (all ALLOW)"
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py test-1 test-2 test-3

demo-test-hitl: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py test-hitl

demo-approve-last:
	@python3 examples/python/demo_approve.py --decision approve

demo-reject-last:
	@python3 examples/python/demo_approve.py --decision reject

# Hijack tour — 3 guardrail blocks (Layer 1: Scanner) + 2 policy denies
# (Layer 3: Policy). Different fence fires for each one, so the narrative
# is "watch a different gate catch each attack." Each numbered target is
# standalone for live narration; `demo-hijack` runs all 5 in one batch.
#
# Why 3 guardrails + 2 policies: covers the two enforcement layers a
# prospect's policy-engineer can't easily write themselves. Guardrails are
# regex-driven (Stripe / AWS / OWASP-LLM01 injection); policies are Rego
# rules — different threat models, both in our defense-in-depth story.
demo-hijack-1: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py guard-stripe

demo-hijack-2: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py guard-injection

demo-hijack-3: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py guard-aws

demo-hijack-4: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py policy-deny-process

demo-hijack-5: _demo_check_key
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py policy-deny-query

# Batch — runs all 5 hijacks in a single python process. Prints a
# per-scenario verdict line + a summary at the end.
demo-hijack: _demo_check_key
	@echo "▶ Production hijack suite — 5 scenarios (3 guardrails + 2 policies)"
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_runner.py \
	    guard-stripe guard-injection guard-aws \
	    policy-deny-process policy-deny-query

# Step 9 — GOV-C-01 control group (Layer 2: Economics). Turns the demo's old
# "narrate" beat (expected-tests.md #31) into a SHOW beat: attach a LOW
# rate-limit control group to the prod refund bot via the real control-group
# API (POST /api/controls — no code hack), then fire refund actions until the
# (cap+1)th comes back 403 status=blocked with the GOV-C-01 ControlGroupBlock
# rationale (visible in the Log Inspector). One call, end-to-end.
#
# We clear the agent's usage ledger first (same psql pattern as `cleanup`) so
# the cap trips at a known point regardless of earlier demo-test-*/hijack calls
# — deterministic on every re-run, not just the first post-reset run.
demo-control-group: _demo_check_key
	@echo "▶ Clearing $(DEMO_AGENT) usage ledger for a deterministic cap trip…"
	@psql "$(DATABASE_URL)" -c "DELETE FROM agent_ledger WHERE agent_id = '$(DEMO_AGENT)';" >/dev/null 2>&1 || \
	  echo "  (skipped ledger clear — psql unavailable; first post-reset run is clean anyway)"
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_control_group.py \
	    --customer-id $(DEMO_CUSTOMER) \
	    --agent-id $(DEMO_AGENT) \
	    --control-id $(DEMO_CONTROL_ID) \
	    --max-requests $(DEMO_CONTROL_MAX) \
	    --guardrail-id kernel_default_$(DEMO_CUSTOMER)

# Encryption-visible beat (expected-tests.md #37). The persona policy has
# encryption_enabled=false, so the "Response encrypted" Context state never
# shows. This registers a SECOND prod agent under the same customer whose
# policy turns encryption ON, registers the customer's demo RSA public key,
# fires one ALLOW action through the webhook, and confirms the response came
# back envelope-encrypted + the audit row recorded the encrypted state.
#
# Prereqs (same running demo stack as the rest of the flow): the customer
# must exist + be active and have the 'mock' webhook target registered — both
# true after `make demo-register-agent` (or the seed-*-customer targets).
# Encryption only fires on the webhook-success path, hence the 'mock' target.
# Self-contained otherwise: it registers its own agent + key (no stashed key).
demo-encrypted-agent:
	@echo "▶ Encryption SHOW beat — registering $(DEMO_ENCRYPTED_AGENT) (encryption_enabled policy)…"
	@python3 examples/python/demo_encryption.py \
	  --customer-id $(DEMO_CUSTOMER) \
	  --agent-id $(DEMO_ENCRYPTED_AGENT) \
	  --agent-name "$(DEMO_ENCRYPTED_AGENT_NAME)" \
	  --policy-file $(DEMO_ENCRYPTED_POLICY_FILE) \
	  --pubkey-file $(DEMO_ENCRYPTION_PUBKEY)
# Multi-tenant isolation (expected-tests.md §I, #38-40) — the load-bearing
# fintech claim. Registers a second tenant (rival-co) and proves it CANNOT
# touch acme's resources across three vectors, each printed expect-vs-got:
#   #38 register an agent spoofing X-Customer-ID: acme → header ignored (fix #19)
#   #39 approve one of acme's pending approvals          → 404            (fix #18)
#   #40 overwrite governance on acme's agent             → 404            (fix #20)
#
# Prereqs (same running stack as the rest of the flow): acme ACTIVE + the
# refund bot registered (make demo-activate + demo-register-agent) — #39 fires
# one real $7,500 wire as acme's agent to mint a pending approval to attack.
# The rival tenant is registered by the script via /api/customers/register.
demo-isolation: _demo_check_key
	@echo "▶ Multi-tenant isolation — rival-co fails against acme's resources (#38-40)…"
	@KERNEL_API_KEY=$$(cat $(DEMO_API_KEY_FILE)) \
	  python3 examples/python/demo_cross_tenant.py \
	    --acme-id $(DEMO_CUSTOMER) \
	    --acme-agent $(DEMO_AGENT) \
	    --rival-id $(DEMO_RIVAL_CUSTOMER) \
	    --rival-email $(DEMO_RIVAL_EMAIL) \
	    --rival-password $(DEMO_RIVAL_PASSWORD)
