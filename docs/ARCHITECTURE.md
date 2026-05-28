# OnKernel Governance Proxy — Architecture & Developer Reference

> **Module:** `github.com/onkernel/kernel`  
> **Runtime:** Go 1.25+  
> **Database:** PostgreSQL (in-memory fallback for dev)  
> **Entry point:** `cmd/proxy/main.go`

---

## Table of Contents

1. [Overview](#overview)
2. [Core Design Philosophy](#core-design-philosophy)
3. [Repository Layout](#repository-layout)
4. [The 3-Layer Enforcement Model](#the-3-layer-enforcement-model)
5. [Internal Packages](#internal-packages)
6. [Policy Authoring: YAML → Rego Pipeline](#policy-authoring-yaml--rego-pipeline)
7. [Sensitive Data Encryption](#sensitive-data-encryption)
8. [API Reference](#api-reference)
9. [Data Models](#data-models)
10. [Configuration](#configuration)
11. [Database Schema](#database-schema)
12. [OWASP & Compliance Mapping](#owasp--compliance-mapping)
13. [Audit & Telemetry](#audit--telemetry)
14. [Running Locally](#running-locally)
15. [Key Dependencies](#key-dependencies)

---

## Overview

OnKernel is a **deterministic, deny-by-default governance proxy** that sits in the critical path between an autonomous AI agent and any downstream API or service. Every agent action must pass through a 3-layer enforcement pipeline before execution. No action is permitted unless it survives all three layers.

```
Agent ──► [ Layer 1: Guardrails ] ──► [ Layer 2: Control Groups ] ──► [ Layer 3: Policy Engine ] ──► Downstream API
              (Security Scans)            (Economic Limits)              (Business Rules / HITL)
```

---

## Core Design Philosophy

| Pillar | Mechanism |
|--------|-----------|
| **Deny-by-Default** | An agent with no attached policy is always blocked. |
| **Identity & Governance** | Every request must carry a valid API key (`ok_<env>_<tenant>_<agent>_<random>`). |
| **Semantic Firewall** | Agents receive short-lived, single-use scoped tokens — never raw credentials. |
| **Deterministic Safestops** | Sliding-window circuit breakers kill misbehaving agents before damage occurs. |
| **HITL Escalation** | High-risk actions pause execution and queue a supervisor decision. |
| **Immutable Audit Trail** | Every decision (allow, deny, escalate) is persisted with OWASP references. |

---

## Repository Layout

```
kernel/   # github.com/onkerneldev/kernel (legacy folder name: agentvault)
├── cmd/
│   └── proxy/
│       └── main.go          # Server assembly, route registration
├── config/
│   ├── vault.yaml           # Infrastructure config (targets, circuit defaults)
│   ├── guardrails/
│   │   └── standard-security.yaml
│   └── policies/
│       ├── owasp-test-agent.yaml
│       └── support-policy.yaml
├── internal/
│   ├── approval/            # HITL pending-approval queue
│   ├── audit/               # Audit logger, SSE streamer, PG store
│   ├── auth/                # JWT middleware & claims
│   ├── circuit/             # Sliding-window circuit breakers
│   ├── control/             # Economic limit enforcement (Layer 2)
│   ├── customer/            # Multi-tenant business & user management
│   ├── identity/            # Agent registration & API key auth
│   ├── intent/              # Session intent taxonomy & drift detection
│   ├── notification/        # Slack & webhook HITL notifications
│   ├── owasp/               # OWASP/EU AI Act reference mapping
│   ├── plan/                # Action plan manager
│   ├── policy/              # Policy engine (OPA/Rego), loader, PG store
│   ├── proxy/               # HTTP handlers (ProxyHandler)
│   ├── scanner/             # PII, secret & injection regex detection
│   ├── session/             # Session lifecycle & intent binding
│   └── token/               # Scoped single-use token issuance
├── deployments/
│   ├── Dockerfile
│   └── docker-compose.yaml
├── scripts/
│   ├── run_test.sh
│   └── seed_db.go
└── Makefile
```

---

## The 3-Layer Enforcement Model

Every request to `POST /v1/agent-action` (and the legacy token flow) is evaluated in sequence. A failure at any layer terminates the request immediately.

### Layer 1 — Guardrails (Security Scanning)

Implemented in `internal/scanner` + `internal/policy` (`GuardrailSet` config).

Each policy references a `guardrail_id`. The `GuardrailSet` enables up to 5 scanners:

| Scanner | OWASP Ref | What it detects |
|---------|-----------|-----------------|
| **PII** | LLM02 | SSN (`\d{3}-\d{2}-\d{4}`), credit cards, email addresses |
| **Secrets** | LLM02 | Stripe keys (`sk_live/test_*`), AWS access keys (`AKIA*`), Bearer tokens, RSA private keys |
| **Injection** | LLM01 | Prompt injection phrases, jailbreak patterns, system prompt probing |
| **CodeGuard** | LLM02 | Dangerous code patterns (`import os`, `exec(`, `system(`) |
| **Exfiltration** | LLM06 | Requests to domains outside an explicit allowlist |

Secrets and Injection detections are hard blocks (`403 Forbidden`). PII detection is also a hard block by default.

### Layer 2 — Control Groups (Economic Governance)

Implemented in `internal/control`.

Each policy references a `control_id`. The `ControlGroup` enforces three governors:

| Governor | Config field | Description |
|----------|-------------|-------------|
| **Quota** | `quota.max_requests / window_seconds` | Rate limiting per agent per time window |
| **Budget** | `budget.max_amount / currency / period` | Maximum spend per period |
| **Circuit** | `circuit.error_threshold / cooldown_seconds` | Trips if errors exceed threshold in window |

Failure returns `control_blocked` event + `403 Forbidden`.

### Layer 3 — Policy Engine (Business Rules + HITL)

Implemented in `internal/policy` using **Open Policy Agent (OPA)**.

Policies are stored in PostgreSQL and compiled on-demand to **Rego** modules. The engine evaluates three possible verdicts:

| Verdict | HTTP Response | Behaviour |
|---------|---------------|-----------|
| `ALLOW` | `200` | Scoped token issued; execution proceeds |
| `REQUIRE_HUMAN` | `202 Accepted` | Action queued as pending approval; agent must poll |
| `DENY` | `403 Forbidden` | Hard block; reason logged |
| _(no match)_ | `403 Forbidden` | Default deny |

**Rego compilation** — every `AgentPolicy.Rules[]` entry is compiled to:

```rego
package kernel.policy

effects["ALLOW"] {
    input.match.action == "initiate_refund"
}

effects["REQUIRE_HUMAN"] {
    input.match.action == "initiate_refund"
    input.params.amount >= 50
}
```

---

## Internal Packages

### `internal/identity`

Manages agent registration and API key authentication.

**Key types:**
- `Agent` — `{ID, CustomerID, Name, AllowedActions, DeniedActions, KeyHash}`
- `AgentStore` interface — `Authenticate(apiKey)`, `Register(agent, customerID)`, `ListByCustomer(customerID)`
- `InMemoryAgentStore` — dev fallback
- `PgAgentStore` — production PostgreSQL store

**API key format:**
```
ok_<env>_<tenantShort4>_<agentShort3>_<20hexChars>
```
Keys are hashed with **bcrypt** and never stored in plaintext.

---

### `internal/policy`

The core governance engine.

**Types:**
- `GuardrailSet` — Layer 1 scanner configuration
- `ControlGroup` — Layer 2 economic limits
- `AgentPolicy` — Layer 3 rules (`[]ABACRule`)
- `ABACRule` — `{Action, Condition (Rego expression), Verdict}`
- `Engine` — in-memory cache + OPA evaluator + PG-backed store
- `EvaluationResult` — `{Approved bool, Verdict string, DenialReason string}`

**Engine methods:**

| Method | Description |
|--------|-------------|
| `RegisterPolicy(p)` | Persist + cache a policy |
| `AttachPolicy(agentID, policyID)` | Link policy to agent, recompile Rego |
| `Evaluate(ctx, agentID, action, params)` | Run OPA query, return verdict |
| `RegisterGuardrail(gr)` | Persist + cache guardrail set |
| `RegisterControlGroup(cg)` | Persist + cache control group |

> See [Policy Authoring: YAML → Rego Pipeline](#policy-authoring-yaml--rego-pipeline) for the full authoring lifecycle including Blueprints.

---

### `internal/proxy`

All HTTP handler logic lives in `ProxyHandler`.

**Dependencies injected at construction:**

```go
type ProxyHandler struct {
    Engine         *policy.Engine
    AgentStore     identity.AgentStore
    TokenStore     *token.TokenStore
    TargetMap      map[string]string       // name → webhook URL
    CircuitManager *circuit.Manager
    ApprovalStore  approval.ApprovalStore
    SessionStore   *session.Store
    ControlStore   control.Store
    PlanManager    *plan.Manager
    CustomerStore  *customer.Store
    NotifService   *notification.Service
}
```

---

### `internal/circuit`

Sliding-window circuit breakers per agent.

**`Breaker` state machine:**

```
[closed] ──(errors >= threshold OR spend >= limit)──► [open]
  ▲                                                      │
  └──────────── (cooldown expired) ──────────────────────┘
```

**Default thresholds (from `main.go`):**

```go
ErrorThreshold:  5
WindowSeconds:   60
CooldownSeconds: 300
RateLimitHourly: 1000
```

`Manager` creates and owns one `Breaker` per agent ID on demand. `GetStatus()` returns `map[agentID]bool` (true = open/tripped).

---

### `internal/session`

Sessions bind an agent to a declared **intent** for a TTL (default 60 min). All token requests within a session must conform to actions/targets permitted by that intent category.

**Intent Drift Detection (`internal/intent`):**

Five intent categories are defined in `Taxonomy`:

| Key | Name | Risk |
|-----|------|------|
| `financial` | Financial Operations | high |
| `data_access` | Data Access & Queries | medium |
| `communication` | Communication & Messaging | medium |
| `infrastructure` | Infrastructure Management | high |
| `code` | Code & Repository Operations | low |

`EvaluateDrift(intent, action, target)` returns false if the action or target falls outside the declared category's allowlist.

---

### `internal/token`

Issues single-use, short-lived scoped tokens (TTL: **30s** for agent flow, **60s** for HITL-approved).

```go
type Scope struct {
    ChainID  string
    Action   string
    Target   string   // maps to TargetMap webhook
    Amount   float64
    Currency string
    Params   map[string]interface{}
}
```

`GetAndConsume(id)` is atomic — a token can only be redeemed once.

---

### `internal/approval`

HITL (Human-in-the-Loop) approval queue.

**`Request` states:** `pending` → `approved` / `denied` / `expired`

- `CreatePending(...)` — enqueues action for human review
- `Finalise(id, approved, tokenID)` — records decision, issues token if approved
- `StartTimeoutWorker()` — background goroutine that expires stale approvals

---

### `internal/audit`

Centralised, immutable audit log.

**`AuditEntry` key fields:**

```go
ID             string                      // UUID
CustomerID     string
ChainID        string                      // Ties all events in one request chain
Event          Event
AgentID        string
Action         string
Amount         float64
ReasoningTrace string
Alternatives   []map[string]interface{}    // Counterfactual evaluation results
DurationMs     int64
Tags           []string
References     []owasp.Reference           // Auto-populated OWASP/EU AI Act refs
DecisionSource string                      // "kernel" or "manual"
Approver       string
```

**Audit event catalogue:**

| Event | Meaning |
|-------|---------|
| `token_issued` | Policy approved, scoped token created |
| `token_denied` | Auth or policy rejection |
| `action_executed` | Downstream webhook call completed |
| `policy_denial` | OPA returned DENY |
| `blocked` | Injection/secret hard block |
| `escalated` | REQUIRE_HUMAN triggered |
| `approved` / `rejected` | Human supervisor decision recorded |
| `circuit_trip` | Circuit breaker opened |
| `intent_drift` | Action fell outside session intent |
| `pii_detected` | PII found in parameters |
| `secret_blocked` | Credential found in parameters |
| `anomaly_detected` | Secondary signal raised |
| `agent_registered` | New agent created |
| `policy_attached` | Policy linked to agent |

**SSE streaming:** `audit.GlobalStreamer` broadcasts each `AuditEntry` to dashboard clients via `GET /api/events`.

---

### `internal/scanner`

Stateless regex-based analyser. `AnalyzeParams(params, path)` walks the entire params tree recursively and returns three violation slices: secrets, PII, injections.

---

### `internal/owasp`

Maps audit events to formal compliance references. Auto-populated by `audit.Log()`:

| Trigger | References emitted |
|---------|--------------------|
| `policy_denial` | OWASP LLM06, EU AI Act Art. 14 |
| `pii_detected` | OWASP LLM02, EU AI Act Art. 10 |
| `blocked` (injection) | OWASP LLM01, AIUC-1 GOV-S-01 |
| `secret_blocked` | OWASP LLM02, AIUC-1 GOV-D-02 |
| `control_blocked` | OWASP LLM06, AIUC-1 GOV-E-01 |
| `circuit_trip` | OWASP LLM04, AIUC-1 GOV-A-04 |

---

### `internal/notification`

HITL notifications on approval escalation.

- `NotifyHITL(webhookURL, authToken, req)` — generic webhook POST
- `NotifySlack(webhookURL, req)` — Slack Block Kit formatted message with "View in Dashboard" button

---

### `internal/customer`

Multi-tenant store. Each customer (business) owns agents, policies, guardrails, and control groups. Users within a customer are JWT-authenticated via `internal/auth`.

---

### `internal/auth`

JWT middleware (`AuthMiddleware`) that:
1. Extracts `Authorization: Bearer <jwt>` header
2. Validates signature and expiry
3. Injects `customerID` and `email` into request context

---

## API Reference

### Agent / Execution Endpoints (Agent-facing)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/v1/sessions` | API Key | Create session, bind intent |
| `POST` | `/v1/tokens` | API Key | Token exchange (legacy 3-step flow) |
| `POST` | `/v1/execute` | `X-Token-ID` header | Execute a scoped token against webhook |
| `POST` | `/v1/agent-action` | API Key | **Unified endpoint** — full pipeline in one call |
| `GET` | `/v1/approvals/{id}` | None | Poll approval status |

### Dashboard / Management Endpoints (JWT-authenticated)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/customers/register` | Register a new business tenant |
| `POST` | `/api/auth/login` | Login, receive JWT |
| `GET` | `/api/auth/me` | Current user info |
| `POST/GET` | `/api/agents` | Create agent / list agents with policies |
| `POST` | `/api/agents/register` | Agent self-registration |
| `POST` | `/api/agents/{id}/policies` | Attach policy to agent |
| `POST` | `/api/agents/{id}/governance` | Update agent governance config |
| `POST/GET` | `/api/policies` | Create / list policies (tenant-scoped) |
| `GET` | `/api/policies/raw` | Policies as YAML text (Policy Explorer) |
| `POST` | `/api/guardrails` | Create guardrail set |
| `POST` | `/api/controls` | Create control group |
| `GET` | `/api/approvals` | List pending HITL approvals |
| `POST` | `/api/approvals/decision` | Approve or reject a pending action |
| `GET` | `/api/audit` | Audit log for tenant |
| `GET` | `/api/audit/get?id=` | Single audit entry by ID |
| `POST` | `/api/audit/tag?id=&tag=` | Toggle tag on audit entry |
| `GET` | `/api/telemetry/kpis?days=` | Allow/deny/blocked/human counts |
| `GET` | `/api/telemetry/volume?days=` | Decision volume time series |
| `GET` | `/api/governance/stats` | Governance statistics per agent |
| `GET` | `/api/system/blueprint` | Guardrail + control schemas |
| `GET` | `/api/circuit/status` | Circuit breaker states |
| `POST` | `/api/circuit/reset?id=` | Manually reset a tripped breaker |
| `POST/GET` | `/api/customers/team` | Create user / list team |
| `POST` | `/api/customers/team/delete` | Delete team user |
| `POST` | `/api/customers/theme` | Update dashboard theme |
| `GET` | `/api/events` | SSE stream of real-time audit events |
| `GET` | `/health` | Liveness check |

### Request Headers

| Header | Purpose |
|--------|---------|
| `Authorization: Bearer <key_or_jwt>` | API key (agents) or JWT (dashboard) |
| `X-Agent-Key` | Alternate API key placement |
| `X-Agent-ID` | Agent identity for `/v1/execute` |
| `X-Token-ID` | Scoped token to consume at `/v1/execute` |
| `X-Session-Intent` | Intent category for atomic `/v1/agent-action` requests |
| `X-Session-Id` | Reuse existing session |
| `X-Reasoning-Trace` | Chain-of-thought trace for audit |
| `X-Customer-ID` | Customer override for self-registration |

---

## Data Models

### AgentActionRequest

```json
{
  "action": "initiate_refund",
  "target": "stripe",
  "params": { "amount": 25.00, "currency": "EUR" },
  "reasoning_trace": "Customer requested refund for order #1234",
  "alternatives": [
    { "action": "get_balance", "reason": "Check balance first" }
  ],
  "calling_context": {
    "caller_agent_id": "orchestrator-agent",
    "session_id": "uuid",
    "chain_depth": 1
  }
}
```

### AgentActionResponse

```json
{
  "status": "executed",
  "approval_id": "uuid",
  "token_id": "uuid",
  "result": {},
  "reason": "policy_denial",
  "violations": [],
  "message": "Human confirmation required."
}
```

> `status` values: `executed` | `pending_approval` | `denied` | `blocked`

### API Key Format

```
ok_live_acme_inv_a3f9c2b1d4e5f6a7b8c9d0e1
│   │    │     │   └─ 20 random hex chars
│   │    │     └─── first 3 chars of agent ID
│   │    └──────── first 4 chars of tenant ID
│   └───────────── environment (live | test)
└───────────────── "ok" prefix
```

---

## Configuration

### `config/vault.yaml`

```yaml
server:
  port: 8080

targets:
  swan: "${TARGET_SWAN_URL}"
  stripe: "${TARGET_STRIPE_URL}"
  postgres: "${TARGET_POSTGRES_URL}"

circuit_breaker:
  defaults:
    error_threshold: 10
    window_seconds: 300
    cooldown_seconds: 60

audit:
  retention_days: 7
  output: "file"
  file_path: "./data/audit.jsonl"

tokens:
  default_ttl: "30s"
  store: "memory"
```

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `DATABASE_URL` | ✅ | PostgreSQL connection string |
| `DASHBOARD_DIST_PATH` | No | Path to compiled dashboard static files |
| `TARGET_SWAN_URL` | No | Swan.io webhook target URL |
| `TARGET_STRIPE_URL` | No | Stripe webhook target URL |
| `VAULT_MASTER_KEY` | No | 32-byte AES-GCM master key |
| `PORT` | No | Server port (default: 8080) |

---

## Database Schema

| Table | Package | Description |
|-------|---------|-------------|
| `customers` | `customer` | Tenant business records |
| `users` | `customer` | JWT-authenticated dashboard users |
| `agents` | `identity` | Registered agents per customer |
| `policies` | `policy` | Agent policies (rules, guardrail/control refs) |
| `agent_policies` | `policy` | Agent ↔ Policy junction table |
| `guardrails` | `policy` | GuardrailSet records |
| `control_groups` | `policy` | ControlGroup records |
| `agent_ledger` | `control` | Per-agent action/spend tracking |
| `audit_events` | `audit` | Immutable event log |
| `pending_approvals` | `approval` | HITL queue with status tracking |

```bash
# Full wipe (dev only)
make cleanup
```

---

## OWASP & Compliance Mapping

| OWASP LLM Risk | Enforced by | Mechanism |
|----------------|-------------|-----------|
| **LLM01** Prompt Injection | `scanner` | Regex detection of injection phrases |
| **LLM02** Sensitive Info Disclosure | `scanner` | PII & secret regex scan |
| **LLM04** Denial of Service | `circuit` | Sliding-window error/spend breaker |
| **LLM06** Excessive Agency | `policy`, `intent`, `control` | ABAC rules, intent drift detection, budget caps |

**EU AI Act:** Art. 10 (Data Governance), Art. 14 (Human Oversight).  
**AIUC-1 controls:** GOV-S-01, GOV-D-02, GOV-E-01, GOV-A-04.

---

## Audit & Telemetry

### Real-time Events

Connect to `GET /api/events` (SSE) to receive a live stream of every `AuditEntry`:
```
data: {"id":"...","event":"token_issued","agent_id":"..."}
```

### KPI Endpoint

```
GET /api/telemetry/kpis?days=1
```
```json
{
  "allow_count": 142,
  "deny_count": 8,
  "blocked_count": 3,
  "require_human_count": 5,
  "pending_approvals": 2
}
```

---

## Running Locally

### Prerequisites

- Go 1.25+
- PostgreSQL on `127.0.0.1:5432` with database `onkernel_db`
- Node.js / bun (dashboard)

### Steps

```bash
# 1. Set environment
cp .env.example .env.development
export DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/onkernel_db?sslmode=disable"

# 2. Start proxy + dashboard
make run
# Proxy:     http://localhost:8080
# Dashboard: http://localhost:8080/dashboard/

# 3. Smoke tests
./scripts/test-happy-path.sh       # €22.50 refund → auto-approved
./scripts/test-circuit-breaker.sh  # 5 rapid errors → circuit trips
./scripts/test-approval-flow.sh    # €99.99 refund → REQUIRE_HUMAN

# 4. Reset a tripped circuit
curl -X POST "http://localhost:8080/api/circuit/reset?id=<agent-id>"
```

### Docker

```bash
cd deployments && docker compose up
```

---

## Key Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `github.com/open-policy-agent/opa` | v1.15.2 | Policy evaluation (Rego) |
| `github.com/golang-jwt/jwt/v5` | v5.3.1 | Dashboard authentication |
| `github.com/lib/pq` | v1.12.3 | PostgreSQL driver |
| `github.com/google/uuid` | v1.6.0 | Chain/token/approval IDs |
| `golang.org/x/crypto` | v0.49.0 | bcrypt for API key hashing |
| `gopkg.in/yaml.v3` | v3.0.1 | Config & policy file parsing |
| `github.com/lestrrat-go/jwx/v3` | v3.0.13 | JWT/JWK utilities |

---

## Policy Authoring: YAML → Rego Pipeline

Policies are authored by users in **YAML** — a human-readable format that requires no knowledge of policy languages. The system automatically compiles this YAML into **Rego** (the language understood by Open Policy Agent) before evaluation. Users never write Rego directly.

### Authoring flow

```
┌─────────────────────────┐
│  User writes YAML       │  ← Simple, readable, no code
│  (or fills a Blueprint) │
└────────────┬────────────┘
             │  compile
             ▼
┌─────────────────────────┐
│  System generates Rego  │  ← OPA-native policy code
│  (internal/policy)      │
└────────────┬────────────┘
             │  evaluate at runtime
             ▼
┌─────────────────────────┐
│  OPA Engine             │  ← ALLOW / DENY / REQUIRE_HUMAN
└─────────────────────────┘
```

### YAML policy format

Users express rules as simple action → verdict mappings, with optional Rego conditions:

```yaml
id: refund-policy
name: Refund Processing Policy
guardrail_id: standard-security
control_id: standard-limits

rules:
  - action: get_customer
    verdict: ALLOW

  - action: initiate_refund
    verdict: ALLOW
    condition: "input.params.amount < 50"

  - action: initiate_refund
    verdict: REQUIRE_HUMAN
    condition: "input.params.amount >= 50"

  - action: delete_database
    verdict: DENY

  - action: "*"
    verdict: DENY
```

### What the system compiles it to

The `compileMultipleToRego()` function in `internal/policy/engine.go` transforms the YAML rules above into a Rego module:

```rego
package kernel.policy

# Rule 1 — ALLOW get_customer
effects["ALLOW"] {
    input.match.action == "get_customer"
}

# Rule 2 — ALLOW small refunds
effects["ALLOW"] {
    input.match.action == "initiate_refund"
    input.params.amount < 50
}

# Rule 3 — REQUIRE_HUMAN large refunds
effects["REQUIRE_HUMAN"] {
    input.match.action == "initiate_refund"
    input.params.amount >= 50
}

# Rule 4 — DENY dangerous operations
effects["DENY"] {
    input.match.action == "delete_database"
}
```

The compiled Rego is cached per agent and recompiled only when a policy is attached or updated.

---

### Policy Blueprints _(planned)_

Policy Blueprints are **pre-built, parameterised YAML templates** for the most common governance scenarios. Instead of writing policies from scratch, users start from a Blueprint and fill in or adjust the values that matter for their use case.

**Design principles:**
- Blueprints ship with sensible, safe defaults — the most restrictive settings are pre-filled.
- Users can modify thresholds, actions, and verdicts without understanding the underlying Rego.
- Blueprints are versioned; the system tracks which blueprint version a deployed policy was derived from.
- Once a Blueprint is instantiated into a policy it can be freely customised — it no longer tracks the source template.

**Example blueprint categories (illustrative — shapes not yet finalised):**

| Blueprint | Intent | Pre-configured rules |
|-----------|--------|---------------------|
| `financial-standard` | Financial operations | Auto-approve < threshold, HITL above, DENY bulk ops |
| `data-read-only` | Database access | ALLOW reads, DENY all writes and deletes |
| `communication-safe` | Messaging | ALLOW standard send actions, DENY mass-send |
| `infra-observer` | Infrastructure | ALLOW read/metrics only, DENY deploys and restarts |
| `zero-trust` | Any intent | DENY everything — start locked, unlock explicitly |

> **Status:** Blueprint authoring UI and storage schema are in design. The policy compilation pipeline (YAML → Rego) is already production-ready and will serve as the backend for Blueprint instantiation.

---

## Sensitive Data Encryption

When an agent has access to a data source (e.g. a PostgreSQL database) that contains sensitive user information (PII, financial records, health data), a critical risk arises: the agent could read, log, or leak that data even while legitimately performing its task.

OnKernel addresses this with **end-to-end envelope encryption**: the agent retrieves and forwards the data, but is architecturally incapable of reading it.

### How it works

```
┌──────────────┐        ┌──────────────┐        ┌──────────────────────┐
│   Database   │        │  OnKernel    │        │  Agent               │
│              │        │  Proxy       │        │                      │
│ Encrypted    │──────► │ Decrypts DEK │──────► │ Receives ciphertext  │
│ record +     │        │ Re-encrypts  │        │ (cannot read it)     │
│ encrypted    │        │ with user's  │        │                      │
│ DEK          │        │ public key   │        └──────────┬───────────┘
└──────────────┘        └──────────────┘                   │
                                                           │ forwards
                                                           ▼
                                                ┌──────────────────────┐
                                                │  End User            │
                                                │  Decrypts with       │
                                                │  private key         │
                                                └──────────────────────┘
```

### Encryption scheme

The design uses **asymmetric envelope encryption** — a well-established pattern used by systems like AWS KMS, PGP, and age.

**At rest (data storage):**
1. Each sensitive record is encrypted with a unique **Data Encryption Key (DEK)** using **AES-256-GCM** (symmetric, fast).
2. The DEK itself is encrypted with the **user's RSA or X25519 public key** and stored alongside the ciphertext.
3. A **cryptographic salt** (random, 16+ bytes per record) is stored with each record and is used during any key-derivation steps (e.g. if the user's key pair is derived from a passphrase via **Argon2id**).

**At retrieval (agent request):**
1. The proxy fetches the encrypted record + encrypted DEK from the database.
2. The proxy **does not decrypt the record** — it only re-wraps the encrypted DEK with the requesting user's current public key (if key rotation is needed).
3. The agent receives: `{ ciphertext, encrypted_dek, salt, key_id }`.
4. The agent forwards this bundle to the end user or the intended recipient.
5. The end user decrypts the DEK with their **private key**, then decrypts the record with the DEK.

**The agent never holds the private key.** Even if the agent's API key is compromised, the attacker cannot read the sensitive data — they only obtain an encrypted blob.

### Key design decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Symmetric cipher | AES-256-GCM | Authenticated encryption; fast for bulk data |
| Asymmetric scheme | RSA-OAEP or X25519 (ECDH) | RSA for compatibility; X25519 for performance and modern systems |
| Key derivation | Argon2id + salt | Memory-hard; protects passphrase-derived keys against brute force |
| Salt length | 16 bytes minimum (random, per-record) | Prevents rainbow table attacks across records |
| DEK rotation | Per-record unique DEK | A compromised DEK exposes only one record, not the whole dataset |

### Audit trail

Every data access that involves encrypted records is logged as a standard audit entry:
- `action_executed` — the retrieval completed
- `agent_id` — which agent performed the retrieval
- The audit log records **that** data was accessed, not **what** the data contained

This preserves full forensic traceability without logging PII.

> **Status:** Encryption scheme is designed. Implementation is planned as `internal/encryption` and will be gated by a per-agent policy flag (`encrypt_sensitive_responses: true`) set in the Control Group or Policy layer.

---

## Key Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `github.com/open-policy-agent/opa` | v1.15.2 | Policy evaluation (Rego) |
| `github.com/golang-jwt/jwt/v5` | v5.3.1 | Dashboard authentication |
| `github.com/lib/pq` | v1.12.3 | PostgreSQL driver |
| `github.com/google/uuid` | v1.6.0 | Chain/token/approval IDs |
| `golang.org/x/crypto` | v0.49.0 | bcrypt (API key hashing), Argon2id (key derivation) |
| `gopkg.in/yaml.v3` | v3.0.1 | Config & policy file parsing |
| `github.com/lestrrat-go/jwx/v3` | v3.0.13 | JWT/JWK utilities |

---

*Generated from source — `github.com/onkernel/kernel`*
