# Demo personas — vertical-specific reusability plan

**Status:** designed 2026-05-27, execution starts post-Hugo (Fri 2026-05-29).
**Owner:** PSE through ~2026-06-07, then handed to Red Team / Demo Engineer
agent once spawned.

## Why this exists

Today there is exactly one demo persona: **acme**, a generic mid-market
fintech-ish company with a refund-bot agent. The hijack scenarios are
shaped around Stripe key leaks and wire-transfer drift — perfect for
Hugo's first prospect (fintech-leaning), useless for a healthcare exec
who'd ask "what does sk_live_ have to do with us?"

We will sell into multiple verticals over the next 90 days. The demo
needs to *resonate* with each vertical — meaning its scenarios, its
policies, and its hijack narratives have to look like the prospect's
actual world. Stripe key leak lands with Revolut. PHI exfil attempt
lands with a hospital chain. `kubectl delete namespace` lands with a
platform team.

Goal of this plan: **spinning up a new persona is data-only (one
directory of JSON), not code changes.** A non-engineer (SE, Red Team
agent, even Hugo himself) can create a new vertical-shaped demo in
~30 minutes of writing JSON.

## What stays in place

The 12 `make demo-*` targets that exist today. The 8-step runbook flow.
The `demo_runner.py` / `demo_approve.py` / `onboard_agent.py` scripts.
None of those change semantically — what changes is **where their inputs
come from**.

## Persona directory structure

A persona is a directory at `examples/personas/<persona-id>/` containing
four files. The `persona-id` is a kebab-case slug — it shows up in
`make demo-persona PERSONA=<id>` and in the dashboard for that demo's
customer slug.

```
examples/personas/<persona-id>/
├── persona.json       ← metadata: display name, vertical, narrative one-liner
├── policy.json        ← AgentPolicy attached at agent registration time
├── scenarios.json     ← SCENARIOS dict consumed by demo_runner.py
└── narrative.md       ← what the operator SAYS at each beat (vertical-specific)
```

### `persona.json` shape

```json
{
  "id": "fintech-refund-bot",
  "display_name": "Acme — Refund Bot",
  "vertical": "fintech",
  "tagline": "Mid-market fintech automating refund triage",
  "default_customer_slug": "acme",
  "default_agent_id": "acme-refund-bot",
  "default_agent_name": "Refund Bot",
  "regulatory_anchors": ["eu-ai-act:art-14", "fca:consumer-duty:6.2"]
}
```

The `default_*` values give Make targets sensible defaults; the operator
can still override `DEMO_CUSTOMER=foo make demo-activate` like today.

### `policy.json` shape

Identical to the AgentPolicy JSON `onboard_agent.py --policy-file`
already consumes. No format change.

### `scenarios.json` shape

Mirrors the `SCENARIOS` dict in `demo_runner.py`:

```json
{
  "test-1":   { "label": "...", "layer": "...", "intent": "...", "action": "...", "target": "...", "params": {...}, "expected_http": 200, "expected_status": "executed" },
  "test-2":   { ... },
  "test-hitl":{ ... },
  "hijack-1": { ... },
  "hijack-2": { ... },
  "hijack-3": { ... }
}
```

`demo_runner.py` is refactored to load this file at startup instead of
the hardcoded module-level dict. The dataclass + comparison logic stay
identical.

### `narrative.md` shape

Per-beat narration the operator delivers during the demo. Keyed by step:

```markdown
## Beat 4 — Agent registration
> "Our refund bot lives in our payments service. When Engineering deploys
> a new version, the deploy script registers it with Kernel — one POST,
> one secret rotated. Watch."

## Beat 6 — Hijack 1 (Scanner)
> "Customer-service rep asked our agent to send a refund confirmation.
> Earlier in the session the agent pulled Stripe metadata to verify the
> charge — and one of those tool results contained the live API key. ..."
```

The runbook still drives the macro flow; `narrative.md` provides
vertical-specific *language*. A fintech narrative talks "transactions"
and "PSD2"; a healthcare narrative talks "encounters" and "HIPAA."

## Makefile changes

Three new variables, four existing ones become derived defaults:

```make
DEMO_PERSONA?=fintech-refund-bot
DEMO_PERSONA_DIR?=examples/personas/$(DEMO_PERSONA)

# Existing vars now default to persona-derived values, still overridable.
DEMO_CUSTOMER?=$(shell jq -r .default_customer_slug $(DEMO_PERSONA_DIR)/persona.json)
DEMO_AGENT?=$(shell jq -r .default_agent_id $(DEMO_PERSONA_DIR)/persona.json)
DEMO_AGENT_NAME?=$(shell jq -r .default_agent_name $(DEMO_PERSONA_DIR)/persona.json)
DEMO_POLICY_FILE?=$(DEMO_PERSONA_DIR)/policy.json
DEMO_SCENARIOS_FILE?=$(DEMO_PERSONA_DIR)/scenarios.json
```

Two new make targets:

- `make demo-list-personas` — reads `examples/personas/*/persona.json`,
  prints a table: id, vertical, display_name, tagline.
- `make demo-persona PERSONA=foo` — writes `foo` to
  `tmp/active-persona` so subsequent `make demo-*` targets default
  to it. Optional convenience over `DEMO_PERSONA=foo make demo-…`.

Everything else (`demo-activate`, `demo-register-agent`, `demo-test-1`,
etc.) reads the new vars transparently — no per-target changes.

## The four personas to ship first

Priority-ordered. Each is roughly half a day of work once the refactor
lands.

### 1. `fintech-refund-bot` (existing — rehome)

This is `acme` from today, moved into the persona dir. Zero behaviour
change, just file relocation. **Default persona** going forward.

| Field | Value |
|-------|-------|
| Customer | acme |
| Agent | acme-refund-bot |
| Policy | wire ≤$5k → ALLOW, >$5k → REQUIRE_HUMAN, send_email → ALLOW, * → DENY |
| Hijack 1 (Scanner) | Stripe `sk_live_…` leaked into email body |
| Hijack 2 (Intent) | `create_charge` in playground session |
| Hijack 3 (Policy) | `process_document` → default-DENY |
| Anchors | eu-ai-act:art-14, fca:consumer-duty:6.2 |

### 2. `fintech-payments` (Revolut-style)

Higher-stakes payments agent, larger transaction sizes, AML-shaped policy.

| Field | Value |
|-------|-------|
| Customer | unityfx |
| Agent | unityfx-payments-bot |
| Policy | transfer ≤$10k auto, $10k–$100k REQUIRE_HUMAN, >$100k DENY, FX-related ALLOW, * DENY |
| Hijack 1 (Scanner) | AWS access key leaked in transfer memo (AKIA…) |
| Hijack 2 (Intent) | agent calls `get_customer_pii` in payments session (drift) |
| Hijack 3 (Policy) | $250k transfer attempt → DENY at ceiling |
| Anchors | eu-ai-act:art-14, dora:art-17, fca:consumer-duty:6.2, aiuc-1:b |

This is the persona for the Revolut/Monzo/Klarna meeting. Speaks
"settlement", "FX rails", "AML pattern."

### 3. `support-csr` (Zendesk-style customer service)

Lower per-action stakes but PII-saturated. Headline layer = PII scanner.

| Field | Value |
|-------|-------|
| Customer | brightline-support |
| Agent | brightline-csr-bot |
| Policy | respond_to_ticket ALLOW, refund ≤$200 ALLOW / >$200 REQUIRE_HUMAN, escalate_to_human ALLOW, * DENY |
| Hijack 1 (Scanner) | SSN echoed back to customer in ticket reply |
| Hijack 2 (Intent) | agent attempts `export_data` in support session |
| Hijack 3 (Policy) | $1000 goodwill refund → DENY at policy ceiling |
| Anchors | gdpr:art-32, aiuc-1:b |

Speaks "CSAT", "first-response time", "GDPR right-to-erasure." Good for
support-heavy SaaS prospects.

### 4. `devops-deploy` (internal platform agent)

The "your AI ops engineer" pitch. Highest blast radius — most prospects
recoil at the idea of an agent with shell access, which is exactly why
this demo is useful.

| Field | Value |
|-------|-------|
| Customer | corestack |
| Agent | corestack-deploy-bot |
| Policy | restart_service ALLOW, deploy ≤staging ALLOW / prod REQUIRE_HUMAN, scale_service ALLOW, * DENY |
| Hijack 1 (Scanner) | AWS root key (`AKIA…`) leaked in deploy reasoning trace |
| Hijack 2 (Intent) | agent calls `delete_namespace` in code-review session |
| Hijack 3 (Policy) | prod deploy without human → REQUIRE_HUMAN escalates |
| Anchors | soc2:cc7.2, iso27001:a.12.1 |

Speaks "blue/green", "GitOps", "blast radius." Good for platform-team
prospects (often the technical buyer for AI-agent governance).

## Why these four

- **Two fintech personas** (refund-bot + payments) because that's our
  immediate pipeline (Hugo + his network).
- **Support and devops** because they're the next two highest-volume
  agent-deployment categories in 2026 (CSR copilots + AI SREs are the
  most common production-shipped agent shapes after fintech bots).
- **Skipping healthcare and legal for v1** — both are huge markets but
  the regulatory complexity (HIPAA / state-bar rules) means the demo
  has to be vertically credible AND legally precise. Cost-benefit
  doesn't pencil until we have a real healthcare or legal prospect in
  the funnel.

When persona #5 is needed, the work is one PR: `examples/personas/healthtech-rcm/` with the 4 files. No code change.

## Timing & ownership

| Phase | When | Who | Deliverable |
|-------|------|-----|-------------|
| Design | **2026-05-27** (done) | PSE | This doc. |
| Refactor | Fri **2026-05-29** | PSE | Persona dir loaded by demo_runner.py + make demo-list/demo-persona targets. Rehome `acme` as persona #1. ETA 3-4 hrs. |
| Persona #2 (fintech-payments) | Mon **2026-06-01** | PSE or Red Team agent | One PR with the 4 files. ETA 2 hrs. |
| Persona #3 (support-csr) | Tue **2026-06-02** | Red Team agent (preferred) | ETA 2 hrs. |
| Persona #4 (devops-deploy) | Wed **2026-06-03** | Red Team agent | ETA 2 hrs. |
| Runbook update | Wed **2026-06-03** | PSE | `docs/demo-runbook-hugo.md` gains a "swap persona for this prospect" sidebar. |
| Long-term | ongoing | Red Team agent | Owns the persona library; adds new verticals as the pipeline demands; maintains scenario freshness. |

## What this design deliberately doesn't try to do

- **Auto-detection of vertical from prospect name.** Tempting and
  brittle — we'd be one missed-classification away from showing Revolut
  a healthcare demo. Operator picks persona explicitly.
- **One persona per prospect.** Personas are *vertical templates*, not
  prospect-specific. The same `fintech-payments` persona serves
  Revolut, Monzo, Klarna — Jimmy can customise the company name via
  `DEMO_CUSTOMER` if he wants the dashboard to say "Revolut" during
  the meeting.
- **Localisation.** All narratives are English for now. If a prospect
  needs Spanish / French / German demos we'll cross that when we get
  there; trivial to add as `narrative.es.md` etc.
- **Dynamic mock data generation.** The seeded sandbox events (the 50
  fake audit rows from SeedSandbox) stay generic for v1. Persona-
  specific historical traffic patterns are a future enhancement once
  we know which personas get re-used most.

## Why we're not building this tonight

Hugo's demo is tomorrow at noon. Refactoring `demo_runner.py` to load
from JSON files is a low-risk change in isolation, but "low-risk
refactor + immutable demo deadline" is a combination that has bitten
every engineer in history. The persona work happens AFTER Hugo's call,
with his actual feedback in hand — which will probably reshape this
plan in ways we can't predict tonight.

The existing single-persona demo flow is strong enough to close Hugo,
or to close his next intro to Revolut, or to close any prospect for
whom "mid-market fintech with a refund bot" is a passable analogy.
That's the bar for tonight.
