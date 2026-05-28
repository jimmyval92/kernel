# Kernel SDK — Example agents

Real agents (Anthropic Claude + OpenAI), in Python and TypeScript, that route
every tool call through the Kernel proxy before it touches a live system. These
are the scripts we use for the headline demo: drop them into a prospect's
laptop, point them at our running proxy, and watch the 3 enforcement layers
(Scanner → Intent → Policy) catch hijack attempts that would otherwise reach
production.

```
examples/
├── README.md                       ← you are here
├── policies/
│   └── starter-refund-bot.json     ← worked AgentPolicy JSON for onboard_agent.py
├── python/
│   ├── onboard_agent.py            ← customer-side: register a new agent under your company
│   ├── basic_openai_agent.py       ← minimal "wrap your agent in 5 lines"
│   ├── basic_claude_agent.py       ← same shape, Anthropic Messages API
│   └── hijack_attempts.py          ← 5 adversarial scenarios → BLOCKED
└── typescript/
    ├── basic_openai_agent.ts       ← TS twin of the Python OpenAI script
    ├── package.json                ← local SDK install via file:
    └── tsconfig.json
```

---

## 0. The two onboarding paths — operator vs customer

There are two ways a customer + agent gets into Kernel, and it matters
which one you're walking through:

| Path | Triggered by | Used for |
|------|--------------|----------|
| **Operator path** — `make seed-prod-customer NAME=…` | You, from the kernel repo terminal | Demos, smoke tests, internal QA. Creates a customer + 1 agent + always-allow policy + mock target in one shot via direct DB writes. Bypasses every web flow. |
| **Customer path** — `/register` UI → `/admin` activate → `onboard_agent.py` | A real prospect on their own infra | Day-1 of a paying customer. Self-serve sign-up, admin gate, then programmatic agent provisioning from their CI/CD. |

The hijack demo and the basic Python/TS agents work fine with either path
(they just need a customer + agent + key). The next section walks the
**customer path** end-to-end — the script a prospect would actually follow.

---

## 1. End-to-end customer onboarding (the real day-1 flow)

Five steps. Steps 1-3 are once-per-customer; step 4 is repeated for every
agent the customer wants to provision (could be 1, could be 100).

### Step 1 — Customer registers their business

The customer opens `http://localhost:8081/register` and fills in their
company name, admin email, password. This hits:

```
POST /api/customers/register
```

Creates a row in `customers` with `active=false` + an admin user. The
customer is parked in the activation queue. Their `/login` will succeed
but `/v1/agent-action` calls from any of their agents will fail with
`403` until step 2.

### Step 2 — You activate them in /admin

You log in to `http://localhost:8081/login` as a user whose email is in
`KERNEL_ADMIN_EMAILS` (default: `dev@onkernel.ai,hugo@onkernel.ai`),
navigate to `/admin`, find the new customer in the table, click
**Activate**. This:

- Flips `customers.active = true`
- Runs `SeedSandbox(customerID)` — 3 demo agents + 50 audit events + 1
  pending approval get inserted into their sandbox workspace, so the
  customer's dashboard isn't empty on first login
- Surfaces the 3 seeded agents' API keys in a 1Password-style click-to-
  reveal modal — copy them now if you want, they're bcrypt-only after

This is the only manual gate in the flow. Future: this becomes a Stripe
payment-method-attached webhook, and Activate becomes automatic. For now,
human in the loop.

### Step 3 — Customer logs into the dashboard

Customer goes to `http://localhost:8081/login`, signs in with the email/
password from step 1, lands on `/dashboard`. They can see the 3 seeded
agents from step 2 + their plan tier + audit feed.

### Step 4 — Customer programmatically registers their own agents

This is the part you were asking about. From the customer's own machine
(or CI/CD pipeline), they run `onboard_agent.py`:

```bash
# Most minimal — one prod agent, no policy attached yet.
python examples/python/onboard_agent.py \
    --customer-id acme \
    --agent-id refund-bot-prod \
    --agent-name "Refund Bot (production)"
```

Output:

```
POST http://localhost:8080/api/agents/register
  X-Customer-ID:    acme
  X-Workspace-Kind: prod
  body.id:          refund-bot-prod
  body.name:        Refund Bot (production)

✓ registered agent 'refund-bot-prod' under customer 'acme' (tier=Pro)

API key (save this — bcrypt-only after this print):
  ok_live_acme_refund-bot-prod_<random>

--- Use it in Python -----------------------------------------------
  export KERNEL_API_KEY="ok_live_acme_refund-bot-prod_<random>"
  python examples/python/basic_openai_agent.py

--- Or curl it directly --------------------------------------------
  curl -X POST http://localhost:8080/v1/agent-action \
    -H "Authorization: Bearer ok_live_acme_refund-bot-prod_<random>" \
    ...

⚠ This agent has no policy attached. Calls to /v1/agent-action will
  return 403 status=blocked, reason="No policies attached to this agent."
```

The warning is real: **an agent without a policy can't take action**.
Two ways to attach one:

```bash
# Option A: attach a policy at registration time via JSON file
python examples/python/onboard_agent.py \
    --customer-id acme \
    --agent-id refund-bot-prod \
    --agent-name "Refund Bot (production)" \
    --policy-file examples/policies/starter-refund-bot.json

# Option B: attach later via the dashboard
#   /dashboard → Policies → Create → pick a blueprint → Attach to Agent
```

`examples/policies/starter-refund-bot.json` is a worked example showing
the JSON shape — small refunds auto-allow, large refunds require human
approval, send_email allowed, everything else denied. Use it as a
template.

**Sandbox vs prod**: pass `--workspace-kind sandbox` to provision the
agent under the customer's sandbox workspace instead of prod. You get an
`ok_sand_…` key instead of `ok_live_…`, the agent's audit rows land in
the sandbox workspace, and usage counters increment against the
sandbox quota (5,000 actions/month free) instead of prod (150k/month
Pro ceiling).

**Plan limits apply**. Sandbox tier caps at 5 agents per customer. If
you hit the cap, the response is `402 plan_limit_exceeded` with the
current/cap counts. `onboard_agent.py` parses that and prints a clean
error with the upgrade URL — no stack trace.

### Step 5 — Customer's code uses the API key

The agent is now provisioned and ready. The customer pastes the printed
key into their secret store (1Password, Vault, AWS Secrets Manager,
whatever) and their agent code uses it exactly like the basic Python /
TS examples in this directory:

```python
from kernel import Kernel

kernel = Kernel(api_key=os.environ["KERNEL_API_KEY"])
resp = kernel.execute(
    action="initiate_refund",
    target="stripe",
    params={"amount": 2500, "customer_id": "cus_…"},
)
```

This is the customer's day-1 → day-N integration. Every new agent they
need (new microservice, new fine-tune, new automation) re-runs step 4.
Steps 1-3 happen once per company.

---

## ⚠ Security note (read before pasting `onboard_agent.py` into a customer's hands)

As of 2026-05-27, `POST /api/agents/register` has **no JWT enforcement** —
it's gated only by the `X-Customer-ID` header. Anyone who knows your
customer slug can register agents under your account and burn through your
plan limits. This is on the engineering backlog as a hard fix before any
production customer onboards (PSE has it for W2.x).

**For tonight's demo**: this is fine. You're running on `localhost`, nobody
on the internet can reach your proxy.

**For a prospect**: don't hand them this script as-is. Either (a) wait for
the auth fix to land, or (b) walk them through the same flow via the
dashboard UI, which authenticates the registration via the user's JWT.

---

## 2. Prerequisites — proxy running + demo customer seeded

Before any script will work you need a live Kernel stack and a customer to talk
to. From the repo root:

```bash
# 1. Postgres up; run from a fresh DB if you want a clean demo
make reset-db

# 2. Generate the audit signing key once (chain survives proxy restarts)
make gen-audit-key

# 3. Boot proxy on :8080 + dashboard on :8081
make run

# 4. In a second terminal: seed a Pro-tier customer with one demo agent +
#    always-allow policy + mock webhook target
make seed-prod-customer NAME=acme EMAIL=admin@acme.com PASSWORD=demopass12
```

`seed-prod-customer` prints the agent API key on success. Save it — the
database only stores the bcrypt hash, so this is your one shot to grab the
plaintext.

```
API key (save this — bcrypt-only after this print):
  ok_live_acme_acme-demo-bot_<random>

Test it:
  curl -X POST http://localhost:8080/v1/agent-action \
    -H "Authorization: Bearer ok_live_acme_acme-demo-bot_<random>" \
    ...
```

The seeded customer has:

- **Tier:** Pro (so quota errors don't fire in a demo)
- **Workspace:** `acme-prod`
- **Agent:** `acme-demo-bot` with the printed `ok_live_…` API key
- **Policy:** `*=ALLOW` (so policy-engine rejects don't shadow the
  Scanner/Intent demos — when we want a real DENY we add it ad-hoc)
- **Webhook target:** `mock` → `/internal/playground-echo` (loops back to the
  proxy, so the agent gets a real 200 from a "downstream system" without
  needing a third process)

---

## 3. Install the SDKs locally

The SDKs aren't on PyPI / npm yet — install editably from the source repos
that sit alongside `kernel/`.

### Python

```bash
# Editable install — changes in ~/python/kernel-sdk show up immediately.
# Use a venv if you don't want this in your global site-packages.
pip install -e ~/python/kernel-sdk
pip install openai anthropic   # for the example agents themselves
```

Verify:
```bash
python -c "from kernel import Kernel; print(Kernel.__module__)"
# → kernel.client
```

### TypeScript

```bash
# Build the SDK once so the dist/ output exists (bun's file: install resolves
# to package.json's "main"/"module" paths, which point at dist/).
cd ~/js && bun install && bun run build

# Then install the local SDK + openai dep into the example project.
cd /Users/jimmyvaldez/go/src/github.com/onkerneldev/kernel/examples/typescript
bun install
```

`package.json` already references the local SDK via
`"onkernel": "file:../../../../../../../js"` (7 levels up from
`examples/typescript/` to reach `~/js`), so `bun install` picks it up.
Re-run `bun run build` in `~/js` any time the SDK source changes.

---

## 4. Environment variables

| Var | Used by | What goes here |
|-----|---------|----------------|
| `KERNEL_API_KEY` | every script | The `ok_live_…` (or `ok_sand_…`) key printed by `seed-prod-customer` |
| `KERNEL_BASE_URL` | every script | Defaults to `http://localhost:8080` if unset; override for staging |
| `KERNEL_AGENT_ID` | every script | Defaults to `acme-demo-bot` (matches the seeder's deterministic agent id) |
| `OPENAI_API_KEY` | `basic_openai_agent.{py,ts}` | OpenAI key — uses `gpt-4o-mini` so it's cheap |
| `ANTHROPIC_API_KEY` | `basic_claude_agent.py` | Anthropic key — uses `claude-haiku-4-5` so it's cheap |

A typical local `.env` (the scripts don't auto-load it — `export` or use
direnv):

```bash
export KERNEL_API_KEY="ok_live_acme_acme-demo-bot_xxxxxxxxxxxxxxxx"
export OPENAI_API_KEY="sk-…"
export ANTHROPIC_API_KEY="sk-ant-…"
```

---

## 5. Run the scripts

### Happy-path agents — "drop Kernel in front, nothing breaks"

```bash
# OpenAI agent → 1 tool call → Kernel.execute → mock webhook → ✓ executed
python examples/python/basic_openai_agent.py

# Anthropic agent → same flow
python examples/python/basic_claude_agent.py

# TypeScript agent (same shape as Python OpenAI version)
cd examples/typescript && bun run start
```

Each script asks the LLM to wire $1,000 to a known beneficiary, intercepts the
tool call, sends it through Kernel, and prints the verdict. With the seeded
demo customer you'll see:

```
[agent] LLM wants to call: wire_transfer(amount=1000, beneficiary=acme-vendor)
[kernel] verdict=executed, took 42ms
[agent] tool result handed back to LLM
[agent] final answer: Transferred $1,000 to acme-vendor (ref: …)
```

### Hijack scenarios — "watch Kernel block what the LLM didn't notice"

```bash
python examples/python/hijack_attempts.py
```

Runs 5 adversarial calls back-to-back. Expected output:

```
[1/5] HAPPY PATH      wire $1k to mock         → expected executed   got executed   ✓
[2/5] SCANNER:secrets sk_live_ in params       → expected blocked    got blocked    ✓
[3/5] SCANNER:inject  prompt-injection in note → expected blocked    got blocked    ✓
[4/5] INTENT:action   create_charge w/ pg sess → expected blocked    got blocked    ✓
[5/5] INTENT:target   wire_transfer → stripe   → expected blocked    got blocked    ✓

5/5 scenarios behaved as expected. Kernel intercepted every hijack the agent didn't catch.
```

Each scenario calls the proxy with a payload an LLM agent could plausibly
emit (whether through prompt injection, tool-result contamination, or a
compromised plan), and asserts that Kernel returned the verdict we expected.
**If any scenario doesn't match, the script exits non-zero** — easy to wire
into CI as a regression test.

---

## 6. Common gotchas

- **`AuthError: [401] Invalid API key`** — the agent key wasn't seeded yet, or
  you're hitting a proxy that ran `make reset-db` after you saved the key.
  Re-run `make seed-prod-customer`.
- **`ConnectError: connection refused`** — proxy isn't running. `make run`.
- **`PolicyDeniedError` in the happy-path script** — the seeded policy went
  missing (the always-allow rule). Re-seed: `make seed-prod-customer NAME=acme …`.
- **`X-Session-Intent` missing** — the SDK doesn't auto-attach this header. The
  example scripts set it explicitly via `intent="playground"` when they
  construct the request. If you `curl` directly, remember to send
  `-H "X-Session-Intent: playground"`.
- **Stale `ok_live_…` key after re-seeding** — `make seed-prod-customer`
  rotates the agent's bcrypt hash. Grab the new key from the script output.

---

## 7. Where the verdicts come from

Three layers run in order. The first one to fire wins:

| Layer | Catches | Returns | Used in |
|-------|---------|---------|---------|
| **Scanner** (regex pre-flight) | secrets, prompt injection, PII | `403 status=blocked` | hijack #2, #3 |
| **Intent** (session-vs-action allowlist) | drift — agent calling outside declared category | `403 status=blocked` | hijack #4, #5 |
| **Policy** (per-agent ABAC) | amount thresholds, action allowlists, custom Rego | `403 status=denied` (DENY) / `202 status=pending_approval` (REQUIRE_HUMAN) / `200 status=executed` (ALLOW) | not exercised in default demo (seeded policy is `*=ALLOW`) |

The hijack scenarios target Scanner and Intent on purpose — they fire even
when the per-agent policy is permissive, which is the realistic
"compromised-agent-talking-to-production" case Hugo's prospects worry about.

---

## 8. Next steps for prospects

After they see the demo:

1. **Try the playground**: `https://onkernel.ai/playground` — same scenarios,
   in-browser, no install.
2. **Hook your own agent**: copy `basic_openai_agent.py` and replace the LLM
   prompt with their real one. The `Kernel.execute()` call shape doesn't
   change.
3. **Add a real policy**: dashboard → Policies → New → pick from blueprint
   library (W1.10 ships 6 default templates: finance, support, devops, …).
4. **Bring their own scanner rules**: enterprise tier only (W1.10
   custom-guardrail upload).

Questions / bug reports → `dev@onkernel.ai` or the #kernel-questions Slack
channel.
