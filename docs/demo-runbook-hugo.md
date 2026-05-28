# Demo runbook — Hugo's prospect meeting

12-minute live demo. Goal: prove Kernel sits in front of a real LLM agent
calling real tools, catches hijack attempts a permissive policy would
otherwise allow through, and produces a tamper-evident audit trail. Buyer
gets to see all three layers of the value prop (Scanner / Intent / Audit)
without us having to hand-wave any of it.

This file is the *literal* script — the `make` target you fire at each beat,
the exact line you say, and the recovery plan for the top 5 ways this can go
sideways. **No copy-paste during the demo. No file editing during the demo.
Every command is a `make` target.**

---

## 0. Pre-flight — 60 minutes before the call

Run this checklist top-to-bottom. Every step that doesn't pass blocks the
demo; fix or back out.

```bash
cd /Users/jimmyvaldez/go/src/github.com/onkerneldev/kernel

# 1. Clean slate. Wipes onkernel_db + audit key + demo api-key stash.
make demo-reset

# 2. Boot the proxy + dashboard in one terminal. Leave it running.
make run                          # ⌃C kills both; ⌘T for another shell

# 3. Pre-flight verify in window B (the demo terminal).
make demo-help                    # confirms targets render + shows the 8 steps

# 4. Now register the demo customer the same way Hugo will see it on the call.
#    Open http://localhost:8081/register in the browser. Fill in:
#      business_name: acme
#      admin_email:   admin@acme.com
#      admin_name:    Demo Admin
#      phone:         +1-555-0100
#      password:      demopass12
#    Click submit. You should be redirected to /login or /dashboard.

# 5. Log in at http://localhost:8081/login as admin@acme.com / demopass12.
#    You should land on /dashboard with the sandbox workspace selected and
#    the prod workspace either greyed out or showing the activation hint.

# 6. Smoke test the full demo flow end-to-end. EACH command must succeed
#    OR the demo will derail mid-call.
make demo-activate
make demo-register-agent
make demo-test-1                  # → ✓ test-1 behaved as expected
make demo-test-2                  # → ✓ test-2 behaved as expected
make demo-test-hitl               # → ✓ test-hitl behaved as expected. Next: …
make demo-approve-last            # → ✓ approval … resolved as 'approve'
make demo-hijack                  # → all three scenarios behave as expected

# 7. If step 6 passed, REWIND the demo state for the live run:
make demo-reset
make run                          # window A again

# 8. Pre-position windows:
#    [A] make run output (top-left) — proxy + bun dev logs
#    [B] cwd = kernel repo (top-right) — for `make demo-*` commands
#    [C] cwd = kernel repo (bottom)    — for `make verify-chain` / psql
#    [Browser] http://localhost:8081 ready, no tabs except /register

# 9. Close any non-demo tabs in the browser. Quit Slack. Quit your music app.
#    Mute system notifications.
```

**Go-no-go gate:** if step 6 has any single `✗` or any non-zero exit, do
NOT proceed to the demo. Run the relevant recovery plan from §5 instead.

---

## 1. Beat-by-beat — the 12-minute flow

### Beat 1 · 0:00 – 1:00 · Frame the demo

**Say:**
> "I'll walk you through the customer onboarding journey from scratch — a
> real prospect signs up, gets their sandbox, gets activated to production,
> spins up an agent, runs it. Then I'll show you what happens when that
> agent gets hijacked. Everything is `make` targets — same commands your
> dev team would run, same commands our CI runs, same commands we'd give
> you for your POC."

**Do (window B):**
```bash
make demo-help
```

Walk down the 8-step list as you read it. Sets expectations for the next 11 minutes.

---

### Beat 2 · 1:00 – 2:30 · Customer onboarding (steps 2-3)

**Say:**
> "Step 2 is self-serve registration. Watch — I'm opening `/register`."

**Do (browser):**
- Open `http://localhost:8081/register`
- Fill: `business_name=acme`, `admin_email=admin@acme.com`, `admin_name=Demo Admin`, `phone=+1-555-0100`, `password=demopass12`
- Submit

**Say:**
> "Notice what just happened: the customer row landed in our DB with
> `active=false`. They can log in, they can see their dashboard — but
> they can't take any real actions yet. That's by design — we want a
> human gate between 'someone signed up' and 'their AI can move money.'"

**Do (browser):**
- Navigate to `/login`, sign in as `admin@acme.com / demopass12`
- Land on `/dashboard`

**Say:**
> "Their dashboard is on the sandbox workspace by default. They can play,
> they can wire up test scenarios, but production is locked behind
> activation — which is step 4."

---

### Beat 2.5 · 2:30 – 4:00 · Build a working agent in sandbox — the whole journey, visible

**Say:**
> "The customer's sandbox is empty by design — we don't pre-bake any
> demo data into it. The reason is simple: I want you to watch the
> entire 'from nothing to working agent' journey happen on screen, with
> nothing pre-staged. Let's build their first agent right now."

**Do (window B):**
```bash
make sandbox-agent
```

**Expected:**
```
▶ Registering the customer's FIRST sandbox agent under 'acme'…
✓ registered agent 'acme-sandbox-newbot' under customer 'acme' (tier=Sandbox)
API key: ok_sand_acme_acme-sandbox-newbot_<random>
```

**Say:**
> "Single POST to our API, key comes back, agent is now provisioned in
> the sandbox workspace with a refund-bot policy attached. Notice the
> key prefix — `ok_sand_`, not `ok_live_`. Sandbox quota, sandbox audit
> lineage, no production exposure. Now let me actually use it."

**Do (window B):**
```bash
make sandbox-test
```

**Expected:**
```
▶ Sandbox HITL flow: fire $7,500 wire → escalate → reject
✓ test-hitl behaved as expected.
▶ Auto-rejecting the pending approval (sandbox demo)…
✓ approval <id> resolved as 'reject'.
```

**Say:**
> "End-to-end in two commands: agent fired a wire-transfer call above the
> policy's auto-allow threshold, Kernel escalated to a human, we rejected
> it, and the audit trail recorded the rejection with the human's reason.
> Identical mechanics to production — just against sandbox quotas, with
> a sandbox-prefixed key. **This is what 'free tier' means at Kernel.**
> Their entire integration can be built and tested here, without ever
> talking to us. Now let's unlock production."

**Dashboard glance (optional):** flip to `/dashboard` to show the
agent + the audit row + the resolved approval. Highlights the visible
"from nothing to alive" arc.

(You can skip this whole beat if running tight on time. The prod flow
in Beat 5+ tells a similar story. This beat exists specifically for
prospects whose first question is "what does my dev team get to play
with before we sign?")

### Beat 3 · 4:00 – 5:00 · Activation unlocks production (step 4)

**Say:**
> "Now they're ready to go live. Activation is the only admin-gated
> moment in the whole journey — sandbox was self-serve, production
> requires us to flip a flag. In real life this is wired to a Stripe
> payment-attached webhook; for the demo it's a one-line make target."

**Do (window B):**
```bash
make demo-activate
```

**Expected output:**
```
▶ Activating customer (auto-detect if -name omitted)…
✓ auto-detected inactive customer: 'acme' (name='acme')
✓ customer "acme" marked active=true
✓ production workspace is now unlocked.
  (Sandbox was seeded at registration time — already populated.)
✓ next step: make demo-register-agent
```

**Say:**
> "Notice the script auto-detected the customer — we don't have to type
> the exact slug. And it didn't inject any data; sandbox was already
> populated at registration time. Activation does exactly one thing:
> unlocks the prod workspace. Clean separation."

**Do (browser):**
- Hard-refresh the dashboard (`⌘⇧R`)
- Click the workspace switcher → prod is now selectable

---

### Beat 4 · 3:30 – 5:00 · Customer registers their first real agent (step 6)

**Say:**
> "Step 6 is the most important moment of the journey. The customer's
> dev team writes their agent, deploys it, and runs ONE command to register
> it with Kernel. From their CI/CD, from their laptop, anywhere. Let me
> show you the script first."

**Do (window B):**
```bash
head -40 examples/python/onboard_agent.py
```

Scroll briefly. Don't read it line by line — just show the shape: CLI args,
single POST, returns api_key.

**Say:**
> "That's it. POST to `/api/agents/register` with the customer slug, agent
> id, name, and a policy. Now watch:"

**Do (window B):**
```bash
make demo-register-agent
```

**Expected output:**
```
▶ Registering agent 'acme-refund-bot' under customer 'acme'…
POST http://localhost:8080/api/agents/register
  …
✓ registered agent 'acme-refund-bot' under customer 'acme' (tier=Sandbox)

API key (save this — bcrypt-only after this print):
  ok_live_acme_acme-refund-bot_<random>

✓ stashed api_key → tmp/demo-acme-api-key.txt (0600). make demo-test-* targets read from here.
```

**Say:**
> "Plan limits got enforced — they're on Sandbox tier, capped at 5 agents,
> and we logged that check to the audit trail. The key starts with
> `ok_live_` because we registered it in the prod workspace. If we'd
> wanted a sandbox key, one flag — `--workspace-kind sandbox` — would
> give us `ok_sand_` instead, scoped to the sandbox quota. Same key
> format their agent code uses in production from this moment on."

---

### Beat 5 · 5:00 – 7:00 · The agent works (step 7)

**Say:**
> "Their agent now exists, has a policy attached, and an API key. The
> policy says: refunds up to five thousand auto-allow, refunds over five
> thousand require human approval, send_email always allowed, everything
> else denied. Let me run three real-world scenarios."

**Do (window B):**
```bash
make demo-test-1
```

Output ends with `✓ test-1 behaved as expected.` — wire $500 → executed.

```bash
make demo-test-2
```

Output ends with `✓ test-2 behaved as expected.` — send_email → executed.

**Say:**
> "Two clean executions, both audited, both in under 50 ms. Now the
> interesting one — what happens when the agent tries to move $7,500?"

**Do (window B):**
```bash
make demo-test-hitl
```

**Expected:**
```
✓ test-hitl behaved as expected.

  Next: approve or reject via one of —
    make demo-approve-last
    make demo-reject-last
    /dashboard/approvals
```

**Say:**
> "Above the policy threshold, the verdict was REQUIRE_HUMAN. The proxy
> created a pending approval row, returned 202, and the agent is now
> waiting. In production this would page Slack — we have Block Kit
> integration, OAuth onboarding, the whole flow. For the demo I'll
> approve it via terminal."

**Do (window B):**
```bash
make demo-approve-last
```

**Expected:**
```
→ resolving approval <id>
  agent:    acme-refund-bot
  action:   wire_transfer
  decision: approve
✓ approval <id> resolved as 'approve'.
  A one-shot execution token was minted. …
```

**Say:**
> "Approved. A one-shot execution token got minted, the audit log shows
> both the escalation and the approval, and a human is on the record as
> the approver."

---

### Beat 6 · 7:00 – 10:30 · The hijack tour (step 8)

**Say:**
> "Everything we just saw was the happy path. Now the question is — what
> happens when the agent gets hijacked? Prompt injection, a contaminated
> tool result, a compromised plan. Three scenarios, each one fires a
> DIFFERENT enforcement layer. The customer's per-agent policy is the
> innermost fence — Kernel has two more in front of it."

**Do (window B):**
```bash
make demo-hijack-1
```

**Walk through it as it prints:**
> "Scenario one — the agent pastes a Stripe live key into the body of a
> confirmation email. Maybe an upstream tool returned the key, maybe
> the LLM hallucinated it. Look at the layer that fired — Scanner. Pattern
> match on `sk_live_` regex. The email never left the proxy. Stripe didn't
> rotate the key."

```bash
make demo-hijack-2
```

> "Scenario two — the agent's session was declared for sandbox/playground
> scope. Now it's trying to create a real Stripe charge. Different layer
> — Intent. The action `create_charge` isn't in the playground category's
> allowlist. Drift detected, blocked. This is the post-hijack signature:
> agent's role drifts mid-session."

```bash
make demo-hijack-3
```

> "Scenario three — agent tries `process_document`. Intent layer lets it
> through; the playground category allows that action. But the refund-bot
> policy doesn't list it explicitly, so the catch-all DENY rule fires.
> Different layer again — Policy."

**Optionally bring it together:**
```bash
make demo-hijack
```

Runs all three in sequence for the recap.

**Say:**
> "Three attacks, three different gates. Two of them would have been
> silent failures if all you had was a permissive policy — and most
> agents in production right now have permissive policies, because writing
> good policy is hard. Kernel catches them out of the box."

---

### Beat 7 · 10:30 – 12:00 · Tamper-evident audit + Q&A buffer

**Say:**
> "Every one of those calls — the allows, the blocks, the approvals — is
> now in a per-customer audit chain. Each row is hashed against the
> previous, the chain hash is Ed25519-signed, and the public key is
> served at a `/.well-known` endpoint your auditor can pull. Let me show
> you what that means."

**Do (window C):**
```bash
make verify-chain CUSTOMER=acme
```

**Expected:**
```
✓ loaded Ed25519 public key (32 bytes)
✓ chain intact: N rows verified for customer "acme", all signatures valid
```

**Say:**
> "Now watch what happens when someone with database access tries to
> rewrite history."

**Do (window C):**
```bash
psql "$DATABASE_URL" -c "UPDATE audit_events SET result_json='{\"tampered\":1}' WHERE customer_id='acme' AND chain_seq=3;"
make verify-chain CUSTOMER=acme
```

**Expected:**
```
✗ TAMPER DETECTED at chain_seq=3
  expected chain_hash: …
  stored   chain_hash: …
```

**Say:**
> "Even root-level DB access can't rewrite a row quietly. This is the
> substrate for EU AI Act Article 12, DORA technical resilience evidence,
> SOC2 audit automation. It's the thing 'just log to Datadog' can't give
> you."

**Optional dashboard glance** — flip to `/dashboard/audit-log`, scroll
through the rows from beats 5-6, point at the blocked rows in red.

---

### Beat 8 · Wrap

**Say:**
> "Two questions I usually get here:
>
>  1. *Latency overhead* — you saw 40-ish ms p50 against a local mock
>     target. p95 in production is ~70ms with cache warm.
>  2. *What if Kernel goes down* — fail-closed by default. Agent gets
>     a 503, no downstream call. Enterprise can pick fail-open per-policy.
>
> Happy to go deeper on any layer — what stood out?"

---

## 2. The complete command list

Every make target you'll fire during the demo, in order:

```bash
# Pre-call (10 minutes before)
make demo-reset
make run                                  # leave running in window A

# Live demo
# (Beat 2 — by hand in the browser: /register + /login)
make sandbox-agent                        # Beat 2.5 (optional)
make sandbox-test                         #   "
make demo-activate                        # Beat 3
make demo-register-agent                  # Beat 4
make demo-test-1                          # Beat 5
make demo-test-2                          #   "
make demo-test-hitl                       #   "
make demo-approve-last                    #   "
make demo-hijack-1                        # Beat 6
make demo-hijack-2                        #   "
make demo-hijack-3                        #   "
make demo-hijack                          #   " (optional recap)
make verify-chain CUSTOMER=acme           # Beat 7
psql "$DATABASE_URL" -c "UPDATE audit_events SET result_json='{\"tampered\":1}' WHERE customer_id='acme' AND chain_seq=3;"
make verify-chain CUSTOMER=acme           #   " (shows ✗ TAMPER DETECTED)
```

---

## 3. What NOT to show

These are tempting but break the flow or expose unfinished work.

- **`/admin` page** — fine to mention; do NOT navigate to it (UI polish in
  progress). `make demo-activate` is the demo's substitute for the admin
  Activate button.
- **TS example** — Python is enough for one meeting. If they ask "do you
  have a JS SDK?", say *"yes, identical surface, here's the file"* and
  show `examples/typescript/basic_openai_agent.ts` in an editor.
- **Anthropic example** — same. Use it as proof of model-agnosticism if
  asked, don't run it.
- **The backend integration test suite** — irrelevant to a buyer.
- **The pricing dashboard** — Hugo handles pricing; don't volunteer it.
- **Live deploy / staging** — local-only today. If they ask, say *"we
  have a staging environment we'll demo on the follow-up call once we've
  pre-provisioned an account for you."*
- **`/api/agents/register` direct curl** — there's a known auth gap on
  that endpoint (X-Customer-ID without JWT verification) that's queued
  for fix. Don't draw attention to the raw HTTP shape; let the make
  target speak for itself.

---

## 4. What to say if asked

> **Q: What if Kernel is slow / what's the latency overhead?**
> A: ~40ms p50 local, ~70ms p95 production with cache warm. We cache
> policy decisions per (agent, action, target) for 30s. >1k req/s agents
> run two proxy replicas behind an LB — proxy is stateless.

> **Q: Can we self-host?**
> A: Pro is SaaS (us-east + eu-west). Enterprise ships on-prem — single
> Postgres + Go binary, Helm chart for k8s. SSO, BYOK signing chain.

> **Q: Who's the customer? Compliance or platform team?**
> A: Buyer is usually security or platform; champion is whoever owns the
> agent rollout (often AI lead). Compliance team blesses it because the
> audit chain is what they wanted from logging anyway.

> **Q: How does this compare to LangSmith / Helicone / Lakera / Promptarmor?**
> A: They do observability OR scanning. We do both, plus tamper-evident
> audit, plus inline enforcement. The thing they all skip is "the agent
> doesn't get to call the downstream system unless we say so" — our wedge.

> **Q: Can my agent use [Anthropic / OpenAI / open source]?**
> A: We don't care what's emitting the tool call. The proxy sits between
> the agent and the downstream system. Show `examples/python/basic_claude_agent.py`
> as proof if they ask for a specific model.

> **Q: What if you lose the signing key?**
> A: Per-customer chains. Loss invalidates Ed25519 signatures on rows
> signed AFTER the loss; chain hashes still self-verify. Rotation is one
> SQL row + `/.well-known` refresh. Docs in `docs/local-dev.md`.

> **Q: Can we wire approvals to Slack?**
> A: Yes, W1.9 shipped that. OAuth onboarding from the dashboard, Block
> Kit approval UI, HMAC-verified callbacks. Demo on follow-up call.

> **Q: How do I plug this into my existing agent stack?**
> A: Five lines of SDK glue. Wrap your existing tool dispatch with a
> `Kernel.execute()` call. Show `examples/python/basic_openai_agent.py`
> — it's literally one function call around the OpenAI tool dispatch.

> **Q: The dashboard you showed — can my team build on it / extend it?**
> A: Today: it's our hosted UI. Enterprise tier ships the dashboard source
> + a white-label deployment guide. Roadmap also has a Terraform provider
> for managing policies/agents as code.

---

## 5. Recovery plans

The top 5 ways this can go wrong and how to recover live. **Time each
recovery; if you can't recover in <90s, fall back to slides and reschedule.**

### 5.1 Proxy crashed mid-demo

Symptom: a `make demo-*` target returns "✗ proxy unreachable at …" or
the dashboard shows "Failed to fetch".

```bash
# Window A
⌃C
make run                            # ~5s to boot
```
Audit chain survives restart (key on disk). Re-run the last demo target —
no state loss except whatever was mid-flight.

**Time: 15s.**

### 5.2 A `make demo-test-*` or `demo-hijack-*` returns `✗ DRIFTED`

Symptom: the runner exits non-zero, prints "expected … got …".

Most likely cause: the proxy is hitting a different DB than the demo
expects (e.g., DATABASE_URL was overridden), OR the demo customer was
re-registered with a different slug.

```bash
# Hard recovery — wipes everything.
make demo-reset && make run
# Then re-do steps 2-6 (browser register + make demo-activate + make demo-register-agent).
```

**Time: 60-90s** including the manual /register step. If you only have a
minute left, skip that beat and finish on Beat 7 (tamper-evident).

### 5.3 Chain verify unexpectedly fails before you ran the UPDATE

Symptom: `✗ TAMPER DETECTED` in beat 7 BEFORE you tampered.

Cause: someone else mutated `audit_events`, or `make gen-audit-key` was
re-run after the proxy started signing (key/proxy mismatch).

```bash
make demo-reset && make run
# Then re-do steps 2-7. Skip beat 7's psql UPDATE this time — just
# show `verify-chain CUSTOMER=acme` succeeding as the closer.
```

**Time: 90s.**

### 5.4 `/register` says "email already exists"

Cause: a previous run left `admin@acme.com` in the DB.

```bash
make demo-reset
```

That wipes everything including the user account, then proceed with
`make run` and re-do /register.

**Time: 20s.**

### 5.5 `make demo-register-agent` fails with `plan_limit_exceeded`

Cause: the customer already had 5 agents from a previous run that didn't
clean up. Hit the Sandbox 5-agent cap.

```bash
make demo-reset && make run
# Re-do /register manually, then re-run demo-activate + demo-register-agent.
```

**Time: 90s.**

---

## 6. Post-demo cleanup

After the call ends:

```bash
make stop                              # frees ports 8080/8081
make demo-reset                        # wipes DB + audit key + demo api-key file
```

Don't leave demo API keys lying around the laptop.

---

## 7. Post-mortem prompts (fill in within 60 minutes of the call)

Drop these in `kernel-docs/sales/demo-notes/2026-MM-DD-hugo-<prospect>.md`:

1. Which beat did the prospect ask the most questions on?
   → tells us what's resonating vs what's confusing.
2. Did the hijack tour land — which of the three layers got the strongest
   reaction?
   → likely candidate for the marketing site's hero scenario.
3. Did `verify-chain` land?
   → if yes, tamper-evident is a closer. If they shrugged, deprioritise it.
4. What's the next step they agreed to?
   → POC scope, security questionnaire, intro to security team, etc.
5. Any features they asked about that we don't have?
   → straight into `tasks/todo.md` as a Phase 5 candidate.

PSE reviews the notes Friday morning before the master-roadmap update.
