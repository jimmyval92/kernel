# Kernel Pricing Strategy — Decision Document for Hugo

**Date:** 2026-05-20
**Decision deadline:** Before Monday 2026-05-25 launch

---

## Recommended Tier Structure

**Primary meter: actions/month.** Every `POST /v1/agent-action` that enters the enforcement pipeline is already tracked via `audit_events`. No new instrumentation needed. Agent count is a weaker meter — it punishes customers who correctly separate agents by concern and doesn't correlate with value delivered.

### Sandbox — $0/month (free forever)

Prove value, capture leads, create conversion pressure. Not enough for production.

| Dimension | Limit |
|-----------|-------|
| Actions/month | 1,000 |
| Agents | 5 |
| Policies/agent | 3 |
| Audit retention | 7 days |
| Guardrails | All 5 scanners |
| Control groups | Quota + circuit breaker (no budget caps) |
| HITL | 10 pending approvals max |
| Encryption | No |
| Tamper-evident logs | No |
| Webhooks | 1 target |
| API keys | `ok_sand_...` only |

**Why these gates:** Budget caps excluded because fintech prospects need them most — forces upgrade. Encryption excluded because any customer handling PHI/PII/financial data needs it — hard conversion trigger. 7-day retention means compliance teams can't use this for real oversight.

### Pro — $2,500/month ($30k/year)

The default tier for mid-market companies deploying agents in production. Priced within CISO discretionary budget (~$5k/mo without board approval).

| Dimension | Limit |
|-----------|-------|
| Actions/month | 50,000 (overage: $0.03/action) |
| Agents | 25 |
| Policies/agent | 10 |
| Audit retention | 90 days |
| Control groups | Full (quota + budget + circuit breaker) |
| HITL | Unlimited |
| Encryption | Included |
| Tamper-evident logs | Included |
| Webhooks | 5 targets |
| Blueprint library | Full |
| Team seats | 5 users |
| Support | Email, 48hr SLA |

**Price justification:**
- Compliance officer salary: $150-200k/yr. Kernel replaces 15-20% of manual agent oversight.
- SOC2 audit: $50-100k/yr. Tamper-evident logs reduce audit scope.
- Single unauthorized agent action in fintech: $100k-$10M+ in breach response/fines.
- 50k actions/mo = ~170 actions/agent/day for 10 agents. Covers typical mid-market production workload.

### Enterprise — Custom (floor: $5,000/month)

| Dimension | Limit |
|-----------|-------|
| Actions/month | Custom (volume discounts >500k) |
| Agents | Unlimited |
| Audit retention | 1 year+ (configurable) |
| Encryption | Included + BYOK |
| AI policy agent | Natural language to YAML |
| Custom scanner rules | Yes |
| SSO | SAML/OIDC |
| On-prem | Available |
| Custom policy authoring | Jimmy writes initial policies during onboarding |
| Support | Dedicated Slack, 4hr SLA, quarterly review |

---

## Feature Packaging

| Feature | Sandbox | Pro | Enterprise |
|---------|---------|-----|------------|
| Guardrail scanners | All 5 | All 5 | All 5 + custom |
| Budget caps | No | Yes | Yes |
| Envelope encryption | No | Yes | Yes + BYOK |
| Tamper-evident logs | No | Yes | Yes + export + verifier CLI |
| HITL escalation | 10 max | Unlimited | Unlimited + custom notif |
| Blueprint library | 3 templates | Full | Full + custom |
| AI policy agent | No | No | Yes |
| SSO | No | No | SAML/OIDC |
| On-prem | No | No | Available |

**Why encryption + tamper-evidence at Pro, not Enterprise:** Without them, Pro is just a policy engine with a dashboard — open-source alternatives exist. Including them makes Pro the obvious choice for regulated companies and makes it sticky. Enterprise differentiates on SSO, on-prem, custom scanners, AI policy agent, and white-glove service.

---

## Pricing Experiments for Next 5 Sales Calls

### Discovery questions (every call, in order)

1. "How many AI agents are you running today, and what do they do?"
2. "What's your current governance model? Who approves high-risk actions?"
3. "Have you had an incident where an agent did something unexpected?"
4. "Who signs off on security tooling, and what's their approval process for this price range?"

### Anchoring experiments (one per call)

| Call | Strategy | Script | Watch for |
|------|----------|--------|-----------|
| 1 | High anchor | "Enterprise customers invest $8-12k/mo. For your scale, ~$5k/mo." | Flinch point |
| 2 | Value anchor | "How much did your last SOC2 audit cost? Pro at $2,500/mo includes tamper-evident logs that reduce audit scope." | SOC2 anchor vs. dollar anchor? |
| 3 | Published tiers | Show all 3 tiers. "Most teams start on Pro at $2,500/mo." | Which tier gets attention? |
| 4 | Actions-based | "We charge per action. At your volume, ~$X/mo." | Per-action pushback? Prefer flat? |
| 5 | Reverse auction | "What would Kernel need to do to justify $3k/mo?" | They reveal what closes the deal |

### Capture after every call

- Annual pricing/discount interest?
- Free trial vs. free tier preference?
- Which feature got most follow-up?
- Competitors or internal build mentioned?
- Reaction to "encryption"? To "tamper-evident"?
- Month-to-month or annual?

### Additional qualifying questions

- "If Pro included tamper-evident logs but not encryption, would that be a dealbreaker?"
- "Flat monthly rate or per-action with lower base?"
- "How many actions/month do your agents generate?"

---

## 3 Decisions for Hugo (yes/no)

### 1. Approve $2,500/month Pro price point

$30k/year positions Kernel as security infrastructure. Within CISO discretionary budget. 3-6x cheaper than compliance platforms (Vanta $10-25k/yr). First 5 calls will validate.

**Yes** = quote $2,500/mo starting this week.
**No** = alternative number needed before Monday.

### 2. Include encryption + tamper-evident logs in Pro

Without them, Pro is a policy engine with a dashboard — OSS alternatives exist. Including them makes Pro compelling for regulated companies. Enterprise differentiates on SSO, on-prem, AI policy agent, and white-glove.

**Yes** = Pro includes encryption + tamper-evident logs.
**No** = gate to Enterprise, lower Pro to ~$1,000-1,500/mo.

### 3. No published pricing until after 5+ sales calls

Sales-led for first 10-20 customers. Run different anchoring strategies. Website says "Request pricing." Converge on public price with data.

**Yes** = no public pricing until after 5+ calls.
**No** = publish tiers on website before launch.

---

## Competitive Positioning

### vs. API Gateways (Kong $50k+/yr, Apigee $30k+/yr)

Kong/Apigee secure HTTP traffic. Kernel secures agent decisions. An agent calling Stripe through Kong still has unrestricted authority — Kong doesn't know if a $50k refund is appropriate. Kernel does. Cheaper while solving a problem they don't address.

### vs. AI Guardrails (Lakera $500-2k/mo, Guardrails AI OSS)

Guardrail products filter prompts/outputs (LLM layer). Kernel governs actions (execution layer). Lakera catches injection on the way in. Kernel catches an agent wiring $50k to an unauthorized account — even with a clean prompt. A CISO buying Lakera still needs HITL, audit logging, encryption, and compliance reporting.

### vs. Compliance Platforms (Vanta $10-25k/yr, Drata $12-24k/yr)

Vanta/Drata help pass audits. Kernel prevents the incidents audits detect. Complementary. But Kernel's tamper-evident logs produce evidence Vanta would need to collect separately. For companies whose compliance concern is AI agents, Kernel subsumes the relevant slice.
