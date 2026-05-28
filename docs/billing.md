# Billing (sales-led, manual invoice flow)

> **Status**: bridge process for customers 1–20. Self-serve Stripe checkout is deliberately out of scope per `AGENT_BRIEFING.md` — sales-led for the first ~20 customers per Hugo's direction.
> **Owner**: Hugo (CEO, deal closer) + Jimmy (CTO, technical signoff).
> **Pairs with**: `kernel-docs/pricing/tiers-v1.md` (tier numbers + enforcement spec).

This doc captures the end-to-end flow for converting a sales-qualified prospect into a paying, activated customer until the Stripe self-serve flow ships. **If a step here drifts from reality, update this doc first** — sales conversations are higher-leverage than back-of-napkin runbooks.

---

## 1 — Stages

```
Prospect → Sandbox sign-up → Sales-qualified → Quote → Wire/invoice → Activate → Production
   (free)        (free)            (Hugo)      (Hugo)     (Stripe-less)  (admin)     (live SDK)
```

A prospect can sit in Sandbox indefinitely. Activation only happens after the invoice clears.

---

## 2 — Per-stage actions

### 2.1 — Sandbox sign-up (self-serve, free)

- Prospect visits `kernel.so/playground` → email gate → 60-minute JWT.
- Or signs up via `/api/customers/register` → `customers` row created, sandbox + prod workspaces autocreated (per `customer.Store.CreateCustomer`).
- Default `plan_tier = 'Sandbox'`. `active = TRUE`, `blocked = FALSE`.
- Sandbox quotas enforce automatically (5 agents, 5k actions/mo, 7-day audit retention) — no manual intervention.

**Nothing to bill yet.** The customer can run the SDK against their sandbox keys (`ok_sand_…`) with the full Sandbox feature set, including envelope encryption (spec §1.2 change 1).

### 2.2 — Sales qualification (Hugo)

When a Sandbox customer expresses interest in Pro/Enterprise:

1. **Hugo runs the discovery call.** Output is a `kernel-docs/sales/notes/<customer>.md` capture: industry, agent count expected, action-volume forecast, regulatory scope (FCA/SOX/HIPAA/GDPR/DORA), buyer + reviewer roles, security review pace.
2. **Match to tier per `tiers-v1.md` §1.1**:
   - Volume <50k actions/mo, no SSO/BYOK/SOC2 → **Pro** ($2,500/mo).
   - Volume 50k–150k, no Enterprise features → still Pro with overage; flag for upgrade conversation.
   - Volume >150k OR needs SSO/BYOK/SOC2/on-prem/EU residency → **Enterprise** (custom; target $50k+ ACV per spec §1.1).
3. **Quote pricing per `tiers-v1.md` §1.1.** Do NOT improvise numbers — the spec is the source of truth.

### 2.3 — Invoice issue

Until Stripe wiring lands, invoices go out manually:

1. **Pro tier**: Hugo emails a PDF invoice from `Invoicely` (or equivalent — see `kernel-docs/sales/invoice-template.pdf` once shipped). Terms: NET-30, USD wire transfer. Payment instructions inline.
2. **Enterprise**: contract-led. Hugo + Jimmy draft an MSA + order form (`kernel-docs/sales/templates/msa.md`, `order-form.md` — TBD), counter-signed before invoicing. Payment can be NET-60 with quarterly billing for big-ACV deals.
3. **Track in** `kernel-docs/sales/deals.md` (one row per deal: customer, tier, ACV, status, expected close, invoice number).

### 2.4 — Payment receipt

When the wire/ACH lands:

1. Hugo updates `kernel-docs/sales/deals.md` (`status = paid`, paid_at).
2. Hugo (or Jimmy) records the Stripe customer ID + subscription ID **manually** in the DB via:
   ```sql
   UPDATE customers SET
     stripe_customer_id    = 'cus_manual_XXXX',
     stripe_subscription_id = 'sub_manual_YYYY',
     billing_email         = 'billing@customer.com',
     price_tier            = 'pro_monthly'
   WHERE id = '<customer_id>';
   ```
   (Columns shipped in migration 000016 — nullable, no enforcement yet; they're a parking spot so when Stripe wiring lands, the migration is a 2-day job not 2-month.)
3. **Don't grant production access until step 2 is done.** The admin dashboard's Activate button is the gate.

### 2.5 — Activate (admin)

```
POST /api/admin/customers/{id}/activate
Authorization: Bearer <admin JWT>
```

- Gated by `KERNEL_ADMIN_EMAILS` env var allowlist.
- Sets `customers.active = TRUE`, `blocked = FALSE`, records `activated_at` + `activated_by`.
- **Triggers `customer.SeedSandbox()`** — populates the sandbox workspace with 3 demo agents, 2 policies, 50 fake audit events, 1 pending approval. The customer's dashboard is no longer empty on first login.
- Response includes the seeded agent API keys — share with the customer's engineering lead via 1Password (never email/Slack plaintext).

### 2.6 — Production live

Customer is now on the paid tier:

- Their SDK calls hit `/v1/agent-action` → workspace-counter enforcement kicks in per their tier limits.
- Pro overage (50k–150k actions/mo) accrues `metered_overage`-tagged audit entries — billing pulls these monthly to compute the invoice add-on.
- Hard ceiling (150k for Pro) returns 402 `plan_ceiling_hit` → SDK fires the customer's `PlanCeilingHit` exception path → their on-call should escalate to us for an Enterprise conversation.
- Pre-emptive ceiling lift: if a customer is approaching 150k and the Enterprise contract is mid-flight, Hugo/Jimmy can override via `POST /api/admin/customers/{id}/ceiling {"ceiling": 250000}` (spec §1.4 mitigation).

---

## 3 — Monthly billing run

Until Stripe wiring lands, billing is manual at the start of each month:

1. **Query overage usage**:
   ```sql
   SELECT
     customer_id,
     workspace_id,
     COUNT(*) FILTER (WHERE 'metered_overage' = ANY(SELECT jsonb_array_elements_text(tags))) AS overage_actions
   FROM audit_events
   WHERE event = 'action_executed'
     AND created_at >= date_trunc('month', NOW() - INTERVAL '1 month')
     AND created_at <  date_trunc('month', NOW())
   GROUP BY customer_id, workspace_id;
   ```
2. **Compute overage charge**: `overage_actions × OverageCentsPerAction` (5 for Pro per `tiers-v1.md` §2.2 → $0.05/action).
3. **Hugo issues invoice** for base subscription + overage line item.
4. **Update `deals.md`** with the month's billing total.

When Stripe ships: replace step 1–3 with a Stripe Subscription Item metered usage report. Workflow becomes a single API call per customer at month boundary.

---

## 4 — Block / refund flow

If a customer churns or pays late:

- **Pause access**: `POST /api/admin/customers/{id}/block` → all SDK requests 403 immediately. `customers.blocked = TRUE`. Audit trail captures who/when.
- **Restore**: `POST /api/admin/customers/{id}/activate` → flips `blocked = FALSE`, re-seeds the sandbox if needed (idempotent).
- **Refund**: manual via the bank — we never collected money via Stripe so there's nothing automated to refund. Update `deals.md` with the refund record.

---

## 5 — Pricing validation gate (open)

Per `tiers-v1.md` §1.5, **don't put numbers on the public marketing page until 5 sales calls validate the pricing.** The numbers in `tiers-v1.md` § 1.1 are correct in `internal/plan/manager.go::Tiers`, but the public-facing pricing page should stay vague (`/pricing` → "Talk to us") until Hugo confirms after the 5-call cycle.

Hugo owns the 5-call validation tracking sheet.

---

## 6 — Open Hugo decisions (block before scaling)

These each unblock a piece of the billing flow. Resolve before the 5th paying customer:

1. **150k Pro hard ceiling**: `tiers-v1.md` §1.4 recommended yes. Schema is in place; enforcement live. If Hugo wants overage-only, flip `HardActionCeiling: 150_000` → `-1` in `plan.Tiers[TierPro]`.
2. **Annual prepay discount**: not implemented. Spec §3 defers to v2 of pricing.
3. **EUR billing for EU customers**: USD-only at launch. First EU Enterprise contract triggers this.
4. **Auto-charge via Stripe**: deferred until 20+ customers. Until then this manual flow scales fine.

---

## 7 — Things you (the engineering agent) won't do

- **Don't auto-invoice on activation.** Hugo runs the invoice cycle by hand for the first 20 customers — it's a sales-relationship touchpoint, not a technical one.
- **Don't add a "billing" tab in the customer dashboard.** Customers see their invoices via Hugo's email, not the app. Building a self-serve billing UI is the Stripe-wiring task, not this bridge process.
- **Don't expose ceiling-override controls to customers.** It's an admin lever only. Customers asking "can you bump my ceiling?" goes to Hugo → Hugo decides → Hugo calls the admin endpoint.
