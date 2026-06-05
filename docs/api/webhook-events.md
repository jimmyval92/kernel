# Outbound Webhook Events — v1 Public Contract

Customer-configurable HTTPS endpoints registered via `POST /api/webhooks` receive
HMAC-SHA256-signed JSON bodies whenever one of the six events below fires for
their customer. Delivery is async (polling worker), with retry on transient
failures and a strict cap so a broken receiver can never fan out forever.

This document is the **public** schema. Adding/removing a top-level field
inside any event payload is a breaking change and requires a major-version
bump on the header (`X-Kernel-Event-Version`) shipped alongside `v1` during a
deprecation window — see "Versioning" at the bottom.

---

## Common request shape

Every delivery is a `POST` to the URL the customer configured. The same
headers go out for every event:

| Header               | Value                                                                                              |
| -------------------- | -------------------------------------------------------------------------------------------------- |
| `Content-Type`       | `application/json`                                                                                 |
| `X-Kernel-Event`     | One of the 6 event types (`customer.registered`, `customer.activated`, …)                          |
| `X-Kernel-Delivery`  | UUID — unique per delivery attempt row, stable across retries of the same attempt                  |
| `X-Kernel-Timestamp` | Unix seconds at sign time. Receivers MUST reject `abs(now - t) > 300s`                             |
| `X-Kernel-Signature` | `t=<unix>,v1=<hex>` — see "Signature verification" below                                           |

**Body**: a single JSON object with a stable set of fields per event type
(documented per-event below).

---

## Signature verification

We sign over the canonical string

```
<unix-timestamp> + "." + <raw body bytes>
```

with HMAC-SHA256, keyed by the per-endpoint secret returned to the customer
exactly **once** at `POST /api/webhooks` (and again on rotate). The signature
travels as the `v1=` field of `X-Kernel-Signature`.

This is the Stripe pattern. The timestamp-in-signature is what makes captured
deliveries unreplayable — without it, a leaked body + signature stays valid
forever.

**A correct verifier MUST do all three checks**, in this order:

1. Parse `t=` and `v1=` out of the header (split on comma, then `=`).
2. Reject if `abs(now_unix - t) > 300`. This is the freshness check.
3. Recompute `HMAC_SHA256(secret, str(t) + "." + raw_body)` and compare
   constant-time against `v1`.

Skipping step 2 leaves you vulnerable to indefinite replay.

A complete Python receiver (FastAPI) is in
[`internal/proxy/webhook_outbound_integration_test.go`](../../internal/proxy/webhook_outbound_integration_test.go)
as a doc-comment near the top — copy it verbatim and swap in your secret.

---

## Event types

### `customer.registered`

Fires once per customer, at the 201 from `POST /api/auth/register`.

```json
{
  "customer_id":   "cus_abc123",
  "email":         "admin@acme.example",
  "registered_at": "2026-06-05T14:23:01Z"
}
```

| Field           | Type     | Notes                                                       |
| --------------- | -------- | ----------------------------------------------------------- |
| `customer_id`   | string   | Stable customer slug.                                       |
| `email`         | string   | The admin email used at registration.                       |
| `registered_at` | RFC3339  | UTC, second precision.                                      |

### `customer.activated`

Fires when an operator with admin privileges flips a customer from inactive
to active via `POST /admin/activate`. Idempotent: fires at most once per
activation transition.

```json
{
  "customer_id":  "cus_abc123",
  "activated_by": "ops@kernel.example",
  "activated_at": "2026-06-05T14:25:00Z"
}
```

| Field          | Type    | Notes                                                |
| -------------- | ------- | ---------------------------------------------------- |
| `customer_id`  | string  |                                                      |
| `activated_by` | string  | Email of the admin operator that activated.          |
| `activated_at` | RFC3339 |                                                      |

### `agent.registered`

Fires at the 201 from `POST /api/agents/register`. Note: the API key itself is
NEVER in the webhook body — it's returned only in the synchronous 201
response.

```json
{
  "customer_id":    "cus_abc123",
  "agent_id":       "refund-bot",
  "agent_name":     "Refund Bot",
  "workspace_kind": "prod"
}
```

| Field            | Type   | Notes                                              |
| ---------------- | ------ | -------------------------------------------------- |
| `customer_id`    | string |                                                    |
| `agent_id`       | string | Customer-supplied stable id.                       |
| `agent_name`     | string | Human-friendly name from the create request.       |
| `workspace_kind` | string | One of `prod`, `sandbox`.                          |

### `hitl.requested`

Fires when an action evaluation returns `REQUIRE_HUMAN` and a row lands in
`pending_approvals`. The same delivery fires whether the escalation came from
the unified `/v1/agent-action` path or the 3-step session+token path.

```json
{
  "customer_id": "cus_abc123",
  "agent_id":    "refund-bot",
  "approval_id": "appr_xyz789",
  "action":      "refund",
  "amount":      150.00,
  "currency":    "USD",
  "chain_id":    "chain_001",
  "reason":      "amount over auto-approve cap"
}
```

| Field         | Type            | Notes                                                   |
| ------------- | --------------- | ------------------------------------------------------- |
| `customer_id` | string          |                                                         |
| `agent_id`    | string          |                                                         |
| `approval_id` | string          | Use to call `POST /api/approvals/decision` to resolve.  |
| `action`      | string          | The action that escalated.                              |
| `amount`      | number / null   | Present when the action carried a monetary amount.      |
| `currency`    | string / empty  | Present alongside `amount`.                             |
| `chain_id`    | string          | Audit chain id — joins the decision back into audit.    |
| `reason`      | string / absent | Present on the `/v1/agent-action` path only.            |

### `hitl.resolved`

Fires once per approval, exactly when the human approves or rejects. The
`decision` field carries the verdict.

```json
{
  "customer_id": "cus_abc123",
  "agent_id":    "refund-bot",
  "approval_id": "appr_xyz789",
  "action":      "refund",
  "decision":    "approved",
  "approver":    "manager@acme.example",
  "token_id":    "tok_def456",
  "chain_id":    "chain_001"
}
```

On rejection, the same shape with `decision: "rejected"`, `reason: "<human's reason>"`,
and no `token_id`.

| Field         | Type           | Notes                                            |
| ------------- | -------------- | ------------------------------------------------ |
| `customer_id` | string         |                                                  |
| `agent_id`    | string         |                                                  |
| `approval_id` | string         |                                                  |
| `action`      | string         |                                                  |
| `decision`    | enum           | `approved` \| `rejected`.                        |
| `approver`    | string         | Email of the human who resolved.                 |
| `token_id`    | string         | Present only on `approved`.                      |
| `reason`      | string         | Present only on `rejected`.                      |
| `chain_id`    | string         |                                                  |

### `policy.attached`

Fires when an operator attaches one or more policies to an agent via
`PUT /api/agents/{id}/policies`.

```json
{
  "customer_id": "cus_abc123",
  "agent_id":    "refund-bot",
  "policy_ids":  ["pol_basic", "pol_pii_redact"],
  "attached_by": "ops@kernel.example"
}
```

| Field         | Type     | Notes                                                |
| ------------- | -------- | ---------------------------------------------------- |
| `customer_id` | string   |                                                      |
| `agent_id`    | string   |                                                      |
| `policy_ids`  | string[] | The full set of policies attached in this call.      |
| `attached_by` | string   | Email of the operator from the JWT.                  |

---

## Delivery semantics

- **Retry**: 5 attempts max. Backoff `1s → 5s → 30s → 5min → 1hr` with ±20%
  jitter per attempt (anti-thundering-herd).
- **2xx** → delivery marked `delivered_at`, no further attempts.
- **4xx** → marked `failed_permanently_at` after the first attempt. No retry.
  4xx is "your URL is misconfigured" — the worker doesn't second-guess.
- **5xx / network error / timeout** → retryable. After 5 attempts (≈5.5
  minutes of wall-clock), the row is stamped `failed_permanently_at`.
- **Connect timeout 5s, total request timeout 30s** — applied per attempt.
- **Response body**: only the first 2KB of the receiver's response is stored
  for debugging (visible in `GET /api/webhooks/{id}/deliveries`); the rest is
  silently dropped.

Failed deliveries are visible at `GET /api/webhooks/{id}/deliveries` with
`attempt_count`, `last_response_status`, and `failed_permanently: true`.

---

## SSRF / DNS safety

Customer-supplied URLs are validated against a private-address blocklist at
both **create time** AND **send time** (per attempt). The send-time re-check
is the DNS-rebinding defense: a customer can register a clean public URL and
then re-point its DNS to `169.254.169.254` between create and the first
attempt. The worker re-resolves on every attempt and stamps
`failed_permanently_at` with `"resolved to private address"` rather than
fetching the metadata endpoint.

Blocked address ranges:

```
IPv4: 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
      172.16.0.0/12, 192.168.0.0/16
IPv6: ::1/128, fc00::/7, fe80::/10
```

`100.64.0.0/10` (CGNAT) is intentionally NOT blocked — some customers route
legitimate receivers through Tailscale.

---

## Secret rotation

`POST /api/webhooks/{id}/rotate-secret` returns a fresh secret and
invalidates the old one immediately. Critically: **in-flight deliveries that
were already enqueued with the old secret will sign with the NEW one** on
their next attempt. The worker reads the current secret at sign time, not
enqueue time.

Practical consequence: update your verifier with the new secret BEFORE
calling rotate, or any pending retries will 401 at your receiver. The
`/rotate-secret` response surfaces this warning verbatim.

---

## Versioning

`X-Kernel-Signature` uses a versioned scheme (`v1=…`). Any future change to
the signing string format will ship `v2=…` alongside `v1=…` for a deprecation
window of at least 90 days, with the cutover announced via this document
+ a `customer.webhook_signature_deprecated` event.

Adding a NEW event type is not a breaking change — receivers who don't
subscribe to it never see it.

Adding a NEW top-level field to an existing event payload is also not
breaking — receivers MUST tolerate unknown fields (forward-compatibility
contract).

REMOVING a field, RENAMING a field, or CHANGING a field's type IS breaking
and requires a major version bump.
