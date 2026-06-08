# Kernel — Engineering TODO

**This file is a pointer.** Live engineering execution lives in `kernel-docs/`:

- [`kernel-docs/engineering/tasks.md`](../../../kernel-docs/engineering/tasks.md) — Live claim list per agent (PSE / SSE-backend / SSE-frontend / QA). Read this for *what's next*.
- [`kernel-docs/engineering/master-roadmap.md`](../../../kernel-docs/engineering/master-roadmap.md) — Strategy + sequencing for Weeks 1-6. Read this for *why*.
- [`kernel-docs/engineering/daily/YYYY-MM-DD.md`](../../../kernel-docs/engineering/daily/) — Daily async standup. One paragraph per agent. Jimmy + CPO read for situational awareness.
- [`kernel-docs/engineering/weekly/YYYY-MM-DD.md`](../../../kernel-docs/engineering/weekly/) — Friday deep sync (CPO + PSE).
- [`kernel-docs/marketing/feature-truth.md`](../../../kernel-docs/marketing/feature-truth.md) — Source of truth for "shipped vs roadmap" on the website. Every shipped item flips a row here.

**Why the move?** As of 2026-05-24, the eng team is 4 agents (PSE + SSE-backend + SSE-frontend + QA) plus CPO + Hugo + Jimmy. Different audiences need different docs, and most docs are non-code (specs, strategy, daily standups). `kernel-docs/` centralizes all of it next to the marketing + pricing docs so there's one place to look.

**What stays in `tasks/`?**

- `tasks/lessons.md` stays here. It's code-adjacent ("before you open a DB-touching PR, read this") and lives next to the code it teaches you about.
- `tasks/e2e-preflight.md` stays here. It's a one-shot run log from a specific date, not a living doc.

**For the historical record**: the prior `tasks/todo.md` lived here from late 2025 through 2026-05-23 with the original 8-phase plan. That content was absorbed into `master-roadmap.md` §2-§7 and the §Shipped log of `tasks.md`. Nothing was lost.

— PSE, 2026-05-24

[ ] [Backend hygiene] Lint debt carved out of §2 PR — needs a cleanup branch.
    - SA1019 OPA v0 in policy/engine.go — track in ADR if migration to OPA v1 is the right call.
    - SA5011 nil-deref in handler_agent_action.go:175 — INVESTIGATE FIRST.
      The static analyzer thinks a nil check is suspect; either prove it's
      unreachable (then suppress with explanation) or fix the underlying
      nil-deref window.
    - Fire-and-forget Slack/agent-mgmt/approval errors — audit each; if they're
      truly fire-and-forget, ensure they at least log via slog.Error before
      discarding.
    Owner: SSE-backend (next "backend hygiene" slice).
    Priority: P2 — none are exploitable today but they're a code-quality drag.
- [ ] [FE] Notification preferences UI must render tamper_detected toggle as
    locked (disabled control + tooltip: "Security-critical events cannot
    be muted. Configure delivery destinations instead."). The API accepts
    writes for compatibility but the resolver ignores them by design (see
    UnmuteableEvents in internal/notification/preferences.go).
    Owner: FE.
    Priority: P1 — UX clarity gap, ships when §5 FE work lands.

- [ ] [CPO + FE] Decide presentation of outbound webhooks in the user-level
    notification preferences UI. Webhook subscriptions are endpoint-scoped
    (customer-level), not user-scoped. Recommendation: omit "webhook" from
    the per-user channels matrix entirely, link to /dashboard/webhooks
    instead. See doc comment in internal/proxy/handler_webhook_emit.go.
    Owner: CPO decision, FE implementation.
    Priority: P1 — required before §5 FE ships, otherwise users see a
    no-op toggle.

- [ ] [SSE-backend] Optional notification_preferences index for high-admin
    customers. AnyAdminEnabled is currently N+1 (one ListForUser per
    admin, short-circuits on first enabled). At expected v1 scale
    (10s of admins per customer) per-call cost is ~50µs via the
    existing idx_notif_prefs_user index — 5ms total worst-case. If any
    single customer crosses ~200 admins, swap AnyAdminEnabled to a
    single-query implementation backed by:
      CREATE INDEX idx_notif_prefs_opt_outs
        ON notification_preferences(event_type, channel, user_id)
        WHERE enabled = FALSE;
    A partial index on the EXCEPTIONS (opt-outs are rare; most users
    default-on) lets a single `SELECT 1 ... WHERE user_id = ANY($N)
    AND event_type = $E AND channel = $C AND enabled = FALSE` answer
    "are ALL admins opted out?" in one round-trip. Confirm with EXPLAIN
    before adding the index. PSE 2026-06-06.
    Owner: SSE-backend.
    Priority: P3 — defer until a customer crosses the threshold.
