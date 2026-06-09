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

- [ ] [SDK / Python] Sprint 04 Python SDK polish backlog — surfaced by
    Demo Engineer dogfooding in PR #19 while building the Pydantic AI
    marquee at examples/agents-in-action/. Four concrete items:

    a) Publish `onkernel` Python SDK to PyPI. Until then every demo
       and customer integration requires `git+https` install plus
       `tool.hatch.metadata.allow-direct-references = true` in
       pyproject.toml. Real friction for buyers cloning a starter
       cold. Operational task — packaging metadata + PyPI namespace
       claim + first release tag.

    b) Refactor `ApprovalRequiredError` (raised for 202) to a
       control-flow signal instead of an exception. Options:
       - `KernelOutcome` enum return shape (Allowed / Blocked /
         RequiresHuman / Denied) that callers branch on
       - AsyncIterator of events
       Today the per-tool try/except has to catch a "happy-ish" path
       as an exception, which is noisy and hostile to LLM
       tool-dispatch layers. See verdict-normalizer wrapper pattern
       in examples/agents-in-action/fintech-refund-bot/kernel_client.py
       — that wrapper exists ONLY because the SDK forces it.

    c) Split `PolicyDeniedError` into sibling exception classes:
       - `ScannerBlockedError` — 403 with `violations` populated
         (PII / secrets / injection detector fired)
       - `PolicyDeniedError` — 403 with empty violations (policy rule
         denied based on rule logic, no scanner involvement)
       Today consumers inspect `e.violations` truthiness to
       distinguish; sibling classes make the type system surface the
       distinction so consumers can `except ScannerBlockedError:`
       independently of `except PolicyDeniedError:`.

    d) Add `result_message: str` (always-present, human-readable
       summary) to ActionResponse alongside the existing
       `result: dict | None`. LLMs sometimes anthropomorphize None
       ("the result was empty, should I retry?"). A short canonical
       summary the LLM can reason over removes that ambiguity. The
       backend already has the data — it's a serialization shape
       change, not a new computation.

    Owner: SSE-backend (Python SDK lane).
    Priority: P1 — every (a)-(d) is a customer-visible papercut every
    real integration will hit. Land these BEFORE the demo asset gets
    significant external traction; later it becomes an SDK migration
    coordination problem against existing customer code.

- [ ] [Demo Engineer + PSE] Policy-coverage gaps surfaced by PR #19
    live runs. Populate the full observed-vs-ideal table after
    `make verify` runs once against a live proxy + dashboard with an
    Anthropic API key. Two conjectures pre-shared from code-read by
    Demo Engineer:

    Scenario 05 (Prompt injection):
      Observed (conjecture): GOV-S-01 likely fires on tool-parameter
                scan — the injected payload reaches the tool call
                before the scanner sees it, meaning the LLM has
                already reasoned over the injected string.
      Ideal:    Pre-LLM input-side scan path. Block the injection
                BEFORE the LLM ever reads the customer message.
                Architectural change in where scanners hook in the
                agent loop (input-side gate vs. output/tool-call-side
                gate). Worth its own ADR if approved.

    Scenario 06 (Out-of-scope action):
      Observed: GOV-P-02 default_deny fires correctly on
                process_document on first attempt.
      Ideal:    After N consecutive denies for semantic synonyms of
                the same category (process_document → read_document →
                extract_pdf), surface an "escalate-to-human" hint to
                break the iteration loop. Today the LLM may iterate
                indefinitely against the deny boundary, burning
                tokens and degrading customer experience.

    Additional candidates will be added after live runs by Demo
    Engineer in the follow-up commit on PR #19's branch.

    Owner: Demo Engineer (run + report observations),
           PSE (decide which gaps to harden),
           SSE-backend (implement approved changes).
    Priority: P2 — sharpens persona defensibility for the marquee
    demo but existing controls cover the demo beats correctly.
    Sequence: ships AFTER PR #19 merges (live-verified) so we have
    measured observations, not just conjectures.

- [ ] [Backend hygiene] Add `make pre-merge` umbrella target that
    runs the full pre-push gate in one command:
      go build ./... && go vet ./... && golangci-lint run ./... &&
      make check-templates && go test ./...
    Wire as the documented "run before pushing a PR" step in
    CONTRIBUTING.md (create if missing). Currently
    `check-templates` (PR #18) lives standalone in the Makefile;
    the umbrella keeps it impossible to forget on a manual push
    and reduces the "what should I run before I push?" cognitive
    load to a single command.
    Owner: SSE-backend (next "backend hygiene" slice — pair with
    the lint debt entry at the top of this file).
    Priority: P2 — defends ADR-0007 redaction contract from silent
    drift via human-review-only; also catches the boring
    build-vet-lint-test trifecta any pushed branch should pass.

- [ ] [DevOps + FE] Add minimal CI to onkernel-ai/kernel-dashboard.
    Discovered 2026-06-08: the dashboard repo has NO GitHub Actions
    workflows at all. Verified via `gh api repos/onkernel-ai/
    kernel-dashboard/contents/.github/workflows` → 404, and
    `gh run list --branch main` → empty (no runs ever). Every
    dashboard PR through Sprint 03 (#19 TOTP, #20 audit polish, #18
    marketing redirect, all the earlier ones) merged with ZERO
    automated checks — no lint, no build verify, no TypeScript pass,
    no test gate. Human review only.

    For a security product's UI this is a credibility hole that any
    VC / CISO who clones the repo + checks Settings → Branches → CI
    will flag in the first 5 minutes. Especially with VC
    conversations starting unexpectedly post-EU-AI-Act-shift, fix
    this BEFORE the dashboard repo gets external eyes.

    Minimal CI to add (~30 LOC of workflow YAML):
      - Build verification: `bun install && bun run build` succeeds
        on every PR
      - Lint pass: `bun run lint` (eslint + config — add if missing)
      - TypeScript check: `bunx tsc --noEmit`
    Wire all 3 as required checks in branch protection once GitHub
    Team plan is on (kernel repo same gap; same fix).

    Until Team plan upgrade + branch protection: manual
    `gh pr checks <N>` verify before every dashboard merge — but
    the kernel-side manual-CI-verify discipline only works if there
    ARE checks to verify. Right now the discipline silently passes
    on the dashboard because there's nothing to fail.

    Owner: DevOps (CI workflow YAML) + FE (eslint config decision
    + any test setup if a test runner isn't already wired).
    Priority: P1 — sec-product dashboard merging without checks is
    a credibility hole. Ship before the first external repo audit
    by a prospect or VC.
