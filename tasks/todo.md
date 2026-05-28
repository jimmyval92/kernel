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
