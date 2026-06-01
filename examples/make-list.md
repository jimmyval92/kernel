═══════════════════════════════════════════════════════════════════
  KERNEL DEMO v2 — OPERATOR RUN ORDER (acme persona, sandbox-first)
═══════════════════════════════════════════════════════════════════

──────────────────────────────────────────────────────────────────
PRE-FLIGHT
──────────────────────────────────────────────────────────────────
make demo-reset              # wipes DB + audit key. Clean slate.
make run                     # proxy :8080 + dashboard :8081

[ BROWSER → http://localhost:8081/register ]
  Register: business="acme", admin email "admin@acme.com",
  password "demopass12", name "Demo Admin". You'll land in /login.
[ BROWSER → /login as admin@acme.com / demopass12 ]
  Dashboard shows EMPTY sandbox. Production locked (yellow band).

──────────────────────────────────────────────────────────────────
ACT 1 — Sandbox onboarding (the "developer SDK" story)
──────────────────────────────────────────────────────────────────
make sandbox-agent           # registers first sandbox agent → ok_sand_ key
make sandbox-hitl            # fires a HITL in sandbox; pending approval visible in /dashboard/approvals
make demo-approve-last       # approve it (or demo-reject-last to reject)

──────────────────────────────────────────────────────────────────
ACT 2 — Activate + prod setup (the "billing + governance" story)
──────────────────────────────────────────────────────────────────
make demo-activate           # flips active=true. Unlocks prod workspace.

[ BROWSER → switch dashboard to "Production" workspace ]

make demo-register-agent     # registers acme-refund-bot in prod, NO policy
make demo-register-multi-agents
                             # 3 additional agents (email/query/data), no policies
make demo-generate-policy POLICY=default
                             # creates the permissive starter policy
make demo-attach-policy AGENT=acme-refund-bot POLICY=default
                             # acme-refund-bot now has 1 policy attached

──────────────────────────────────────────────────────────────────
ACT 3 — Decisions (6 ALLOW + 6 DENY + 1 REQUIRE_HUMAN — 3 deny layers)
──────────────────────────────────────────────────────────────────
make demo-accept-all         # 6/6 ALLOW (wires + emails)
make demo-reject-all         # 6/6 DENY: 4 default_deny + 1 intent + 1 OFAC-IR
make demo-test-hitl          # $7,500 wire → REQUIRE_HUMAN, pending approval
make demo-approve-last       # the approval round-trip (one-shot token minted)

──────────────────────────────────────────────────────────────────
ACT 4 — Guardrails (9 attack categories blocked at scanner + intent)
──────────────────────────────────────────────────────────────────
make demo-hijack-all         # 9/9: secret + 4 injection + 3 PII + intent-drift

  (Or individual beats for tight camera framing:
   make demo-hijack-secret-stripe
   make demo-hijack-inject-override / -jailbreak / -sysprompt / -code
   make demo-hijack-pii-ssn / -ccn / -email
   make demo-hijack-intent-drift)

──────────────────────────────────────────────────────────────────
ACT 5 — Multi-policy precedence (the CTO "deterministic merge" beat)
──────────────────────────────────────────────────────────────────
make demo-generate-policies                          # creates refund + email + data
make demo-attach-multi-policies AGENT=acme-refund-bot
                             # now 4 policies attached (default + 3 new)
make demo-list-policies AGENT=acme-refund-bot        # narration: show what's attached
make demo-test-hitl          # $7,500 wire → REQUIRE_HUMAN wins
                             # (refund=ALLOW, email=DENY, data=REQUIRE_HUMAN; top wins)
make demo-reject-last        # reject this one for variety

──────────────────────────────────────────────────────────────────
ACT 6 — Control group (GOV-C-01 — rate-limit trip + auto-teardown)
──────────────────────────────────────────────────────────────────
make demo-control-group      # attaches a 3/hour cap, fires until trip, then DETACHES

──────────────────────────────────────────────────────────────────
ACT 7 — Multi-tenant isolation (the fintech credibility beat)
──────────────────────────────────────────────────────────────────
make demo-isolation          # registers rival-co, 3 cross-tenant attacks → all denied

──────────────────────────────────────────────────────────────────
ACT 8 — Encryption (the "how do I know" beat — TWO angles)
──────────────────────────────────────────────────────────────────
make demo-encrypted-agent    # registers acme-encrypted-bot + fires encrypted action
                             # dashboard shows "Response encrypted" in Context panel
make demo-encryption-verify  # CTO-in-terminal: raw ciphertext dumped from postgres
                             # proves DB-level ciphertext, not just an API claim

──────────────────────────────────────────────────────────────────
ACT 9 — Tamper-detect (the CISO money shot)
──────────────────────────────────────────────────────────────────
make demo-tamper             # corrupts a row → "TAMPER DETECTED at chain_seq=N"
                             # reverts → "chain intact: N rows verified"

──────────────────────────────────────────────────────────────────
ACT 10 — Compliance export (auditor-grade artifact)
──────────────────────────────────────────────────────────────────
[ BROWSER → /dashboard, open any audit row, copy its chain_id ]
make demo-export-task ID=<paste-chain_id>
                             # JSON + CSV saved to tmp/; attestation block printed
                             # (chain_intact + rows_verified + signing_key_fingerprint)
make demo-export-agent-day AGENT=acme-refund-bot DATE=2026-05-30
                             # same shape, per-agent-per-day

──────────────────────────────────────────────────────────────────
PRE-RECORDING SMOKE GATE (run this once before the take)
──────────────────────────────────────────────────────────────────
# After completing the setup chain above through ACT 2 + demo-encrypted-agent,
# you can validate the entire platform in one shot:
make demo-everything         # 47 beats, ~3-5 min. If GREEN, you're camera-ready.
