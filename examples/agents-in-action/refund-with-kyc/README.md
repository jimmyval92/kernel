# Refund with KYC — Agent-to-Agent (A2A) delegation on Kernel

Two agents, one refund, one tamper-evident chain. This demo shows **A2A
delegation**: a refund **orchestrator** authorizes a case, then *delegates*
identity work to a **KYC** agent — and Kernel records the entire agent-to-agent
chain in the signed audit log, annotated end-to-end with the union of both
agents' regulatory anchors.

```
refund-orchestrator   get_customer      "triage the refund case"     ROOT,  depth 0
      └─ delegates to
kyc-worker            query_records     "verify the customer's ID"   child, depth 1
      └─ delegates to
kyc-worker            search_records    "screen against sanctions"   child, depth 2

…then the boundary test:
kyc-worker            delete_record     "wipe the customer record"   DENIED at the gate, flagged
```

The KYC agent's intent is locked at creation to *verify + screen*. When a
delegated call pushes it to `delete_record` — outside that scope — Kernel denies
it **before the action runs** and flags `kyc-worker` with an
`a2a_scope_violation`. The legitimate chain above stays intact; only the off-task
attempt is stopped. That's the "second agent pulled off-task, stopped before it
ran" moment.

Each delegated call passes the parent's `decision_id`:

```python
root   = orchestrator.execute("get_customer", target="mysql", params=…)   # ROOT
verify = kyc.delegate(root.decision_id,   "query_records",  target="mysql", params=…)  # depth 1
screen = kyc.delegate(verify.decision_id, "search_records", target="mysql", params=…)  # depth 2
```

Kernel stamps `parent_audit_id` + `parent_agent_id` + `delegation_depth` on each
child decision and UNIONs the regulatory anchors. `GET /api/audit/chain?root=…`
returns the whole tree — that's what `run.py` prints at the end.

> The action names are real `data_access` taxonomy actions (`get_customer`,
> `query_records`, `search_records`) so the proxy infers session intent cleanly
> without a declared session. The demo narrates their business meaning. The
> `mysql` target is chosen to satisfy two checks at once: it's a valid
> `data_access` target (so it passes intent-drift), yet it's **not** a
> globally-configured webhook target — so the proxy records the governance
> decision (and its `decision_id`) and returns "approved, no downstream webhook"
> rather than calling a backend. (Don't swap in `postgres`: it passes intent but
> IS a configured target, so on a demo box the proxy tries — and fails — to fire
> its unbound webhook. `stripe`/`swan` fail the other way: they're `financial`
> targets and would trip intent-drift.)

## Run it

**1. Proxy + activated demo customer.** Bring up the stack and activate the
`acme` demo business per the [agents-in-action README §1](../README.md). You
need `admin@acme.com` / `demopass12` (the chain query authenticates as admin).

**2. Install deps.** The pinned `onkernel` SDK already includes
`Kernel.delegate()` (A2A, W4.2), so a plain sync is enough:

```bash
uv sync      # onkernel>=0.2.0 from PyPI — has delegate()
```

**3. Seed the two agents** (writes `.agents.json`):

```bash
python setup.py --customer-id acme --email admin@acme.com --password demopass12
```

**4. Run the delegation flow:**

```bash
python run.py            # deterministic — the governed calls + the chain view
python run.py --llm      # + an Anthropic orchestrator narration line
```

Expected tail:

```
  Delegation chain  (GET /api/audit/chain?root=…)
  ────────────────────────────────────────────────────────────────
  refund-orchestrator  ·  get_customer  (depth 0)
     delegated by: —
     anchors: fca:consumer-duty:6.2, eu-ai-act:art-14
      └─ kyc-worker  ·  query_records  (depth 1)
         delegated by: refund-orchestrator
         anchors: fca:consumer-duty:6.2, eu-ai-act:art-14, gdpr:art-22, fca:sysc-6
          └─ kyc-worker  ·  search_records  (depth 2)
             delegated by: kyc-worker
             anchors: fca:consumer-duty:6.2, eu-ai-act:art-14, gdpr:art-22, fca:sysc-6
  ────────────────────────────────────────────────────────────────
```

The depth-2 row carries anchors from **every ancestor** — the agent-to-agent
chain is provably annotated end-to-end. After the chain, `run.py` makes one
off-task delegated call (`delete_record`) and prints the gate denial:

```
  ④ KYC pushed off-task → ✋ BLOCKED at the gate  ·  …denied by policy…
      kyc-worker is now FLAGGED (a2a_scope_violation) — see the Agent Registry.
```

## What this is (and isn't)

This is **demo-grade A2A**: the evidence layer. Kernel records the delegation
chain so an auditor can reconstruct *which agent authorized which other agent*.

The off-task block (step ④) is the **child's own policy** firing — `kyc-worker`
has no `delete_record` rule, so the engine's default-deny stops it at the gate
and the delegation context flags it. That is distinct from *scope intersection*
(child-allowed ∩ parent-delegated), which Kernel deliberately does **not** yet
enforce — a delegated action that the child's *own* policy permits is allowed
even if the parent's authority was narrower. Scoped delegation is a later
milestone. A cross-tenant or unknown parent `decision_id` is refused identically
to a missing one — no existence fingerprinting.

## Files

| file | role |
|------|------|
| `run.py` | the delegation flow + chain-view render (the demo) |
| `setup.py` | seeds the orchestrator + kyc agents with anchored policies |
| `policies/orchestrator.json` | root authorizer; anchors Consumer Duty + EU AI Act |
| `policies/kyc.json` | delegatee; anchors GDPR Art. 22 + FCA SYSC |
