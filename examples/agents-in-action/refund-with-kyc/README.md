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
```

Each delegated call passes the parent's `decision_id`:

```python
root   = orchestrator.execute("get_customer", target="postgres", params=…)   # ROOT
verify = kyc.delegate(root.decision_id,   "query_records",  target="postgres", params=…)  # depth 1
screen = kyc.delegate(verify.decision_id, "search_records", target="postgres", params=…)  # depth 2
```

Kernel stamps `parent_audit_id` + `parent_agent_id` + `delegation_depth` on each
child decision and UNIONs the regulatory anchors. `GET /api/audit/chain?root=…`
returns the whole tree — that's what `run.py` prints at the end.

> The action names are real `data_access` taxonomy actions (`get_customer`,
> `query_records`, `search_records`) so the proxy infers session intent cleanly
> without a declared session. The demo narrates their business meaning. The
> `postgres` target need not be a registered webhook — the governance decision
> (and its `decision_id`) is produced regardless.

## Run it

**1. Proxy + activated demo customer.** Bring up the stack and activate the
`acme` demo business per the [agents-in-action README §1](../README.md). You
need `admin@acme.com` / `demopass12` (the chain query authenticates as admin).

**2. SDK with `delegate()`.** This demo needs the Kernel Python SDK build that
includes `Kernel.delegate()` (A2A, W4.2). If your pinned `onkernel` predates it,
install the local checkout editable:

```bash
uv pip install -e /path/to/kernel-python      # provides Kernel.delegate()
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
chain is provably annotated end-to-end.

## What this is (and isn't)

This is **demo-grade A2A**: the evidence layer. Kernel records the delegation
chain so an auditor can reconstruct *which agent authorized which other agent*.
It deliberately does **not** intersect the child's allowed scope with the
parent's delegated authority (scoped delegation is a later milestone). A
cross-tenant or unknown parent `decision_id` is refused identically to a missing
one — no existence fingerprinting.

## Files

| file | role |
|------|------|
| `run.py` | the delegation flow + chain-view render (the demo) |
| `setup.py` | seeds the orchestrator + kyc agents with anchored policies |
| `policies/orchestrator.json` | root authorizer; anchors Consumer Duty + EU AI Act |
| `policies/kyc.json` | delegatee; anchors GDPR Art. 22 + FCA SYSC |
