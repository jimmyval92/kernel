# Kernel: The Deterministic Semantic Firewall for Autonomous Agents

**Version:** 1.0 (MVP)
**Status:** Architecture Finalised

## 1. Executive Summary

Autonomous AI agents are incredibly powerful, capable of synthesizing intent and driving interactions across multiple APIs—whether refunding a customer on Stripe, executing a database query, or triggering payments. However, the operational reality of agentic infrastructure exposes the risk of "The Rogue Agent"—an AI with unchecked full-scale access to modify data, spend money, or drop tables without constraints.

**Kernel** serves as a **Deterministic Semantic Firewall** deployed as a reverse proxy. It sits directly in the critical path between the AI agent and the APIs it wants to interact with. By moving the governance *out* of the LLM's non-deterministic prompts and *into* a strict, compiled, and deterministic gateway, Kernel guarantees that an agent can never spend more than authorised, query unauthorised data, or circumvent Human-in-the-Loop (HITL) safety thresholds. 

## 2. Core Architecture

Kernel relies on a single high-performance Go binary proxy, paired with a real-time reactive dashboard UI built in Astro+React.

### 2.1 The Gateway Model

Instead of giving AI Agents raw API keys to Swan, Stripe, or PostgreSQL directly, the developer assigns the AI Agent a scoped **Kernel Identity** (`agent_id` + `agent_key`). The agent makes a standard HTTPS request to the Kernel proxy:

```
Agent -> Kernel Proxy -> Execute Policy Engine -> Target API (Stripe, Postgres, etc.)
```

### 2.2 The Target Integration Layer

Kernel is completely agnostic to backend services. Its internal `Target` interface acts as an abstraction layer designed to dynamically route execution logic to external integrations based on the intent of the agent.

For the MVP, we support three integration types:
- **Swan**: Real-world fintech transactions natively handled via GraphQL.
- **Stripe**: E-commerce charge execution and refunds.
- **PostgreSQL**: Internal data querying and safe modification. 

## 3. The Deterministic Policy Engine

When the proxy receives an event, it triggers the **Policy Engine** against the policy bound to that agent. Unlike prompt engineering—which involves asking the LLM nicely not to exceed a limit—Kernel enforces it at the network and logic layer.

Users author policies in **YAML** — a human-readable format. The engine automatically compiles this into **Rego** modules evaluated by **Open Policy Agent (OPA)**, a production-grade policy runtime. Users never write Rego directly; the system handles the translation.

A policy validates several dimensions:

1. **Permission Matrix (Allow/Deny):** Can this agent even fire this event? (e.g., `execute_query` is allowed, `drop_table` is explicitly denied).
2. **Financial Boundaries:** Is the agent trying to exceed the single-action `max` limit or the trailing `max_hourly` / `max_daily` limits?
3. **Threshold-based Escalations (HITL):** If a transaction is highly sensitive or breaches the auto-approval cap (e.g., spending over €50.00), the action is suspended and offloaded to a human queue.
4. **Target-Specific Semantics:** Granular rule definitions tied strictly to the type of transaction (e.g. `allowed_tables: ["invoices"]` for Postgres, denying access to `hr_records`).

If the transaction evaluates successfully, an ephemeral sub-minute token is generated natively guaranteeing execution.

## 4. Operational Safety Mechanics

### 4.1 Circuit Breakers
AI anomalies often reveal themselves as tight loops of rapid failures or rapid spending. The system has independent circuit breakers bound to each Agent identity. If the error threshold is breached within a sliding time window (configurable via YAML), the Agent is globally suspended.

### 4.2 Human in the Loop (HITL) Queue
When an agent attempts a sensitive multi-step workflow that exceeds semantic or financial confidence thresholds, Kernel does not outright deny the action. Instead, it enters a `pending_approval` state, immediately pushing an SSE (Server-Sent Event) to the dashboard. Supervisors review the semantic context, reasoning traces, and the dollar amount before clicking "Approve," which automatically unlocks the agent's workflow.

### 4.3 Semantic Audit Trail
Because the governance is decentralised from the agent pipeline, Kernel maintains full un-falsifiable visibility of all transactions in real-time. It logs every execution attempt, every single sub-rule violation, and any corresponding reasoning traces the AI provided.

## 5. Environment & Infrastructure Strategy

The stack prioritises rapid implementation without sacrificing deployment reliability.
* **Stateless Portability:** Backed by an **in-memory store** (dev fallback) and **PostgreSQL** (production), the binary remains highly portable. Containerised multi-stage Docker deployment ensures zero operational friction.
* **Separation of Secrets:** Master vault encryption separates the actual external provider keys (Stripe, AWS, Swan) efficiently apart from the system's runtime policies.

---
### Summary
Kernel guarantees deterministic oversight for non-deterministic intelligence. By adopting an agnostic implementation layer, it scales dynamically alongside an enterprise's AI capabilities, assuring that AI deployments bring speed with safety, not chaos.
