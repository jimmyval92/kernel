# OnKernel Governance Proxy — MVP

A deterministic security layer for autonomous AI agents. This proxy provides high-fidelity governance in the critical path between Agent and API.

## Core Pillars
1. **Identity & Governance**: Only authenticated agents with approved policies can access the Vault.
2. **Deterministic Safestops**: Sliding-window circuit breakers for errors and spend.
3. **Semantic Firewall**: Agents handle ephemeral, scoped tokens—never real credentials.
4. **HITL (Human-in-the-Loop)**: High-risk actions (>€50) escalate to a supervisor dashboard.

## Quick Start (Demo Flow)

### 1. Start the Unified Engine
```bash
make run
```
This starts the Go Proxy on port **8080** and serves the dashboard on [http://localhost:8080/dashboard/](http://localhost:8080/dashboard/).

### 2. Run the Happy Path (EUR 22.50)
```bash
./scripts/test-happy-path.sh
```
*Result: Automatically approved. Executed against Swan Sandbox.*

### 3. Run the Safety Cutoff (Rapid Errors)
```bash
./scripts/test-circuit-breaker.sh
```
*Result: Rapid errors detected. Circuit TRIP for agent. Agent suspended for 60s.* (Reset manually via Dashboard).

### 4. Run the Human Escalation (EUR 99.99)
```bash
./scripts/test-approval-flow.sh
```
*Result: Status PENDING. Action queued in the Review Queue. Admin must approve before execution.*

## Project Structure
- `cmd/proxy/`: Go proxy entry point. Server assembly.
- `internal/policy/`: The heart of the engine. Rule evaluation.
- `internal/circuit/`: Real-time safety counters and breakers.
- `internal/audit/`: Persistent, SSE-powered telemetry & labeling.
- `internal/swan/`: Native GraphQL client for Swan.io.
- `apps/onkernel-dashboard/`: Astro + React supervisor UI.

---
*Built for the OnKernel Governance MVP — Wednesday Deadline.*
