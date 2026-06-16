package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/onkernel/kernel/internal/approval"
	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/compliance"
	"github.com/onkernel/kernel/internal/governance"
	"github.com/onkernel/kernel/internal/webhook"
)

func (h *ProxyHandler) HandleListApprovals(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)

	list := h.ApprovalStore.ListPending(customerID)
	if list == nil {
		list = []*approval.Request{}
	}

	// Workspace filter (Feature 10) — same shape as HandleListAgents /
	// HandleListPolicies / HandleListAudit. Header absent → return all;
	// "sandbox"|"prod" → only approvals in that workspace. Rows with an
	// unresolved (empty) workspace_id drop out of any kind-specific filter,
	// which is the intended behaviour — "show everything" omits the header.
	if kind := r.Header.Get("X-Workspace-Kind"); kind == "sandbox" || kind == "prod" {
		wantWS := h.CustomerStore.WorkspaceID(customerID, kind)
		filtered := make([]*approval.Request, 0, len(list))
		for _, req := range list {
			if req.WorkspaceID == wantWS {
				filtered = append(filtered, req)
			}
		}
		list = filtered
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(list)
}

func (h *ProxyHandler) HandleApproveAction(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}

	var input struct {
		ID       string `json:"id"`
		Approved bool   `json:"approved"`
		Reason   string `json:"reason"`
	}

	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		// Fallback to query params for legacy compatibility
		input.ID = r.URL.Query().Get("id")
		input.Approved = r.URL.Query().Get("decision") == "approve"
		input.Reason = r.URL.Query().Get("reason")
	}

	if input.ID == "" {
		http.Error(w, "ID required", http.StatusBadRequest)
		return
	}

	if !input.Approved && input.Reason == "" {
		http.Error(w, "Reason is required for rejection", http.StatusBadRequest)
		return
	}

	req, ok := h.ApprovalStore.Get(input.ID)
	if !ok {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	// #18 — tenant isolation. An approval may only be actioned by the customer
	// that owns it; the approval ID alone must not let customer A approve or
	// reject customer B's pending action. Respond 404 (not 403) so a
	// cross-tenant caller can't even confirm the approval exists.
	if req.CustomerID != claims.CustomerID {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	// Look up the agent's workspace_id so the resolution audit row carries
	// the same workspace as the original escalation event. Without this, the
	// approved/rejected rows have workspace_id='' and get DROPPED by the
	// workspace-filtered /api/audit endpoint — making the dashboard show
	// the chain stuck at REQUIRE_HUMAN forever. Single ListByCustomer call;
	// the customer's agent count is small (sandbox cap = 5). The pending
	// approval doesn't persist workspace_id today (no column on
	// pending_approvals — task #6); this lookup is the workaround.
	workspaceID := ""
	for _, a := range h.AgentStore.ListByCustomer(req.CustomerID) {
		if a.ID == req.AgentID {
			workspaceID = a.WorkspaceID
			break
		}
	}

	if input.Approved {
		// Record usage now that it's approved by human
		h.ControlStore.RecordAction(req.AgentID, req.Action, req.Scope.Amount)

		t := h.TokenStore.CreateToken(req.AgentID, req.Scope, 60*time.Second)
		if _, ok := h.ApprovalStore.Finalise(input.ID, true, t.ID); !ok {
			http.Error(w, "Failed to finalise approval", http.StatusInternalServerError)
			return
		}

		// ADR-0002 — a human approval resolves the HITL gate to ALLOW.
		approveRationale := governance.Allowed()
		audit.Log(audit.AuditEntry{
			Event:            audit.EventApproved,
			ChainID:          req.ChainID,
			AgentID:          req.AgentID,
			CustomerID:       req.CustomerID,
			WorkspaceID:      workspaceID,
			Action:           req.Action,
			Amount:           req.Scope.Amount,
			Currency:         req.Scope.Currency,
			Result:           fmt.Sprintf("token_id: %s", t.ID),
			DecisionSource:   "manual",
			Approver:         claims.Email,
			RegulatoryAnchor: req.RegulatoryAnchor, // W1.9-F.anchors — inherit from pending row
			Rationale:        &approveRationale,
		})

		// Sprint 03 §2 / ADR-0007 — notify the customer's admin team that the
		// approval was resolved. See handler_email_dispatch.go for the
		// "original requester" interpretation: agents have no email, so we
		// land on the customer's admins (the humans accountable).
		h.emailHITLResolved(r.Context(), req.CustomerID, req.ID, "approved", "")

		// Sprint 03 §4 — emit hitl.resolved (approved).
		h.emitWebhook(r.Context(), req.CustomerID, webhook.EventHITLResolved, map[string]interface{}{
			"customer_id": req.CustomerID,
			"agent_id":    req.AgentID,
			"approval_id": input.ID,
			"action":      req.Action,
			"decision":    "approved",
			"approver":    claims.Email,
			"token_id":    t.ID,
			"chain_id":    req.ChainID,
		})
	} else {
		if _, ok := h.ApprovalStore.Finalise(input.ID, false, ""); !ok {
			http.Error(w, "Failed to finalise rejection", http.StatusInternalServerError)
			return
		}

		// ADR-0002 — a human rejection is a DENY decision at the policy/HITL
		// layer (GOV-P-01). The reason becomes the rationale summary.
		rejectRationale := governance.PolicyDeny(req.Action, "Human supervisor rejected: "+input.Reason)
		audit.Log(audit.AuditEntry{
			Event:            audit.EventRejected,
			ChainID:          req.ChainID,
			AgentID:          req.AgentID,
			CustomerID:       req.CustomerID,
			WorkspaceID:      workspaceID,
			Action:           req.Action,
			Result:           fmt.Sprintf("reason: %s", input.Reason),
			DecisionSource:   "manual",
			Approver:         claims.Email,
			RegulatoryAnchor: req.RegulatoryAnchor, // W1.9-F.anchors — inherit from pending row
			Rationale:        &rejectRationale,
		})

		// Sprint 03 §2 / ADR-0007 — notify the customer's admin team of the
		// rejection (with the reason).
		h.emailHITLResolved(r.Context(), req.CustomerID, req.ID, "rejected", input.Reason)

		// Sprint 03 §4 — emit hitl.resolved (rejected).
		h.emitWebhook(r.Context(), req.CustomerID, webhook.EventHITLResolved, map[string]interface{}{
			"customer_id": req.CustomerID,
			"agent_id":    req.AgentID,
			"approval_id": input.ID,
			"action":      req.Action,
			"decision":    "rejected",
			"approver":    claims.Email,
			"reason":      input.Reason,
			"chain_id":    req.ChainID,
		})
		json.NewEncoder(w).Encode(map[string]string{"status": "denied", "reason": input.Reason})
	}
}

// HandleGetAuditLog handles GET /v1/audit/{id}
func (h *ProxyHandler) HandleGetAuditLog(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "ID required", http.StatusBadRequest)
		return
	}

	entry, ok := audit.GetByID(id)
	if !ok {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(entry)
}

// HandleAuditChain handles GET /api/audit/chain?root=<decision_id>. It returns
// the delegation/reconciliation subtree rooted at that decision: the root row
// plus every row transitively linked via parent_audit_id — delegated child
// decisions (A2A, W4.2) and execution_reconciled rows (GOV-V-01). This is the
// data behind the dashboard's chain view.
//
// JWT-authenticated and customer-scoped: the tenant comes from the JWT
// (auth.CustomerIDKey), NEVER a header. The recursive walk pins customer_id at
// every level, so a caller asking for another tenant's root — or a non-existent
// one — gets an empty array (404), never another customer's rows. Identical
// response for wrong-tenant and not-found (no existence fingerprinting).
func (h *ProxyHandler) HandleAuditChain(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	root := r.URL.Query().Get("root")
	if root == "" {
		http.Error(w, "root decision id required", http.StatusBadRequest)
		return
	}

	entries, err := h.AuditStore.ChainFrom(customerID, root)
	if err != nil {
		http.Error(w, "Failed to walk chain", http.StatusInternalServerError)
		return
	}
	// Empty → the root isn't visible to this tenant (gone or cross-tenant). 404,
	// indistinguishable from a genuine not-found.
	if len(entries) == 0 {
		http.Error(w, "chain root not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(entries)
}

// HandleGetApproval handles GET /v1/approvals/{id} for HITL polling
func (h *ProxyHandler) HandleGetApproval(w http.ResponseWriter, r *http.Request) {
	// Extract approval ID from URL path: /v1/approvals/{id}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/approvals/"), "/")
	id := parts[0]
	if id == "" {
		http.Error(w, "Missing approval ID", http.StatusBadRequest)
		return
	}

	req, ok := h.ApprovalStore.Get(id)
	if !ok {
		http.Error(w, "Approval not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	switch req.Status {
	case "approved":
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":   "approved",
			"decision": "approved",
			"token_id": req.TokenID,
			"result":   map[string]string{"message": "Human supervisor approved the action."},
		})
	case "denied":
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":   "denied",
			"decision": "denied",
			"note":     "Human supervisor denied the action.",
		})
	case "expired":
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":   "expired",
			"decision": "expired",
		})
	default: // pending
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "pending",
		})
	}
}

// HandleListAudit returns audit entries for the authenticated customer.
// Optional repeated query param `regulatory_anchor=<slug>` filters via OR
// semantics — an audit row matches if its `regulatory_anchor` set overlaps
// with ANY of the requested anchors. Backed by the GIN index on
// `audit_events.regulatory_anchor` (migration 000025) so cost is O(log N).
//
// Example:
//
//	GET /api/audit?regulatory_anchor=eu-ai-act:art-14&regulatory_anchor=gdpr:art-32
//	→ rows tagged with EITHER article 14 OR article 32 (or both).
//
// OR semantics is the regulator export use case: "give me everything under
// these articles." Intersection (AND) is almost always empty and was not
// requested for v1.
func (h *ProxyHandler) HandleListAudit(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	anchors := r.URL.Query()["regulatory_anchor"]
	var (
		entries []audit.AuditEntry
		err     error
	)
	if len(anchors) > 0 {
		entries, err = h.AuditStore.ListWithAnchors(customerID, anchors)
	} else {
		entries, err = h.AuditStore.List(customerID)
	}
	if err != nil {
		http.Error(w, "Failed to list audit", http.StatusInternalServerError)
		return
	}
	if entries == nil {
		entries = []audit.AuditEntry{}
	}
	// Workspace filter (same shape as HandleListAgents / HandleListPolicies).
	// Header absent → return all; "sandbox"|"prod" → filter by that
	// workspace's id. Audit rows pre-2026-05-24 may have NULL workspace_id
	// (backfilled by migration 000015 but legacy rows can still be empty);
	// those drop out of any kind-specific filter, which is the intended
	// behaviour — operator wanting "show everything" omits the header.
	if kind := r.Header.Get("X-Workspace-Kind"); kind == "sandbox" || kind == "prod" {
		wantWS := h.CustomerStore.WorkspaceID(customerID, kind)
		filtered := make([]audit.AuditEntry, 0, len(entries))
		for _, e := range entries {
			if e.WorkspaceID == wantWS {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}
	json.NewEncoder(w).Encode(entries)
}

// HandleAuditReport serves the compliance export (Feature 2, ADR-0003).
//
//	GET /api/audit/report?scope=task&id=<chain_id>&format=general
//	GET /api/audit/report?scope=agent&agent_id=<id>&date=<YYYY-MM-DD>&format=general
//
// JWT-authenticated and customer-scoped: the tenant is derived from the JWT
// (auth.CustomerIDKey) and NEVER from a request header — every store query is
// scoped to that customer, so a caller asking for another tenant's chain/agent
// gets 404 (we don't even confirm it exists).
//
// Output is JSON by default, or CSV when the request asks for it via either
// `&as=csv` OR an `Accept: text/csv` header (the explicit param wins). CSV is
// the event table only; report metadata travels in response headers.
//
// This slice implements scopes `task` and `agent` and format `general` only;
// other scopes/formats return 400 until their specs land.
func (h *ProxyHandler) HandleAuditReport(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		writeReportError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	q := r.URL.Query()
	scope := q.Get("scope")
	format := q.Get("format")
	if format == "" {
		format = compliance.FormatGeneral
	}
	wantCSV := q.Get("as") == "csv" || strings.Contains(r.Header.Get("Accept"), "text/csv")

	// Regulatory exports (format=gdpr|eu_ai_act|dora) are trail-wide and
	// framework-shaped — a different path from the task/agent scopes below.
	if compliance.IsRegulatoryFormat(format) {
		h.handleRegulatoryExport(w, r, customerID, format, wantCSV)
		return
	}
	if format != compliance.FormatGeneral {
		writeReportError(w, http.StatusBadRequest, "unsupported format; use general, gdpr, eu_ai_act, or dora")
		return
	}

	var (
		report   compliance.Report
		filename string
	)

	switch scope {
	case "task":
		id := q.Get("id")
		if id == "" {
			writeReportError(w, http.StatusBadRequest, "id is required (the task's chain_id)")
			return
		}
		entries, err := h.AuditStore.ListByChain(customerID, id)
		if err != nil {
			writeReportError(w, http.StatusInternalServerError, "failed to load audit chain")
			return
		}
		if len(entries) == 0 {
			// Empty means the chain doesn't exist OR belongs to another tenant.
			// Return 404 either way so cross-tenant probing can't confirm
			// existence (matches the approval-handler tenant-isolation stance).
			writeReportError(w, http.StatusNotFound, "no audit events found for this task in your account")
			return
		}
		report = compliance.RenderTaskReport(customerID, id, entries, time.Now().UTC())
		filename = "report-task-" + sanitizeFilenamePart(id)

	case "agent":
		agentID := q.Get("agent_id")
		date := q.Get("date")
		if agentID == "" {
			writeReportError(w, http.StatusBadRequest, "agent_id is required for scope=agent")
			return
		}
		if _, perr := time.Parse("2006-01-02", date); perr != nil {
			writeReportError(w, http.StatusBadRequest, "date is required and must be YYYY-MM-DD")
			return
		}
		entries, err := h.AuditStore.ListByAgentDate(customerID, agentID, date)
		if err != nil {
			writeReportError(w, http.StatusInternalServerError, "failed to load agent audit events")
			return
		}
		if len(entries) == 0 {
			// No events for this agent/day in the caller's account (covers the
			// cross-tenant case too) → 404 without confirming the agent exists.
			writeReportError(w, http.StatusNotFound, "no audit events found for this agent and date in your account")
			return
		}
		report = compliance.RenderAgentDateReport(customerID, agentID, date, entries, time.Now().UTC())
		filename = "report-agent-" + sanitizeFilenamePart(agentID) + "-" + date

	default:
		writeReportError(w, http.StatusBadRequest, "unsupported scope; use 'task' or 'agent'")
		return
	}

	// Attestation: verify the customer's signed audit chain and embed the
	// tamper-evidence proof. A verification error (e.g. no signer configured)
	// fails the request — a compliance report must never claim integrity it
	// hasn't cryptographically checked.
	att, attErr := h.buildAttestation(customerID)
	if attErr != nil {
		writeReportError(w, http.StatusInternalServerError, "failed to verify audit chain for attestation")
		return
	}
	report.Attestation = &att

	if wantCSV {
		csvBytes, err := compliance.ToCSV(report)
		if err != nil {
			writeReportError(w, http.StatusInternalServerError, "failed to serialize CSV")
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+".csv\"")
		w.Write(csvBytes)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

// handleRegulatoryExport serves the trail-wide, framework-shaped exports
// (format=gdpr|eu_ai_act|dora). It pulls the customer's audit trail in a date
// window (default last 90 days; override with from/to=YYYY-MM-DD), keeps the
// events that framework cares about, reshapes the columns to that framework's
// language, and stamps the citation header + chain attestation. JWT-scoped:
// the trail query is bound to the caller's customer.
func (h *ProxyHandler) handleRegulatoryExport(w http.ResponseWriter, r *http.Request, customerID, format string, wantCSV bool) {
	q := r.URL.Query()

	now := time.Now().UTC()
	from := now.AddDate(0, 0, -90)
	if v := q.Get("from"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			writeReportError(w, http.StatusBadRequest, "from must be YYYY-MM-DD")
			return
		}
		from = t.UTC()
	}
	// `to` is inclusive of the named day → query upper bound is the next midnight.
	to := now.AddDate(0, 0, 1)
	if v := q.Get("to"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			writeReportError(w, http.StatusBadRequest, "to must be YYYY-MM-DD")
			return
		}
		to = t.UTC().AddDate(0, 0, 1)
	}
	if !to.After(from) {
		writeReportError(w, http.StatusBadRequest, "to must be on or after from")
		return
	}

	entries, err := h.AuditStore.ListByCustomerRange(customerID, from, to, 10000)
	if err != nil {
		writeReportError(w, http.StatusInternalServerError, "failed to load audit trail")
		return
	}

	report, ok := compliance.RenderRegulatoryReport(customerID, format, from, to, now, entries)
	if !ok {
		writeReportError(w, http.StatusBadRequest, "unknown regulatory framework")
		return
	}

	// A regulatory export must carry the same tamper-evidence proof as the
	// task/agent reports — never claim integrity we haven't checked.
	att, attErr := h.buildAttestation(customerID)
	if attErr != nil {
		writeReportError(w, http.StatusInternalServerError, "failed to verify audit chain for attestation")
		return
	}
	report.Attestation = &att

	filename := "kernel-" + format + "-export-" + from.Format("2006-01-02") + "-to-" + to.AddDate(0, 0, -1).Format("2006-01-02")

	if wantCSV {
		csvBytes, err := compliance.ToRegulatoryCSV(report)
		if err != nil {
			writeReportError(w, http.StatusInternalServerError, "failed to serialize CSV")
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+".csv\"")
		w.Write(csvBytes)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+".json\"")
	json.NewEncoder(w).Encode(report)
}

// buildAttestation verifies the customer's signed audit chain and assembles
// the report attestation header. rows_verified is the whole signed-chain row
// count when intact, or the count of rows that verified before the first break
// when tampered. Any verification/fingerprint/count error is returned so the
// handler can fail closed rather than emit an unattested report.
func (h *ProxyHandler) buildAttestation(customerID string) (compliance.Attestation, error) {
	firstBad, err := h.AuditStore.VerifyChain(customerID)
	if err != nil {
		return compliance.Attestation{}, err
	}
	fingerprint, err := h.AuditStore.SigningKeyFingerprint()
	if err != nil {
		return compliance.Attestation{}, err
	}
	total, err := h.AuditStore.ChainRowCount(customerID)
	if err != nil {
		return compliance.Attestation{}, err
	}

	intact := firstBad == -1
	rowsVerified := total
	if !intact {
		// firstBad is the 1-based seq of the first failing row; rows 1..firstBad-1
		// verified successfully.
		rowsVerified = int(firstBad) - 1
		if rowsVerified < 0 {
			rowsVerified = 0
		}
	}

	att := compliance.Attestation{
		ChainIntact:           intact,
		RowsVerified:          rowsVerified,
		SigningKeyFingerprint: fingerprint,
		VerifiedAt:            time.Now().UTC().Format(time.RFC3339),
	}
	if !intact {
		att.FirstBadSeq = firstBad
	}
	return att, nil
}

// writeReportError emits a JSON error envelope with the given status. All
// report error paths are JSON regardless of the requested output format.
func writeReportError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// sanitizeFilenamePart strips anything outside [A-Za-z0-9._-] from a value
// going into a Content-Disposition filename, preventing header injection and
// odd filenames from customer-controlled ids.
func sanitizeFilenamePart(s string) string {
	out := make([]rune, 0, len(s))
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			out = append(out, c)
		default:
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "report"
	}
	return string(out)
}

// HandleToggleAuditTag toggles a tag on an audit entry
func (h *ProxyHandler) HandleToggleAuditTag(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	tag := r.URL.Query().Get("tag")
	h.AuditStore.ToggleTag(id, tag)
	w.WriteHeader(http.StatusOK)
}

func (h *ProxyHandler) HandleGetApprovalStatus(w http.ResponseWriter, r *http.Request) {
	// Extract approval ID from URL path: /v1/approvals/{id}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/approvals/"), "/")
	id := parts[0]
	if id == "" {
		http.Error(w, "Missing approval ID", http.StatusBadRequest)
		return
	}

	req, ok := h.ApprovalStore.Get(id)
	if !ok {
		http.Error(w, "Approval not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	switch req.Status {
	case "approved":
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":   "approved",
			"decision": "approved",
			"token_id": req.TokenID,
			"result":   map[string]string{"message": "Human supervisor approved the action."},
		})
	case "denied":
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":   "denied",
			"decision": "denied",
			"note":     "Human supervisor denied the action.",
		})
	case "expired":
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":   "expired",
			"decision": "expired",
		})
	default: // pending
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "pending",
		})
	}
}
