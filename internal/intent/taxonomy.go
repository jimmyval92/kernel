package intent

import "strings"

// IntentCategory represents a major functional category of agent behavior.
type IntentCategory struct {
	Name           string
	Description    string
	AllowedActions []string
	AllowedTargets []string
	AllowedTables  []string
	RiskLevel      string
}

// Taxonomy is our global mapping of intent categories to their strict allowlists
var Taxonomy = map[string]IntentCategory{
	"financial": {
		Name:        "Financial Operations",
		Description: "Refunds, payments, transfers, billing changes",
		AllowedActions: []string{
			"initiate_refund", "create_charge", "get_balance",
			"get_transaction", "list_transactions", "create_transfer",
			"initiate_transfer", "modify_subscription", "get_invoice",
		},
		AllowedTargets: []string{"stripe", "swan", "paypal"},
		RiskLevel:      "high",
	},
	"data_access": {
		Name:        "Data Access & Queries",
		Description: "Reading and querying databases, fetching records",
		AllowedActions: []string{
			"execute_query", "get_customer", "list_customers",
			"get_order", "list_orders", "search_records",
			"query_records", "update_record", "delete_record",
			"export_data",
		},
		AllowedTargets: []string{"postgres", "mysql", "elasticsearch"},
		AllowedTables:  []string{}, // populated per-agent from policy if needed
		RiskLevel:      "medium",
	},
	"communication": {
		Name:        "Communication & Messaging",
		Description: "Sending emails, SMS, Slack messages, notifications",
		AllowedActions: []string{
			"send_email", "send_sms", "post_message",
			"send_notification", "create_ticket",
		},
		AllowedTargets: []string{"sendgrid", "twilio", "slack"},
		RiskLevel:      "medium",
	},
	"infrastructure": {
		Name:        "Infrastructure Management",
		Description: "Cloud resources, deployments, server management",
		AllowedActions: []string{
			"restart_service", "scale_service", "get_metrics",
			"list_instances", "get_logs", "deploy",
		},
		AllowedTargets: []string{"aws", "gcp", "azure", "kubernetes"},
		RiskLevel:      "high",
	},
	"code": {
		Name:        "Code & Repository Operations",
		Description: "Git operations, CI/CD, code review",
		AllowedActions: []string{
			"create_pr", "merge_pr", "list_issues",
			"create_issue", "get_file", "run_pipeline",
		},
		AllowedTargets: []string{"github", "gitlab", "bitbucket"},
		RiskLevel:      "low",
	},
	// Playground / sandbox demos.
	//
	// This category exists ONLY for the public /playground tenant. Real
	// customer agents must declare one of the production intents above; the
	// playground tenant uses this so its demo actions and the synthetic "mock"
	// webhook target satisfy intent-drift evaluation without polluting the
	// production taxonomies above.
	//
	// AllowedActions mirrors the actions used by data/scenarios.ts in the
	// dashboard. AllowedTargets is intentionally restricted to "mock" — the
	// only target the playground customer ever has registered (see
	// internal/playground/seed.go). This prevents a leak where a real customer
	// somehow declares intent="playground" and reaches a live system.
	"playground": {
		Name:        "Playground / Sandbox Demos",
		Description: "Public sandbox demo actions. Mock target only — never reaches a real system.",
		AllowedActions: []string{
			"wire_transfer", "process_document", "export_report",
			"execute_query", "send_email", "initiate_transfer",
		},
		AllowedTargets: []string{"mock"},
		RiskLevel:      "low",
	},
}

// EvaluateDrift strictly checks if an action and target map to the declared session intent
func EvaluateDrift(intent string, action string, target string) (bool, string) {
	category, ok := Taxonomy[intent]
	if !ok {
		return false, "unrecognised_intent_category"
	}

	// Verify action
	actionAllowed := false
	for _, a := range category.AllowedActions {
		if a == action {
			actionAllowed = true
			break
		}
	}
	if !actionAllowed {
		return false, "action_drift: action is outside intent bounds"
	}

	// Verify target if specified. Sometimes target checks are flexible but we enforce it strictly.
	if target != "" {
		targetAllowed := false
		lowerTarget := strings.ToLower(target)
		for _, t := range category.AllowedTargets {
			if strings.ToLower(t) == lowerTarget {
				targetAllowed = true
				break
			}
		}
		if !targetAllowed {
			return false, "target_drift: target is outside intent bounds"
		}
	}

	return true, ""
}
