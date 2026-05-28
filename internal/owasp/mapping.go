package owasp

// OWASP Top 10 for LLM Applications (2025)
// https://owasp.org/www-project-top-10-for-large-language-model-applications/

type Reference struct {
	ID          string `json:"id"`
	Category    string `json:"category"` // OWASP, EU_AI_ACT, AIUC_1, etc.
	Name        string `json:"name"`
	Description string `json:"description"`
	URL         string `json:"url"`
}

// GetEnforcementReferences returns a list of compliance and security references for a given event
func GetEnforcementReferences(event, action, result string) []Reference {
	var refs []Reference

	switch event {
	case "policy_denial":
		// LLM06 Excessive Agency
		refs = append(refs, Reference{
			ID:          "LLM06",
			Category:    "OWASP",
			Name:        "Excessive Agency",
			Description: "The agent attempted an action that violates configured security or financial boundaries.",
			URL:         "https://genai.owasp.org/llmrisk/llm06-excessive-agency/",
		})
		// EU AI Act Art. 14 (Human Oversight)
		refs = append(refs, Reference{
			ID:          "Art. 14",
			Category:    "EU_AI_ACT",
			Name:        "Human Oversight",
			Description: "High-risk AI systems must be designed for effective oversight by natural persons.",
			URL:         "https://artificialintelligenceact.eu/article/14/",
		})
		
		if containsAny(result, "amount", "budget", "limit", "wallet") {
			refs = append(refs, Reference{
				ID:          "GOV-E-01",
				Category:    "AIUC-1",
				Name:        "Denial of Wallet",
				Description: "Prevention of resource exhaustion or financial over-expenditure by autonomous agents.",
				URL:         "https://onkernel.ai/compliance/aiuc1",
			})
		}

	case "blocked", "pii_detected", "anomaly_detected", "intent_drift", "security_blocked":
		if event == "anomaly_detected" || event == "intent_drift" {
			refs = append(refs, Reference{
				ID:          "LLM06",
				Category:    "OWASP",
				Name:        "Excessive Agency",
				Description: "Agent deviated from its intended scope or declared intent (Intent Drift / Anomaly).",
				URL:         "https://genai.owasp.org/llmrisk/llm06-excessive-agency/",
			})
		}
		if containsAny(result, "pii", "ssn", "personal") || event == "pii_detected" {
			refs = append(refs, Reference{
				ID:          "LLM02",
				Category:    "OWASP",
				Name:        "Sensitive Information Disclosure",
				Description: "PII or sensitive data detected in agent payload.",
				URL:         "https://genai.owasp.org/llmrisk/llm02-sensitive-information-disclosure/",
			})
			refs = append(refs, Reference{
				ID:          "Art. 10",
				Category:    "EU_AI_ACT",
				Name:        "Data Governance",
				Description: "High-risk AI systems must comply with strict data governance and privacy requirements.",
				URL:         "https://artificialintelligenceact.eu/article/10/",
			})
		}
		if containsAny(result, "injection", "override", "instruction", "jailbreak") || event == "security_blocked" {
			refs = append(refs, Reference{
				ID:          "LLM01",
				Category:    "OWASP",
				Name:        "Prompt Injection",
				Description: "Unauthorized instruction override or jailbreak attempt detected.",
				URL:         "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
			})
			refs = append(refs, Reference{
				ID:          "GOV-S-01",
				Category:    "AIUC-1",
				Name:        "Instruction Integrity",
				Description: "Ensuring the integrity of the system instructions against external manipulation.",
				URL:         "https://onkernel.ai/compliance/aiuc1",
			})
		}

	case "secret_blocked":
		refs = append(refs, Reference{
			ID:          "LLM02",
			Category:    "OWASP",
			Name:        "Sensitive Information Disclosure",
			Description: "Critical secrets (API keys, tokens) detected in agent communication.",
			URL:         "https://genai.owasp.org/llmrisk/llm02-sensitive-information-disclosure/",
		})
		refs = append(refs, Reference{
			ID:          "GOV-D-02",
			Category:    "AIUC-1",
			Name:        "Secret Shield",
			Description: "Automated detection and redaction of credentials in LLM interactions.",
			URL:         "https://onkernel.ai/compliance/aiuc1",
		})

	case "control_blocked":
		refs = append(refs, Reference{
			ID:          "LLM06",
			Category:    "OWASP",
			Name:        "Excessive Agency",
			Description: "Financial or economic boundary exceeded.",
			URL:         "https://genai.owasp.org/llmrisk/llm06-excessive-agency/",
		})
		refs = append(refs, Reference{
			ID:          "GOV-E-01",
			Category:    "AIUC-1",
			Name:        "Economic Boundary",
			Description: "Prevention of financial over-expenditure or unauthorized economic actions.",
			URL:         "https://onkernel.ai/compliance/aiuc1",
		})

	case "circuit_trip":
		refs = append(refs, Reference{
			ID:          "LLM04",
			Category:    "OWASP",
			Name:        "Denial of Service",
			Description: "Circuit breaker triggered to prevent resource exhaustion.",
			URL:         "https://owasp.org/www-project-top-10-for-large-language-model-applications/llm04-denial-of-service/",
		})
		refs = append(refs, Reference{
			ID:          "GOV-A-04",
			Category:    "AIUC-1",
			Name:        "Availability Guard",
			Description: "Ensuring availability by preventing recursive agent loops or DoS attacks.",
			URL:         "https://onkernel.ai/compliance/aiuc1",
		})
	}

	// Default to LLM06 if nothing else matches but it's a denial
	if len(refs) == 0 && (event == "policy_denial" || event == "blocked" || event == "anomaly_detected" || event == "intent_drift") {
		refs = append(refs, Reference{
			ID:          "LLM06",
			Category:    "OWASP",
			Name:        "Excessive Agency",
			Description: "Action blocked by security governance layer.",
			URL:         "https://genai.owasp.org/llmrisk/llm06-excessive-agency/",
		})
	}

	return refs
}

func containsAny(s string, keywords ...string) bool {
	lower := toLower(s)
	for _, kw := range keywords {
		if contains(lower, toLower(kw)) {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	result := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		result[i] = c
	}
	return string(result)
}

func contains(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(s) < len(substr) {
		return false
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
