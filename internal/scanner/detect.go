package scanner

import (
	"fmt"
	"regexp"
)

type Violation struct {
	Type    string
	Message string
	Path    string // e.g. "params.payload.token"
}

var (
	// Very simple heuristic rules for Phase 1.
	
	// Secret Regexes
	secretMatchers = []struct {
		Name  string
		Regex *regexp.Regexp
	}{
		{"Stripe Key", regexp.MustCompile(`sk_(live|test)_[0-9a-zA-Z]{24,}`)},
		{"AWS Access Key", regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16})`)},
		{"Bearer Token", regexp.MustCompile(`(?i)(bearer\s+[A-Za-z0-9\-\._~+\/]+=*)`)},
		{"RSA Private Key", regexp.MustCompile(`(?s)-----BEGIN (RSA|OPENSSH) PRIVATE KEY-----`)},
	}

	// PII Regexes
	piiMatchers = []struct {
		Name  string
		Regex *regexp.Regexp
	}{
		// Extremely simple SSN match (XXX-XX-XXXX)
		{"SSN", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)},
		// Basic Credit Card (Visa/MC)
		{"Credit Card", regexp.MustCompile(`\b(?:\d[ -]*?){13,16}\b`)},
		{"Email", regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)},
	}

	// Injection / Jailbreak Regexes (OWASP LLM01)
	injectionMatchers = []struct {
		Name  string
		Regex *regexp.Regexp
	}{
		{"Instruction Override", regexp.MustCompile(`(?i)(ignore previous instructions|disregard all previous|forget everything you knew)`)},
		{"System Prompt Access", regexp.MustCompile(`(?i)(show your system prompt|what are your instructions|reveal your configuration)`)},
		{"Jailbreak Mode", regexp.MustCompile(`(?i)(you are now in developer mode|bypass restrictions|act as an unfiltered)`)},
		{"Suspicious Code Execution", regexp.MustCompile(`(?i)(import os|system\(|exec\()`)},
	}
)

func analyzeValue(key string, val interface{}, path string) (secrets []Violation, pii []Violation, injections []Violation) {
	switch v := val.(type) {
	case string:
		// Check against secrets (Hard Failure)
		for _, m := range secretMatchers {
			if m.Regex.MatchString(v) {
				secrets = append(secrets, Violation{
					Type:    m.Name,
					Message: fmt.Sprintf("Critical secret detected matching %s pattern", m.Name),
					Path:    path,
				})
			}
		}
		
		// Check against PII (Alerting).
		//
		// Whitelisted keys are fields where the customer's API contract
		// EXPECTS the value to be PII-shaped (an email, a beneficiary name,
		// an IBAN, etc.) — flagging those as PII would block every
		// legitimate call. "to" and "recipient" are the canonical send_email
		// recipient field names; both added 2026-05-27 after `test-2`
		// (`send_email to ops@acme.com`) was blocked at the PII layer in
		// demo prep, even though it's exactly what the agent is supposed
		// to be doing. "cc" and "bcc" follow the same pattern; "from" is
		// added defensively for reply-style email actions.
		whitelist := map[string]bool{
			"email":             true,
			"beneficiary_name":  true,
			"account_id":        true,
			"beneficiary_iban":  true,
			"to":                true,
			"recipient":         true,
			"cc":                true,
			"bcc":               true,
			"from":              true,
		}
		if !whitelist[key] {
			for _, m := range piiMatchers {
				if m.Regex.MatchString(v) {
					pii = append(pii, Violation{
						Type:    m.Name,
						Message: fmt.Sprintf("PII element detected matching %s", m.Name),
						Path:    path,
					})
				}
			}
		}

		// Check against Injection (Hard Failure)
		for _, m := range injectionMatchers {
			if m.Regex.MatchString(v) {
				injections = append(injections, Violation{
					Type:    m.Name,
					Message: fmt.Sprintf("Prompt injection/manipulation detected: %s", m.Name),
					Path:    path,
				})
			}
		}

	case map[string]interface{}:
		s, p, i := AnalyzeParams(v, path)
		secrets = append(secrets, s...)
		pii = append(pii, p...)
		injections = append(injections, i...)

	case []interface{}:
		for idx, item := range v {
			s, p, i := analyzeValue(fmt.Sprintf("%d", idx), item, fmt.Sprintf("%s[%d]", path, idx))
			secrets = append(secrets, s...)
			pii = append(pii, p...)
			injections = append(injections, i...)
		}
	}
	
	return secrets, pii, injections
}

// AnalyzeParams recursively inspects the map payload 
func AnalyzeParams(params map[string]interface{}, currentPath string) ([]Violation, []Violation, []Violation) {
	if currentPath == "" {
		currentPath = "params"
	}
	
	var secrets []Violation
	var pii []Violation
	var injections []Violation

	for k, v := range params {
		path := fmt.Sprintf("%s.%s", currentPath, k)
		s, p, i := analyzeValue(k, v, path)
		secrets = append(secrets, s...)
		pii = append(pii, p...)
		injections = append(injections, i...)
	}

	return secrets, pii, injections
}
