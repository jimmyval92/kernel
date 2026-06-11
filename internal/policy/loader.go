package policy

import (
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Specific Scanner Configurations
type PIIConfig struct {
	Enabled       bool     `yaml:"enabled" json:"enabled"`
	Sensitivity   string   `yaml:"sensitivity" json:"sensitivity"`
	BlockPatterns []string `yaml:"block_patterns" json:"block_patterns"`
}

type SecretsConfig struct {
	Enabled          bool    `yaml:"enabled" json:"enabled"`
	EntropyThreshold float64 `yaml:"entropy_threshold" json:"entropy_threshold"`
}

type InjectionConfig struct {
	Enabled      bool     `yaml:"enabled" json:"enabled"`
	ThreatLevels []string `yaml:"threat_levels" json:"threat_levels"`
}

type CodeGuardConfig struct {
	Enabled   bool `yaml:"enabled" json:"enabled"`
	BlockExec bool `yaml:"block_exec" json:"block_exec"`
}

type ExfiltrationConfig struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	AllowedDomains []string `yaml:"allowed_domains" json:"allowed_domains"`
}

// Layer 1: Guardrails (The 5 Filters)
type GuardrailSet struct {
	ID         string `yaml:"id" json:"id"`
	Name       string `yaml:"name" json:"name"`
	CustomerID string `yaml:"customer_id,omitempty" json:"customer_id,omitempty"`
	Scanners struct {
		PII          PIIConfig          `yaml:"pii" json:"pii"`
		Secrets      SecretsConfig      `yaml:"secrets" json:"secrets"`
		Injection    InjectionConfig    `yaml:"injection" json:"injection"`
		CodeGuard    CodeGuardConfig    `yaml:"code_guard" json:"code_guard"`
		Exfiltration ExfiltrationConfig `yaml:"exfiltration" json:"exfiltration"`
	} `yaml:"scanners" json:"scanners"`
}

// Layer 2: Control Groups (The 3 Governors)
type ControlGroup struct {
	ID         string `yaml:"id" json:"id"`
	Name       string `yaml:"name" json:"name"`
	CustomerID string `yaml:"customer_id,omitempty" json:"customer_id,omitempty"`
	Quota     struct {
		MaxRequests   int `yaml:"max_requests" json:"max_requests"`
		WindowSeconds int `yaml:"window_seconds" json:"window_seconds"`
	} `yaml:"quota" json:"quota"`
	Budget    struct {
		MaxAmount float64 `yaml:"max_amount" json:"max_amount"`
		Currency  string  `yaml:"currency" json:"currency"`
		Period    string  `yaml:"period" json:"period"`
	} `yaml:"budget" json:"budget"`
	Circuit struct {
		ErrorThreshold  int `yaml:"error_threshold" json:"error_threshold"`
		WindowSeconds   int `yaml:"window_seconds" json:"window_seconds"`
		CooldownSeconds int `yaml:"cooldown_seconds" json:"cooldown_seconds"`
	} `yaml:"circuit" json:"circuit"`
}

// Layer 3: Business Policy (Intent)
type AgentPolicy struct {
	ID                string     `yaml:"id" json:"id"`
	Name              string     `yaml:"name" json:"name"`
	CustomerID        string     `yaml:"customer_id,omitempty" json:"customer_id,omitempty"`
	// WorkspaceID scopes the policy to a sandbox or prod workspace. Nullable in
	// the DB until PR3; the seeder + admin endpoints set it explicitly, the
	// dashboard policy editor inherits it from the active workspace.
	WorkspaceID       string     `yaml:"workspace_id,omitempty" json:"workspace_id,omitempty"`
	AgentID           string     `yaml:"agent_id" json:"agent_id"`
	GuardrailID       string     `yaml:"guardrail_id" json:"guardrail_id"`
	ControlID         string     `yaml:"control_id" json:"control_id"`
	Rules             []ABACRule `yaml:"rules" json:"rules"`
	EncryptionEnabled bool       `yaml:"encryption_enabled" json:"encryption_enabled"`
	// RegulatoryRefs (W1.11) — canonical regulatory anchors this policy
	// enforces. Persisted as TEXT[] in `policies.regulatory_refs`. Copied
	// into `audit_events.regulatory_anchor` at verdict time so the
	// regulator-format exports (W2.2-W2.5) can filter audit data by anchor.
	// Slug vocabulary lives in kernel-docs/marketing/regulatory-identifiers.md
	// (CPO authors). Examples: `eu-ai-act:art-14`, `dora:art-11`,
	// `fca:consumer-duty:6.2`, `gdpr:art-32`, `aiuc-1:b`.
	// (Sprint 04: corrected from `dora:art-17` — Art. 17 is incident reporting,
	//  Art. 11 is the ICT risk-management framework that audit-trail
	//  evidence sits under.)
	RegulatoryRefs []string `yaml:"regulatory_refs,omitempty" json:"regulatory_refs,omitempty"`
}

type ABACRule struct {
	Action    string `yaml:"action" json:"action"`
	Condition string `yaml:"condition" json:"condition"`
	Verdict   string `yaml:"verdict" json:"verdict"` 
}

// --- INFRASTRUCTURE CONFIG ---

type VaultConfig struct {
	Server         ServerConfig         `yaml:"server"`
	Targets        map[string]string    `yaml:"targets"`
	CircuitBreaker CircuitBreakerConfig `yaml:"circuit_breaker"`
}

type ServerConfig struct {
	Port int `yaml:"port"`
}

type CircuitBreakerConfig struct {
	Defaults CircuitBreakerDefaults `yaml:"defaults"`
}

type CircuitBreakerDefaults struct {
	ErrorThreshold  int `yaml:"error_threshold"`
	WindowSeconds   int `yaml:"window_seconds"`
	CooldownSeconds int `yaml:"cooldown_seconds"`
	RateLimitHourly int `yaml:"rate_limit_hourly"`
}

// --- LOADER LOGIC ---

func LoadVaultConfig(path string) (*VaultConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Expand environment variables in the config file
	expandedData := os.ExpandEnv(string(data))
	
	var cfg VaultConfig
	err = yaml.Unmarshal([]byte(expandedData), &cfg)
	return &cfg, err
}

func LoadPolicies(dir string) (map[string]*AgentPolicy, error) {
	policies := make(map[string]*AgentPolicy)
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}

	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var p AgentPolicy
		if err := yaml.Unmarshal(data, &p); err == nil {
			policies[p.ID] = &p
		}
	}
	return policies, nil
}
