//go:build ignore

// Flag-driven customer seeder for local demos.
//
// Three modes (-mode prod|sandbox|empty) emulate the three lifecycle states
// a real customer can be in. Use these to demo the full Kernel surface
// without clicking through self-serve signup + admin activation by hand.
//
// USAGE:
//   go run scripts/seed_customer.go -mode prod    -name acme       -email admin@acme.com     -password supersecret
//   go run scripts/seed_customer.go -mode sandbox -name acme-test  -email admin@acme.com     -password supersecret
//   go run scripts/seed_customer.go -mode empty   -name widgetco   -email admin@widgetco.com -password supersecret
//
// MODES:
//
//   prod:    active=TRUE customer, prod workspace, 1 demo agent w/ ok_live_
//            API key + always-allow policy + webhook target pointing at the
//            playground echo URL. Use this to demo SDK integration with a
//            "production" feel — agent.WorkspaceID = <name>-prod, audit
//            chain populates per-customer hash chain.
//
//   sandbox: active=TRUE customer, sandbox workspace, 1 demo agent w/
//            ok_sand_ API key. Same shape as prod but workspace-scoped to
//            sandbox so quota limits + ok_sand_ prefix routing demo cleanly.
//
//   empty:   active=FALSE customer + admin user only. No agent, no policy,
//            no target. The point of this mode is to demo the admin flow:
//            (1) login as the admin user, (2) /admin shows the inactive
//            customer with an Activate button, (3) clicking it triggers
//            customer.SeedSandbox which populates 3 agents + 2 policies +
//            50 audit events + 1 pending approval — the new-customer-first-
//            login experience.
//
// Prints the agent API key (prod / sandbox modes) on success — save it,
// it's not recoverable later (we only persist the bcrypt hash).

package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
)

func main() {
	mode := flag.String("mode", "", "prod | sandbox | empty")
	name := flag.String("name", "", "Customer ID (slug — lowercase, no spaces). Becomes the customer's `id` column.")
	email := flag.String("email", "", "Admin email for the initial user account.")
	password := flag.String("password", "demopass1234", "Initial admin password (min 8 chars).")
	flag.Parse()

	if *mode == "" || *name == "" || *email == "" {
		log.Fatal("-mode, -name, -email are required")
	}
	if *mode != "prod" && *mode != "sandbox" && *mode != "empty" {
		log.Fatalf("-mode must be one of: prod, sandbox, empty (got %q)", *mode)
	}
	if len(*password) < 8 {
		log.Fatal("-password must be at least 8 characters")
	}

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL not set — try: postgres://postgres:postgres@127.0.0.1:5432/onkernel_db?sslmode=disable")
	}
	db, err := database.Connect(dbURL)
	if err != nil {
		log.Fatalf("db connect: %v", err)
	}
	defer db.Close()

	cs := customer.NewStore(db)
	as := identity.NewPgAgentStore(db)
	ps := policy.NewPgPolicyStore(db)

	customerID := *name

	// 1. Create the customer (auto-creates workspaces + default guardrail
	// via customer.Store.CreateCustomer's in-tx bootstrap).
	tierName := plan.TierSandbox
	if *mode == "prod" {
		tierName = plan.TierPro
	}
	if err := cs.CreateCustomer(customerID, *name, "", tierName); err != nil {
		log.Fatalf("CreateCustomer: %v", err)
	}

	// 2. Active flag per mode. Migration default is active=TRUE; only
	// "empty" deactivates so the admin activation flow can be demo'd.
	if *mode == "empty" {
		if err := cs.SetActive(customerID, "", false); err != nil {
			log.Fatalf("SetActive(false): %v", err)
		}
	}

	// 3. Admin user account so you can log in to /dashboard with
	// email+password.
	pwHash, err := bcrypt.GenerateFromPassword([]byte(*password), bcrypt.DefaultCost)
	if err != nil {
		log.Fatalf("bcrypt: %v", err)
	}
	admin := customer.User{
		ID:           uuid.New().String(),
		CustomerID:   customerID,
		Email:        *email,
		Name:         "Demo Admin",
		Role:         customer.RoleAdmin,
		Status:       "active",
		PasswordHash: string(pwHash),
	}
	if err := cs.CreateUser(admin); err != nil {
		log.Fatalf("CreateUser: %v", err)
	}

	// "empty" mode stops here — the rest gets created by the admin
	// activation flow (which triggers customer.SeedSandbox).
	if *mode == "empty" {
		fmt.Printf("✓ created INACTIVE customer %q with admin user %q\n", customerID, *email)
		fmt.Println()
		fmt.Println("To activate (triggers the per-customer sandbox seeder — 3 agents + 50 audit events + 1 pending approval):")
		fmt.Printf("  1. Log in to http://localhost:8081 as %s / %s\n", *email, *password)
		fmt.Printf("  2. Navigate to /admin (only visible if your email is in KERNEL_ADMIN_EMAILS)\n")
		fmt.Printf("  3. Find %q in the customer table → click Activate\n", customerID)
		fmt.Println("  4. The Activate response surfaces seeded agent API keys (1Password-style click-to-reveal)")
		return
	}

	// 4. Prod or sandbox: workspace selection drives the key prefix.
	workspaceKind := "prod"
	if *mode == "sandbox" {
		workspaceKind = "sandbox"
	}
	workspaceID := cs.WorkspaceID(customerID, workspaceKind)

	// 5. One demo agent with a real API key.
	agentID := customerID + "-demo-bot"
	apiKey, keyHash := identity.GenerateAPIKey(identity.KeyEnvForWorkspaceKind(workspaceKind), customerID, agentID)
	agent := identity.Agent{
		ID:          agentID,
		Name:        "Demo Bot",
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		KeyHash:     keyHash,
	}
	if err := as.Register(agent, customerID); err != nil {
		log.Fatalf("Register agent: %v", err)
	}

	// 6. A simple always-allow policy attached. Default guardrail (from
	// customer.CreateCustomer) auto-attaches via the policy save hook.
	pol := &policy.AgentPolicy{
		ID:          customerID + "-demo-policy",
		Name:        "Demo Policy",
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		AgentID:     agentID,
		Rules:       []policy.ABACRule{{Action: "*", Condition: "true", Verdict: "ALLOW"}},
	}
	if err := ps.SavePolicy(pol); err != nil {
		log.Fatalf("SavePolicy: %v", err)
	}
	if err := ps.AttachPolicy(agentID, pol.ID); err != nil {
		log.Fatalf("AttachPolicy: %v", err)
	}

	// 7. A webhook target so the action can complete end-to-end. Points at
	// the playground echo handler — works against any running proxy.
	if err := cs.UpsertTarget(customer.Target{
		ID:          uuid.New().String(),
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		Name:        "mock",
		URL:         "http://localhost:8080/internal/playground-echo",
	}); err != nil {
		log.Fatalf("UpsertTarget: %v", err)
	}

	fmt.Printf("✓ created ACTIVE customer %q (tier=%s, workspace=%s)\n", customerID, tierName, workspaceID)
	fmt.Printf("✓ admin user:  %s / %s\n", *email, *password)
	fmt.Printf("✓ demo agent:  %s\n", agentID)
	fmt.Printf("✓ webhook target: mock → http://localhost:8080/internal/playground-echo\n")
	fmt.Println()
	fmt.Println("API key (save this — bcrypt-only after this print):")
	fmt.Printf("  %s\n", apiKey)
	fmt.Println()
	fmt.Println("Test it:")
	fmt.Printf(`  curl -X POST http://localhost:8080/v1/agent-action \
    -H "Authorization: Bearer %s" \
    -H "Content-Type: application/json" \
    -H "X-Session-Intent: playground" \
    -d '{"action":"send_email","target":"mock","params":{"to":"demo@%s","subject":"hello"}}'
`, apiKey, *name)
}
