//go:build ignore

// Activate a customer that's sitting in `active=false` from self-serve /register.
//
// As of 2026-05-27 this is a PURE activation — it ONLY flips `active=true`,
// nothing else. Sandbox seeding lives on the /register path now (see
// handler_auth.go::HandleRegisterBusiness), keeping the architectural rule
// clean: sandbox is self-serve, production is admin-gated.
//
// Auto-detection: if -name is omitted, the script finds the unique
// active=false customer in the DB and activates that. Fails loudly when
// there are 0 (nothing to activate) or 2+ (ambiguous) matches. Saves the
// operator from having to remember whether `/register` slugified "Acme
// Corp Inc" to "acme-corp-inc" or something else.
//
// USAGE:
//   go run scripts/activate_customer.go                        # auto-detect
//   go run scripts/activate_customer.go -name acme             # explicit
//
// EXPECTED OUTPUT:
//   ✓ auto-detected inactive customer: 'acme-corp-inc'
//   ✓ customer 'acme-corp-inc' marked active=true
//   ✓ production workspace is now unlocked.
//     (Sandbox was seeded at registration time — already populated.)
//   ✓ next step: make demo-register-agent DEMO_CUSTOMER=acme-corp-inc

package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/database"
)

func main() {
	name := flag.String("name", "", "Customer ID to activate. If omitted, auto-detects the unique active=false customer.")
	flag.Parse()

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL not set")
	}
	db, err := database.Connect(dbURL)
	if err != nil {
		log.Fatalf("db connect: %v", err)
	}
	defer db.Close()

	cs := customer.NewStore(db)

	// Resolve target customer ID. Two modes:
	//   - Explicit (-name foo): look it up, fail if not found.
	//   - Auto (-name omitted): scan for the unique inactive customer.
	customerID := *name
	if customerID == "" {
		// Query for all active=false customers. Reusable for any "find the
		// one I just registered" flow without making the operator remember
		// the slug the registration UI produced.
		rows, err := db.Query(`SELECT id, name FROM customers WHERE active = false ORDER BY created_at DESC`)
		if err != nil {
			log.Fatalf("query inactive customers: %v", err)
		}
		defer rows.Close()

		type inactiveCust struct {
			ID   string
			Name string
		}
		var inactives []inactiveCust
		for rows.Next() {
			var c inactiveCust
			if err := rows.Scan(&c.ID, &c.Name); err != nil {
				log.Fatalf("scan inactive customer: %v", err)
			}
			inactives = append(inactives, c)
		}

		switch len(inactives) {
		case 0:
			log.Fatal("no inactive customers found. Did you register one via /register first? " +
				"Or are all your customers already active? (Run `psql ... -c \"SELECT id, active FROM customers\"` to check.)")
		case 1:
			customerID = inactives[0].ID
			fmt.Printf("✓ auto-detected inactive customer: %q (name=%q)\n", customerID, inactives[0].Name)
		default:
			fmt.Fprintf(os.Stderr, "✗ ambiguous: %d inactive customers found. Pass -name to disambiguate:\n", len(inactives))
			for _, c := range inactives {
				fmt.Fprintf(os.Stderr, "    %s   (name: %q)\n", c.ID, c.Name)
			}
			os.Exit(1)
		}
	} else {
		// Explicit name — confirm it exists before touching it.
		if _, err := cs.GetCustomer(customerID); err != nil {
			log.Fatalf("customer %q not found (%v). "+
				"Did you register via /register first? "+
				"Or did the business_name you typed slugify to something else? "+
				"Run without -name to auto-detect, OR `psql ... -c \"SELECT id FROM customers\"` to find the slug.",
				customerID, err)
		}
	}

	// Flip active=true. "demo-admin" is the audit-trail attribution; in prod
	// this is the admin user's email. Idempotent at SQL level — re-running
	// on an already-active customer is a no-op write.
	if err := cs.SetActive(customerID, "demo-admin", true); err != nil {
		log.Fatalf("SetActive: %v", err)
	}
	fmt.Printf("✓ customer %q marked active=true\n", customerID)
	fmt.Println("✓ production workspace is now unlocked.")
	fmt.Println("  (Sandbox was seeded at registration time — already populated.)")
	fmt.Println()
	fmt.Printf("✓ next step: make demo-register-agent DEMO_CUSTOMER=%s\n", customerID)
}
