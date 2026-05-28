package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/policy"
	"gopkg.in/yaml.v3"
)

func main() {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL environment variable is not set")
	}

	db, err := database.Connect(dbURL)
	if err != nil {
		log.Fatalf("Failed to connect to DB: %v", err)
	}

	store := policy.NewPgPolicyStore(db)

	customerID := "SelfersAI"

	// 1. Seed Guardrails
	seedGuardrails(store, "config/guardrails", customerID)

	// 2. Seed Controls
	seedControls(store, "config/controls", customerID)

	fmt.Println("Seeding complete!")
}

func seedGuardrails(store policy.Store, dir string, customerID string) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	for _, f := range files {
		data, _ := os.ReadFile(f)
		var gr policy.GuardrailSet
		if err := yaml.Unmarshal(data, &gr); err == nil {
			gr.CustomerID = customerID
			if err := store.SaveGuardrail(&gr); err != nil {
				fmt.Printf("Failed to save guardrail %s: %v\n", gr.ID, err)
			} else {
				fmt.Printf("Seeded Guardrail: %s\n", gr.ID)
			}
		}
	}
}

func seedControls(store policy.Store, dir string, customerID string) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	for _, f := range files {
		data, _ := os.ReadFile(f)
		var cg policy.ControlGroup
		if err := yaml.Unmarshal(data, &cg); err == nil {
			cg.CustomerID = customerID
			if err := store.SaveControlGroup(&cg); err != nil {
				fmt.Printf("Failed to save control group %s: %v\n", cg.ID, err)
			} else {
				fmt.Printf("Seeded Control Group: %s\n", cg.ID)
			}
		}
	}
}
