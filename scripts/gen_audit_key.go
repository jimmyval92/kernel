//go:build ignore

// Generate an Ed25519 audit signing keypair for local dev / staging.
//
// Writes the PEM-encoded PKCS#8 private key to a path (default
// `tmp/audit-priv.pem`); writes the matching PEM-encoded SPKI public key
// alongside it for reference (`tmp/audit-pub.pem`). Prints an `export`
// line you can paste into your shell so the proxy picks it up next boot.
//
// **Why this script exists**: without `KERNEL_AUDIT_SIGNING_KEY_PRIVATE`
// set, the proxy generates an ephemeral key on every boot. That means
// the audit chain breaks across restarts (chain_hash bound to a key the
// next process doesn't have). For demo + staging, you want a stable key.
// Production keys go in a secrets manager, not a file — this script is
// for local dev only.
//
// Usage:
//   go run scripts/gen_audit_key.go               # writes tmp/audit-{priv,pub}.pem
//   go run scripts/gen_audit_key.go -out my-key   # writes my-key + my-key.pub
//   go run scripts/gen_audit_key.go -force         # overwrite existing key (DANGEROUS — breaks chain)
//
// SAFETY: by default refuses to overwrite an existing private key, because
// doing so silently breaks every existing audit_events row's signature.
// Pass -force only if you're starting fresh (after `make reset-db`).

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func main() {
	outPath := flag.String("out", "tmp/audit-priv.pem", "Path to write the PEM-encoded PKCS#8 Ed25519 private key.")
	force := flag.Bool("force", false, "Overwrite existing private key. DANGEROUS — invalidates every existing audit_events signature.")
	flag.Parse()

	if _, err := os.Stat(*outPath); err == nil && !*force {
		log.Fatalf("refuse to overwrite existing key at %s — pass -force if you really mean it (and have already wiped audit_events)", *outPath)
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		log.Fatalf("mkdir: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("ed25519.GenerateKey: %v", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		log.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		log.Fatalf("MarshalPKIXPublicKey: %v", err)
	}

	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// Private key gets 0600 (owner-read-only). Public key 0644.
	if err := os.WriteFile(*outPath, privPEM, 0o600); err != nil {
		log.Fatalf("write priv: %v", err)
	}
	pubPath := *outPath + ".pub"
	// Convention: <basename>.pub for the SPKI public.
	if filepath.Ext(*outPath) == ".pem" {
		pubPath = (*outPath)[:len(*outPath)-len(".pem")] + "-pub.pem"
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		log.Fatalf("write pub: %v", err)
	}

	fmt.Printf("✓ wrote private key: %s (chmod 600)\n", *outPath)
	fmt.Printf("✓ wrote public key:  %s\n", pubPath)
	fmt.Println()
	fmt.Println("Paste this into your shell (or your .env) so the proxy uses this key:")
	fmt.Println()
	fmt.Printf("  export KERNEL_AUDIT_SIGNING_KEY_PRIVATE=\"$(cat %s)\"\n", *outPath)
	fmt.Println()
	fmt.Println("The matching public key is served at:")
	fmt.Println("  http://localhost:8080/.well-known/kernel-audit-signing-key.pem")
	fmt.Println("  (auditors + the onkernel-verify CLI use this to verify chain signatures offline)")
}
