package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/logging"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/proxy"
)

func main() {
	vaultConfigPath := flag.String("config", "config/vault.yaml", "Path to vault.yaml system config")
	port := flag.String("port", "", "Port to listen on (overrides $PORT env)")
	flag.Parse()
	if *port == "" {
		*port = os.Getenv("PORT")
	}
	if *port == "" {
		*port = "8080"
	}

	logging.Init()
	slog.Info("kernel starting")

	// 1. Load System Config
	vCfg, err := policy.LoadVaultConfig(*vaultConfigPath)
	if err != nil {
		slog.Error("failed to load vault config", "error", err)
		os.Exit(1)
	}
	slog.Info("system configuration loaded")

	// 2. Connect to PostgreSQL (required)
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		slog.Error("DATABASE_URL environment variable is required")
		os.Exit(1)
	}

	db, err := database.Connect(dbURL)
	if err != nil {
		slog.Error("database connection failed", "error", err)
		os.Exit(1)
	}
	slog.Info("database connected")

	// 3. Run Migrations
	if err := database.RunMigrations(db); err != nil {
		slog.Error("database migrations failed", "error", err)
		os.Exit(1)
	}
	slog.Info("database migrations applied")

	// 4. Assemble stores, engine, circuit manager, and the proxy handler.
	enablePlayground := os.Getenv("PLAYGROUND_ENABLED") == "true"
	playgroundEcho := os.Getenv("PLAYGROUND_ECHO_URL")
	if enablePlayground && playgroundEcho == "" {
		playgroundEcho = "http://localhost:" + *port + "/internal/playground-echo"
	}

	built, err := proxy.BuildProxyHandler(db, vCfg, proxy.BuildOpts{
		EnablePlayground: enablePlayground,
		PlaygroundEcho:   playgroundEcho,
	})
	if err != nil {
		slog.Error("proxy assembly failed", "error", err)
		os.Exit(1)
	}
	pHandler := built.Handler
	circuitManager := built.CircuitManager
	slog.Info("proxy assembled", "playground", enablePlayground)

	// SDK endpoints
	http.HandleFunc("/v1/sessions", pHandler.HandleCreateSession)
	http.HandleFunc("/v1/tokens", pHandler.HandleTokenExchange)
	http.HandleFunc("/v1/execute", pHandler.HandleExecution)
	http.HandleFunc("/v1/agent-action", pHandler.HandleAgentAction)
	http.HandleFunc("/v1/approvals/", pHandler.HandleGetApproval)

	// Agent management
	http.HandleFunc("/api/agents/register", pHandler.HandleRegisterAgent)
	http.HandleFunc("/api/agents/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/policies") {
			pHandler.HandleAttachPolicy(w, r)
		} else if strings.HasSuffix(r.URL.Path, "/governance") {
			pHandler.HandleUpdateGovernance(w, r)
		} else if strings.HasSuffix(r.URL.Path, "/block") {
			pHandler.HandleSetAgentLifecycle(w, r)
		} else {
			http.NotFound(w, r)
		}
	})
	http.HandleFunc("/api/agents", auth.AuthMiddleware(pHandler.HandleListAgents))
	http.HandleFunc("/api/guardrails", auth.AuthMiddleware(pHandler.HandleCreateGuardrail))
	http.HandleFunc("/api/controls", auth.AuthMiddleware(pHandler.HandleCreateControlGroup))

	// Auth & customers
	http.HandleFunc("/api/customers/register", pHandler.HandleRegisterBusiness)
	http.HandleFunc("/api/customers/team", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			pHandler.HandleCreateUser(w, r)
		} else {
			pHandler.HandleListTeam(w, r)
		}
	})
	http.HandleFunc("/api/customers/team/delete", auth.AuthMiddleware(pHandler.HandleDeleteUser))
	http.HandleFunc("/api/customer", auth.AuthMiddleware(pHandler.HandleGetCustomer))
	http.HandleFunc("/api/customers/theme", auth.AuthMiddleware(pHandler.HandleUpdateTheme))
	http.HandleFunc("/api/customers/keys", auth.AuthMiddleware(pHandler.HandleRegisterKey))
	http.HandleFunc("/api/auth/login", pHandler.HandleLogin)
	http.HandleFunc("/api/auth/me", pHandler.HandleAuthMe)
	// Sprint 03 §2 / ADR-0007 — public, unauthenticated. Always returns 200 OK
	// (rate-limited per email server-side) so an attacker can't enumerate
	// registered emails by probing this endpoint.
	http.HandleFunc("/api/auth/forgot-password", pHandler.HandleForgotPassword)

	// Sprint 03 §4 — outbound webhooks. The dispatcher pattern matches
	// /api/agents/ — one prefix handler routes by suffix because Go's
	// http mux doesn't natively support path variables. Tenant ownership
	// is enforced inside the handler (claims.CustomerID in every store query).
	http.HandleFunc("/api/webhooks", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			pHandler.HandleCreateWebhookEndpoint(w, r)
		default:
			pHandler.HandleListWebhookEndpoints(w, r)
		}
	})
	http.HandleFunc("/api/webhooks/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/deliveries"):
			pHandler.HandleListWebhookDeliveries(w, r)
		case strings.HasSuffix(r.URL.Path, "/rotate-secret"):
			pHandler.HandleRotateWebhookSecret(w, r)
		case r.Method == http.MethodPatch:
			pHandler.HandlePatchWebhookEndpoint(w, r)
		case r.Method == http.MethodDelete:
			pHandler.HandleDeleteWebhookEndpoint(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	// Sprint 03 §3 / ADR-0008 — TOTP 2FA. requireJWT is called inside each
	// handler so they can't accidentally be reached unauthenticated; main.go
	// does NOT wrap them in AuthMiddleware here so a single requireJWT failure
	// returns a uniform { code: "..." } body the FE matches on.
	http.HandleFunc("/api/auth/2fa/enroll", pHandler.HandleEnrollTOTP)
	http.HandleFunc("/api/auth/2fa/verify", pHandler.HandleVerifyTOTP)
	http.HandleFunc("/api/auth/2fa/disable", pHandler.HandleDisableTOTP)
	http.HandleFunc("/api/auth/2fa/regenerate-backup-codes", pHandler.HandleRegenerateBackupCodes)

	// Sprint 03 §5 — per-user notification preferences. The path is
	// shared across GET/PUT/PATCH; net/http's DefaultServeMux dispatches
	// by URL, so we route on method inside a single handler. Cross-tenant
	// safety is enforced inside each handler: user_id is derived from
	// the JWT email claim, never from the request body.
	http.HandleFunc("/api/users/me/notification-preferences", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			pHandler.HandleListNotificationPreferences(w, r)
		case http.MethodPut:
			pHandler.HandleBulkUpdateNotificationPreferences(w, r)
		case http.MethodPatch:
			pHandler.HandlePatchNotificationPreference(w, r)
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// Playground (public, IP-rate-limited)
	playgroundRateLimit := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			// Extract client IP using same logic as handler_playground.clientIP
			ip := r.Header.Get("X-Forwarded-For")
			if idx := strings.IndexByte(ip, ','); idx > 0 {
				ip = strings.TrimSpace(ip[:idx])
			}
			if ip == "" {
				ip = r.RemoteAddr
			}
			breaker := circuitManager.GetBreaker("playground:" + ip)
			if ok, msg := breaker.Check(); !ok {
				http.Error(w, "Rate limit exceeded: "+msg, http.StatusTooManyRequests)
				return
			}
			next(w, r)
		}
	}
	http.HandleFunc("/api/playground/signup", playgroundRateLimit(pHandler.HandlePlaygroundSignup))
	http.HandleFunc("/internal/playground-echo", pHandler.HandlePlaygroundEcho)

	// W1.9 — Slack integration OAuth flow. /start is JWT-auth-wrapped (the
	// dashboard hits it for a logged-in admin). /callback is NOT wrapped —
	// the browser arrives from slack.com without a JWT; the state token
	// issued at /start binds the flow to the originating customer.
	http.HandleFunc("/api/integrations/slack/oauth/start", auth.AuthMiddleware(pHandler.HandleSlackOAuthStart))
	http.HandleFunc("/api/integrations/slack/oauth/callback", pHandler.HandleSlackOAuthCallback)
	http.HandleFunc("/api/integrations", auth.AuthMiddleware(pHandler.HandleListIntegrations))
	// /api/integrations/slack/{id}/{enable|disable} + DELETE /api/integrations/slack/{id}.
	// Pattern-matched here so we don't need a router library.
	http.HandleFunc("/api/integrations/slack/", auth.AuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
		// Path under prefix; trim and split.
		rest := strings.TrimPrefix(r.URL.Path, "/api/integrations/slack/")
		// Skip the OAuth subpaths — those are handled above.
		if strings.HasPrefix(rest, "oauth/") {
			http.NotFound(w, r)
			return
		}
		parts := strings.Split(rest, "/")
		if len(parts) == 0 || parts[0] == "" {
			http.NotFound(w, r)
			return
		}
		id := parts[0]
		switch {
		case len(parts) == 2 && parts[1] == "enable":
			pHandler.HandleSlackEnable(w, r, id)
		case len(parts) == 2 && parts[1] == "disable":
			pHandler.HandleSlackDisable(w, r, id)
		case len(parts) == 1 && r.Method == http.MethodDelete:
			pHandler.HandleSlackDelete(w, r, id)
		default:
			http.NotFound(w, r)
		}
	}))
	// Slack interaction callback — HMAC is the auth, no JWT wrapper.
	http.HandleFunc("/v1/slack/interactions", pHandler.HandleSlackInteractions)

	// Internal admin (gated by KERNEL_ADMIN_EMAILS env-var allowlist + JWT).
	// Routes are pattern-matched by the handlers themselves so a single
	// pHandler is enough — see internal/proxy/handler_admin.go.
	http.HandleFunc("/api/admin/customers", pHandler.HandleAdminListCustomers)
	http.HandleFunc("/api/admin/audit", pHandler.HandleAdminListAudit)
	http.HandleFunc("/api/admin/customers/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/activate"):
			pHandler.HandleAdminActivate(w, r)
		case strings.HasSuffix(r.URL.Path, "/block"):
			pHandler.HandleAdminBlock(w, r)
		case strings.HasSuffix(r.URL.Path, "/ceiling"):
			pHandler.HandleAdminCeilingOverride(w, r)
		case strings.HasSuffix(r.URL.Path, "/exec-verify"):
			pHandler.HandleAdminExecVerify(w, r)
		default:
			http.NotFound(w, r)
		}
	})

	// Targets
	http.HandleFunc("/api/targets", auth.AuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			pHandler.HandleUpsertTarget(w, r)
		default:
			pHandler.HandleListTargets(w, r)
		}
	}))
	http.HandleFunc("/api/targets/delete", auth.AuthMiddleware(pHandler.HandleDeleteTarget))

	// Policies
	http.HandleFunc("/api/policies", auth.AuthMiddleware(pHandler.HandleListPolicies))
	http.HandleFunc("/api/policies/raw", auth.AuthMiddleware(pHandler.HandleExportPoliciesRaw))

	// Audit & approvals
	http.HandleFunc("/api/audit", auth.AuthMiddleware(pHandler.HandleListAudit))
	// Sprint 03 §6 — SIEM NDJSON pull endpoint. Auth is API-key (Bearer
	// ok_live_… / ok_sand_…), NOT JWT — this is for shipper machines, not
	// the dashboard. Scope check + rate-limit live inside the handler.
	http.HandleFunc("/api/audit/stream", pHandler.HandleAuditStream)
	http.HandleFunc("/api/audit/get", auth.AuthMiddleware(pHandler.HandleGetAuditLog))
	// W4.2 — A2A/reconciliation chain view: the delegation subtree rooted at a
	// decision id, JWT-scoped to the caller's tenant (recursive CTE pins
	// customer_id at every level).
	http.HandleFunc("/api/audit/chain", auth.AuthMiddleware(pHandler.HandleAuditChain))
	http.HandleFunc("/api/audit/report", auth.AuthMiddleware(pHandler.HandleAuditReport))
	http.HandleFunc("/api/audit/tag", auth.AuthMiddleware(pHandler.HandleToggleAuditTag))
	http.HandleFunc("/api/approvals", auth.AuthMiddleware(pHandler.HandleListApprovals))
	http.HandleFunc("/api/approvals/decision", auth.AuthMiddleware(pHandler.HandleApproveAction))
	http.HandleFunc("/api/events", audit.GlobalStreamer.ServeHTTP)

	// Telemetry & system
	http.HandleFunc("/api/telemetry/kpis", auth.AuthMiddleware(pHandler.HandleKPIs))
	http.HandleFunc("/api/telemetry/volume", auth.AuthMiddleware(pHandler.HandleVolume))
	http.HandleFunc("/api/governance/stats", auth.AuthMiddleware(pHandler.HandleGovernanceStats))
	http.HandleFunc("/api/system/blueprint", auth.AuthMiddleware(pHandler.HandleSystemBlueprint))
	http.HandleFunc("/api/circuit/status", auth.AuthMiddleware(pHandler.HandleCircuitStatus))
	http.HandleFunc("/api/circuit/reset", auth.AuthMiddleware(pHandler.HandleCircuitReset))

	distPath := os.Getenv("DASHBOARD_DIST_PATH")
	if distPath == "" {
		distPath = "./dashboard/dist/"
	}
	// SPA fallback: React Router owns paths like /dashboard/admin,
	// /dashboard/playground, /dashboard/integrations, etc. The naked
	// http.FileServer returns 404 for those because no matching file exists
	// on disk — only the build artifacts (assets, index.html) live there.
	// Wrap so an unmatched path serves index.html and React Router takes
	// over client-side routing. Standard SPA pattern. Static assets
	// (anything with a file extension) still served from disk normally.
	http.Handle("/dashboard/", http.StripPrefix("/dashboard/", spaHandler(distPath)))

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/dashboard/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	// W2.1 — published Ed25519 public key for offline audit chain verification.
	// The matching private key signs every chain_hash; auditors + the
	// onkernel-verify CLI (W2.8) + the audit digest endpoint (W2.9) use this
	// public key to verify chain integrity without trusting our infrastructure.
	// Served as PEM-encoded SPKI; cacheable forever (key rotation = redeploy
	// with new env var + chain version bump, separate procedure).
	http.HandleFunc("/.well-known/kernel-audit-signing-key.pem", func(w http.ResponseWriter, r *http.Request) {
		if built.Handler.AuditStore == nil || built.AuditSigner == nil {
			http.Error(w, "audit signer not configured", http.StatusServiceUnavailable)
			return
		}
		spki, err := built.AuditSigner.PublicPEM()
		if err != nil {
			slog.Error("public key encode failed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(spki)
	})

	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	// CORS_ORIGIN must match wherever the dashboard SPA is served from. The
	// default tracks vite.config.ts in apps/kernel-dashboard (server.port: 8081).
	// If you change the dashboard's port, change this default — or set
	// CORS_ORIGIN explicitly. A mismatch surfaces as "Failed to fetch" in the
	// browser even though curl against this proxy works fine.
	allowedOrigin := os.Getenv("CORS_ORIGIN")
	if allowedOrigin == "" {
		allowedOrigin = "http://localhost:8081"
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		// CRITICAL: every custom header the dashboard sends must appear here,
		// or the browser's CORS preflight rejects the request before it ever
		// reaches a handler. Symptoms: net::ERR_FAILED on every /api/* call +
		// "Request header field x-* is not allowed by Access-Control-Allow-
		// Headers in preflight response" in DevTools Console. When adding a
		// new X-* header to apiFetch (or any cross-origin fetch from :8081),
		// add it to this list in the same commit.
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Agent-ID, X-Agent-Key, X-Token-ID, X-Reasoning-Trace, X-Session-Intent, X-Workspace-Kind, X-Customer-ID")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.DefaultServeMux.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Addr:         ":" + *port,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Graceful shutdown
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		slog.Info("shutting down gracefully")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			slog.Error("shutdown error", "error", err)
		}
	}()

	slog.Info("server starting", "port", *port, "cors_origin", allowedOrigin)

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("server failed", "error", err)
		os.Exit(1)
	}
}

// spaHandler serves files from distPath, falling back to index.html when the
// requested file doesn't exist on disk. This is the standard single-page-app
// pattern needed for React Router to handle client-side routes like
// /dashboard/admin: the Go binary doesn't know about that route, so without
// the fallback it 404s. With the fallback, index.html ships and the React
// app router takes over.
//
// Behaviour:
//   - File exists on disk → serve it (assets, index.html, favicon, etc).
//   - File does not exist AND path has no extension → serve index.html
//     (client-side route — let React Router handle it).
//   - File does not exist AND path has an extension → 404 (broken asset
//     reference shouldn't silently get the SPA shell back).
func spaHandler(distPath string) http.Handler {
	indexPath := filepath.Join(distPath, "index.html")
	fs := http.FileServer(http.Dir(distPath))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Resolve the requested path relative to distPath.
		requested := filepath.Join(distPath, filepath.Clean(r.URL.Path))
		if _, err := os.Stat(requested); err == nil {
			// File exists — serve normally.
			fs.ServeHTTP(w, r)
			return
		} else if !os.IsNotExist(err) {
			// Real I/O error — log and 500.
			slog.Error("spaHandler: stat failed", "path", requested, "error", err)
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		// File doesn't exist. Distinguish "broken asset reference" from
		// "client-side route" by whether the path has an extension.
		if filepath.Ext(r.URL.Path) != "" {
			http.NotFound(w, r)
			return
		}
		// Client-side route — ship index.html and let React Router handle it.
		http.ServeFile(w, r, indexPath)
	})
}
