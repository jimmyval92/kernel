package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/onkernel/kernel/internal/auth"
)

type EventType string

const (
	EventLog EventType = "audit_log"
)

// subscriber is a single connected SSE client.
type subscriber struct {
	ch chan string
	// customerID is the tenant boundary, set from the validated JWT claims at
	// connect time. A subscriber ONLY ever receives its own tenant's events —
	// this is the security guarantee (see Broadcast).
	customerID string
	// chainFilter is an IN-TENANT UX narrowing from ?chain_id; empty = all of
	// the tenant's events. It is NOT a security boundary on its own.
	chainFilter string
}

type SSEStreamer struct {
	mu      sync.Mutex
	clients map[*subscriber]bool
}

var GlobalStreamer = &SSEStreamer{
	clients: make(map[*subscriber]bool),
}

func (s *SSEStreamer) register(sub *subscriber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[sub] = true
}

func (s *SSEStreamer) unregister(sub *subscriber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.clients, sub)
}

func (s *SSEStreamer) Broadcast(entry AuditEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, _ := json.Marshal(entry)
	msg := fmt.Sprintf("data: %s\n\n", string(data))

	for sub := range s.clients {
		// SECURITY BOUNDARY: a subscriber only ever sees events for its own
		// tenant. entry.CustomerID is the chain partition key and is populated
		// on every tenant-scoped audit event; an empty CustomerID is a
		// system/pre-auth event that belongs to no tenant and is never streamed.
		if entry.CustomerID == "" || entry.CustomerID != sub.customerID {
			continue
		}
		// In-tenant UX narrowing: a ?chain_id subscription only sees that chain.
		if sub.chainFilter != "" && entry.ChainID != sub.chainFilter {
			continue
		}
		select {
		case sub.ch <- msg:
		default:
			// Client blocked, skip to avoid slowing down the proxy
		}
	}
}

func (s *SSEStreamer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported", http.StatusInternalServerError)
		return
	}

	// Authenticate BEFORE streaming. EventSource (the browser API the dashboard
	// uses) cannot set an Authorization header, so the JWT arrives as a query
	// param: /api/events?token=<jwt>. Validate with the SAME function
	// AuthMiddleware uses; fail closed (401) on missing/invalid. The customer
	// id from the validated claims is the tenant boundary enforced in Broadcast.
	claims, err := auth.ValidateToken(r.URL.Query().Get("token"))
	if err != nil {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	// Match the CORS origin policy used in cmd/proxy/main.go — no "*" wildcard
	// on an authenticated, tenant-scoped stream.
	allowedOrigin := os.Getenv("CORS_ORIGIN")
	if allowedOrigin == "" {
		allowedOrigin = "http://localhost:8081"
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)

	sub := &subscriber{
		ch:          make(chan string, 16),
		customerID:  claims.CustomerID,
		chainFilter: r.URL.Query().Get("chain_id"),
	}
	s.register(sub)
	defer s.unregister(sub)

	// Flush the 200 + headers immediately so the client's EventSource fires
	// `onopen` right away (and doesn't wait up to one keep-alive interval for
	// the first byte).
	flusher.Flush()

	// Keep-alive ticker
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case msg := <-sub.ch:
			fmt.Fprint(w, msg)
			flusher.Flush()
		case <-ticker.C:
			fmt.Fprint(w, ": keep-alive\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}
