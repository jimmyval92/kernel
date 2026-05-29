package audit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/auth"
)

// recvWithin reads one message from ch or reports false after a short wait.
// Broadcast delivers synchronously into the buffered channel, so a tiny grace
// window is enough; we keep it non-flaky with a real (short) timeout.
func recvWithin(ch chan string, d time.Duration) (string, bool) {
	select {
	case m := <-ch:
		return m, true
	case <-time.After(d):
		return "", false
	}
}

// TestBroadcast_TenantIsolation is the core security guarantee: a subscriber
// only ever receives its own tenant's events.
func TestBroadcast_TenantIsolation(t *testing.T) {
	s := &SSEStreamer{clients: make(map[*subscriber]bool)}

	subA := &subscriber{ch: make(chan string, 8), customerID: "cust-a"}
	s.register(subA)

	// Event for customer B must NOT reach A.
	s.Broadcast(AuditEntry{CustomerID: "cust-b", ChainID: "chain-b", Event: EventActionExecuted})
	if msg, ok := recvWithin(subA.ch, 50*time.Millisecond); ok {
		t.Fatalf("CROSS-TENANT LEAK: A received B's event: %q", msg)
	}

	// Event for customer A must reach A.
	s.Broadcast(AuditEntry{CustomerID: "cust-a", ChainID: "chain-a", Event: EventActionExecuted})
	if _, ok := recvWithin(subA.ch, 50*time.Millisecond); !ok {
		t.Fatal("A did not receive its own event")
	}

	// A system event with no CustomerID reaches nobody.
	s.Broadcast(AuditEntry{CustomerID: "", ChainID: "chain-a", Event: EventTokenDenied})
	if msg, ok := recvWithin(subA.ch, 50*time.Millisecond); ok {
		t.Fatalf("untenanted system event leaked to A: %q", msg)
	}
}

// TestBroadcast_ChainFilterWithinTenant confirms ?chain_id narrows within the
// tenant but is not itself the boundary.
func TestBroadcast_ChainFilterWithinTenant(t *testing.T) {
	s := &SSEStreamer{clients: make(map[*subscriber]bool)}
	sub := &subscriber{ch: make(chan string, 8), customerID: "cust-a", chainFilter: "chain-1"}
	s.register(sub)

	// Same tenant, different chain → filtered out.
	s.Broadcast(AuditEntry{CustomerID: "cust-a", ChainID: "chain-2", Event: EventActionExecuted})
	if msg, ok := recvWithin(sub.ch, 50*time.Millisecond); ok {
		t.Fatalf("chain filter let through wrong chain: %q", msg)
	}

	// Same tenant, matching chain → delivered.
	s.Broadcast(AuditEntry{CustomerID: "cust-a", ChainID: "chain-1", Event: EventActionExecuted})
	if _, ok := recvWithin(sub.ch, 50*time.Millisecond); !ok {
		t.Fatal("matching chain was not delivered")
	}

	// Another tenant on the same chain id → still blocked by the tenant boundary.
	s.Broadcast(AuditEntry{CustomerID: "cust-b", ChainID: "chain-1", Event: EventActionExecuted})
	if msg, ok := recvWithin(sub.ch, 50*time.Millisecond); ok {
		t.Fatalf("CROSS-TENANT LEAK via shared chain id: %q", msg)
	}
}

// TestServeHTTP_RequiresValidToken covers the endpoint auth: no/invalid token
// → 401; valid token → 200 + event-stream headers.
func TestServeHTTP_RequiresValidToken(t *testing.T) {
	s := &SSEStreamer{clients: make(map[*subscriber]bool)}
	srv := httptest.NewServer(http.HandlerFunc(s.ServeHTTP))
	defer srv.Close()

	// No token → 401, fail closed.
	resp, err := http.Get(srv.URL + "/api/events")
	if err != nil {
		t.Fatalf("GET no-token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: status=%d, want 401", resp.StatusCode)
	}

	// Garbage token → 401.
	resp, err = http.Get(srv.URL + "/api/events?token=not-a-jwt")
	if err != nil {
		t.Fatalf("GET bad-token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: status=%d, want 401", resp.StatusCode)
	}

	// Valid token → 200 + event-stream. Cancel the request once headers arrive
	// so the streaming handler returns.
	jwt, err := auth.GenerateToken("cust-a", "a@example.com", "operator")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events?token="+jwt, nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET valid-token: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid token: status=%d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}
	if ao := resp.Header.Get("Access-Control-Allow-Origin"); ao == "*" || ao == "" {
		t.Errorf("Access-Control-Allow-Origin = %q, want a specific origin (not wildcard)", ao)
	}
	cancel() // end the stream
}
