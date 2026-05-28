package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

type EventType string

const (
	EventLog EventType = "audit_log"
)

// subscriber is a single connected SSE client with optional server-side filtering.
type subscriber struct {
	ch          chan string
	chainFilter string // empty means no filter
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
		// Server-side filter: scoped chain_id subscriptions only see their own events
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

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	sub := &subscriber{
		ch:          make(chan string, 16),
		chainFilter: r.URL.Query().Get("chain_id"),
	}
	s.register(sub)
	defer s.unregister(sub)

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
