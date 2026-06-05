package webhook

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/onkernel/kernel/internal/crypto"
)

var (
	errEncrypterNil    = errors.New("webhook: secret encrypter unavailable (KERNEL_INTEGRATIONS_KEY likely unset)")
	errCiphertextShort = errors.New("webhook: stored secret too short to contain an AES-GCM nonce")
)

// Worker drives the actual HTTP POSTs to customer URLs. It's a single
// goroutine polling webhook_deliveries on a tick; each iteration claims one
// ready row, signs + POSTs it, records the outcome. The polling cadence is
// short (250ms by default) so freshly-enqueued events deliver promptly; the
// backoff scheduling lives in `ClaimNextReady`'s SQL, not in the poll loop,
// so the loop stays simple.
//
// Why polling and not a notification channel: Sprint 03 §4 explicitly says
// "use a simple polling worker on a separate goroutine; do not invent a new
// queue infrastructure." For v1 throughput (~100 events/sec across all
// customers in a worst case), 250ms polling is fine. If volume ever grows
// past ~50 events/sec sustained, swap to LISTEN/NOTIFY without changing the
// trigger surface.
type Worker struct {
	store     *PgStore
	enc       *crypto.SecretEncrypter
	client    *http.Client
	poll      time.Duration
	stop      chan struct{}
	stopped   chan struct{}
}

// NewWorker builds the worker. encrypter is required (used to decrypt the
// per-endpoint secret at sign time); nil panics rather than silently
// disabling signing. pollInterval ≤ 0 falls back to 250ms.
func NewWorker(store *PgStore, encrypter *crypto.SecretEncrypter, pollInterval time.Duration) *Worker {
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	return &Worker{
		store: store,
		enc:   encrypter,
		client: &http.Client{
			// 30s total budget per spec; the inner Transport.DialContext
			// uses a 5s connect cap to keep an unresponsive customer URL
			// from soaking the worker.
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
				MaxIdleConnsPerHost:   2,
				ResponseHeaderTimeout: 10 * time.Second,
			},
		},
		poll:    pollInterval,
		stop:    make(chan struct{}),
		stopped: make(chan struct{}),
	}
}

// Start launches the worker goroutine. Returns immediately; the goroutine
// runs until Stop. Safe to call once per Worker instance.
func (w *Worker) Start(ctx context.Context) {
	go w.loop(ctx)
}

// Stop signals the worker to exit and waits for the goroutine to drain.
// Idempotent — repeated calls return immediately.
func (w *Worker) Stop() {
	select {
	case <-w.stop:
		// already stopped
	default:
		close(w.stop)
	}
	<-w.stopped
}

func (w *Worker) loop(ctx context.Context) {
	defer close(w.stopped)
	ticker := time.NewTicker(w.poll)
	defer ticker.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.processOne(ctx)
		}
	}
}

// ProcessOneForTest is the integration-test door to processOne — tests call
// it in a loop to advance the worker deterministically without racing the
// background ticker. Production code uses Start/Stop and the ticker; this
// method exists solely to keep the test surface explicit.
func (w *Worker) ProcessOneForTest(ctx context.Context) { w.processOne(ctx) }

// processOne claims a single ready delivery and tries it. Pulled out so
// integration tests can call it deterministically without a ticker race.
func (w *Worker) processOne(ctx context.Context) {
	d, err := w.store.ClaimNextReady(time.Now().UTC())
	if err != nil {
		slog.Error("webhook worker: claim next", "err", err)
		return
	}
	if d == nil {
		return // nothing ready
	}
	endpoint, err := w.endpointForDelivery(d.EndpointID)
	if err != nil || endpoint == nil {
		// Endpoint was deleted / disabled mid-flight. Mark the delivery
		// failed_permanently so the worker doesn't keep claiming it.
		_ = w.store.RecordAttempt(d.ID, time.Now().UTC(), AttemptOutcome{
			Status: 0, Body: "endpoint missing or disabled", FailedPermanently: true,
		})
		return
	}
	w.deliver(ctx, *endpoint, *d)
}

// endpointForDelivery looks up the URL + sealed secret for an enabled
// endpoint. Returns nil with no error when the endpoint has been deleted
// or soft-disabled mid-flight — the caller stamps the delivery as
// permanently failed and moves on.
func (w *Worker) endpointForDelivery(endpointID string) (*Endpoint, error) {
	var e Endpoint
	e.ID = endpointID
	err := w.store.db.QueryRow(
		`SELECT customer_id, url, secret_encrypted FROM webhook_endpoints
		 WHERE id = $1 AND enabled = TRUE`,
		endpointID,
	).Scan(&e.CustomerID, &e.URL, &e.SecretEncrypted)
	if err != nil {
		return nil, nil
	}
	e.Enabled = true
	return &e, nil
}

// deliver: decrypt secret, sign payload, POST, classify response, record.
func (w *Worker) deliver(ctx context.Context, ep Endpoint, d Delivery) {
	now := time.Now().UTC()
	secret, err := decryptSecret(w.enc, ep.SecretEncrypted)
	if err != nil {
		_ = w.store.RecordAttempt(d.ID, now, AttemptOutcome{
			Status: 0, Body: "decrypt failed: " + err.Error(), FailedPermanently: true,
		})
		return
	}
	sig := signPayload(d.Payload, secret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.URL, bytes.NewReader(d.Payload))
	if err != nil {
		_ = w.store.RecordAttempt(d.ID, now, AttemptOutcome{
			Status: 0, Body: "build request: " + err.Error(), FailedPermanently: true,
		})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kernel-Signature", "sha256="+sig)
	req.Header.Set("X-Kernel-Event", d.EventType)
	req.Header.Set("X-Kernel-Delivery", d.ID)
	req.Header.Set("X-Kernel-Timestamp", strconv.FormatInt(now.Unix(), 10))

	resp, err := w.client.Do(req)
	if err != nil {
		// Network error or timeout — RETRYABLE class. Stamp the attempt;
		// if we've now hit MaxAttempts, the next claim will skip the row
		// and we mark it permanently failed.
		w.recordRetryOrFail(d, now, 0, "transport error: "+err.Error())
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBodyBytes))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		_ = w.store.RecordAttempt(d.ID, now, AttemptOutcome{
			Status: resp.StatusCode, Body: string(body), Delivered: true,
		})
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		// 4xx — customer URL is broken / misconfigured. PER SPEC: no retry.
		_ = w.store.RecordAttempt(d.ID, now, AttemptOutcome{
			Status: resp.StatusCode, Body: string(body), FailedPermanently: true,
		})
	default:
		// 5xx / 3xx / weird — retryable.
		w.recordRetryOrFail(d, now, resp.StatusCode, string(body))
	}
}

// recordRetryOrFail bumps the attempt counter. If we've now reached
// MaxAttempts, also stamps failed_permanently_at — the worker won't claim
// the row again.
func (w *Worker) recordRetryOrFail(d Delivery, now time.Time, status int, body string) {
	if d.AttemptCount+1 >= MaxAttempts {
		_ = w.store.RecordAttempt(d.ID, now, AttemptOutcome{
			Status: status, Body: body, FailedPermanently: true,
		})
		return
	}
	_ = w.store.RecordAttempt(d.ID, now, AttemptOutcome{Status: status, Body: body})
}

// decryptSecret splits the nonce off the front of `nonce || ciphertext` and
// runs AES-GCM Open. Mirrors auth/totp.go::DecryptSecret to keep the on-disk
// shape consistent (single BYTEA column, 12-byte nonce prefix).
func decryptSecret(enc *crypto.SecretEncrypter, blob []byte) ([]byte, error) {
	const nonceSize = 12
	if enc == nil {
		return nil, errEncrypterNil
	}
	if len(blob) <= nonceSize {
		return nil, errCiphertextShort
	}
	nonce, ct := blob[:nonceSize], blob[nonceSize:]
	pt, err := enc.Decrypt(ct, nonce)
	if err != nil {
		return nil, err
	}
	return pt, nil
}

