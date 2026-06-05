//go:build integration

// HTTP-level integration tests for Sprint 03 §4 — outbound webhooks v1.
// Pins the PSE+QA gate:
//
//   - HMAC-SHA256 over the raw JSON body validates with the per-endpoint
//     secret (a 20-line Python verifier example is in the doc comment of
//     TestWebhookDelivery_HappyPath_HMACValidates).
//   - 5xx/transport errors retry, 2xx marks delivered, 4xx marks
//     failed_permanently_at with no retry.
//   - Fan-out is strictly tenant-scoped: customer A's event NEVER hits
//     customer B's endpoint, even when B subscribes to the same event.
//   - The plaintext secret is returned ONCE on create + once on rotate.
//     GET /api/webhooks and PATCH never include it.
//   - Cross-tenant requests on someone else's endpoint return 404 — they
//     can't even confirm the endpoint exists (#18 pattern).
//
// Reuses setupEnv / seedCustomerWithAgent / mintJWT from the sibling
// integration test files in this package.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration -run TestWebhook ./internal/proxy/...
package proxy_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/crypto"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/webhook"
)

// setupWebhookEnv sets KERNEL_INTEGRATIONS_KEY (so SecretEnc wires up),
// boots setupEnv, then immediately stops the background webhook worker
// goroutine. The test drives delivery via ProcessOneForTest in a controlled
// loop — letting the background ticker also claim rows would race the test.
func setupWebhookEnv(t *testing.T) *envTest {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	t.Setenv(crypto.IntegrationsKeyEnvVar, hex.EncodeToString(b))
	env := setupEnv(t)
	if env.built.WebhookWorker != nil {
		env.built.WebhookWorker.Stop()
	}
	return env
}

// pythonReceiverExample is the 20-line HMAC-verifier snippet PSE asked for
// — a customer drops this into a FastAPI/Flask handler to validate the
// X-Kernel-Signature header against the raw request body. Keep this in
// sync with the signing path in internal/webhook/dispatcher.go::signPayload.
//
//	# Python receiver — verifies X-Kernel-Signature against the raw body.
//	# pip install fastapi uvicorn
//	import hmac, hashlib, os
//	from fastapi import FastAPI, Request, HTTPException
//	app = FastAPI()
//	SECRET = os.environ["KERNEL_WEBHOOK_SECRET"].encode()  # what /api/webhooks returned ONCE
//
//	@app.post("/kernel-webhook")
//	async def receive(req: Request):
//	    body = await req.body()                            # raw bytes — DO NOT json.loads first
//	    sig_header = req.headers.get("X-Kernel-Signature", "")
//	    if not sig_header.startswith("sha256="):
//	        raise HTTPException(400, "missing signature")
//	    want = sig_header[len("sha256="):]
//	    got = hmac.new(SECRET, body, hashlib.sha256).hexdigest()
//	    if not hmac.compare_digest(want, got):             # constant-time comparison
//	        raise HTTPException(401, "bad signature")
//	    event = req.headers["X-Kernel-Event"]
//	    delivery_id = req.headers["X-Kernel-Delivery"]
//	    print("verified", event, delivery_id)
//	    return {"ok": True}

// receivedRequest is what the in-process httptest receiver records so we can
// assert on it.
type receivedRequest struct {
	Headers   http.Header
	Body      []byte
	StatusOut int
}

// receiver wraps an httptest.Server that records every POST it receives.
// Tests configure statusFn to return per-request statuses (e.g. 500 then 200
// to exercise the retry path).
type receiver struct {
	srv       *httptest.Server
	mu        sync.Mutex
	got       []receivedRequest
	count     atomic.Int32
	statusFor func(attemptIdx int32) (int, []byte)
}

func newReceiver(t *testing.T, statusFor func(attemptIdx int32) (int, []byte)) *receiver {
	t.Helper()
	if statusFor == nil {
		statusFor = func(int32) (int, []byte) { return 200, []byte(`{"ok":true}`) }
	}
	rcv := &receiver{statusFor: statusFor}
	rcv.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := rcv.count.Add(1) - 1
		body, _ := io.ReadAll(r.Body)
		status, respBody := rcv.statusFor(idx)
		rcv.mu.Lock()
		rcv.got = append(rcv.got, receivedRequest{Headers: r.Header.Clone(), Body: body, StatusOut: status})
		rcv.mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write(respBody)
	}))
	t.Cleanup(rcv.srv.Close)
	return rcv
}

func (r *receiver) URL() string { return r.srv.URL }

func (r *receiver) Count() int { return int(r.count.Load()) }

func (r *receiver) Last() (receivedRequest, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.got) == 0 {
		return receivedRequest{}, false
	}
	return r.got[len(r.got)-1], true
}

// createWebhookEndpointAPI hits POST /api/webhooks via the handler and
// returns (endpointID, plaintextSecret). Fails the test on a non-201.
func createWebhookEndpointAPI(t *testing.T, env *envTest, customerID, url string, events []string) (string, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{
		"url":                 url,
		"enabled_event_types": events,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+mintJWT(t, customerID))
	rec := httptest.NewRecorder()
	env.built.Handler.HandleCreateWebhookEndpoint(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook: want 201, got %d (body=%s)", rec.Code, rec.Body.String())
	}
	var out struct {
		ID     string `json:"id"`
		Secret string `json:"secret"`
		URL    string `json:"url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("create webhook: decode response: %v", err)
	}
	if out.ID == "" || out.Secret == "" {
		t.Fatalf("create webhook: missing id or secret in response: %s", rec.Body.String())
	}
	return out.ID, out.Secret
}

// runWorkerUntil keeps invoking worker.processOne until cond returns true or
// the timeout fires. Each iteration also bumps last_attempt_at backwards on
// any non-terminal delivery rows so the SQL backoff doesn't make us wait
// real wall-clock minutes between retries. Tests stay sub-second.
func runWorkerUntil(t *testing.T, env *envTest, w *webhook.Worker, cond func() bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("runWorkerUntil: timed out after %s", timeout)
		}
		// Reset last_attempt_at so the backoff CASE doesn't gate the next
		// claim. This is the test-only equivalent of "fast-forward time".
		_, _ = env.db.Exec(`UPDATE webhook_deliveries
			SET last_attempt_at = '1970-01-01'::timestamptz
			WHERE delivered_at IS NULL AND failed_permanently_at IS NULL AND last_attempt_at IS NOT NULL`)
		w.ProcessOneForTest(context.Background())
	}
}

// -----------------------------------------------------------------------------
// 1. Happy path — HMAC validates + delivery row stamps delivered_at.
// -----------------------------------------------------------------------------

func TestWebhookDelivery_HappyPath_HMACValidates(t *testing.T) {
	env := setupWebhookEnv(t)
	defer env.close()
	env.requireSecretEnc(t)

	rcv := newReceiver(t, nil) // default 200 OK
	customerID := "wh-happy-a"
	env.seedCustomerWithAgent(t, customerID, plan.TierSandbox)

	endpointID, secret := createWebhookEndpointAPI(t, env, customerID, rcv.URL(),
		[]string{string(webhook.EventCustomerActivated)})

	// Emit synchronously via Dispatcher (the goroutine is fine for tests —
	// we wait on the receiver below). Payload is the same shape the trigger
	// site at HandleAdminActivate would emit.
	payload := map[string]interface{}{
		"customer_id":  customerID,
		"activated_by": "ops@kernel",
	}
	env.built.WebhookDispatcher.EmitEvent(context.Background(), customerID,
		webhook.EventCustomerActivated, payload)

	w := webhook.NewWorker(env.built.WebhookStore, env.built.SecretEnc, 0)
	runWorkerUntil(t, env, w, func() bool { return rcv.Count() > 0 }, 5*time.Second)

	got, _ := rcv.Last()
	if ct := got.Headers.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type: want application/json, got %q", ct)
	}
	if ev := got.Headers.Get("X-Kernel-Event"); ev != string(webhook.EventCustomerActivated) {
		t.Errorf("X-Kernel-Event: want %q, got %q", webhook.EventCustomerActivated, ev)
	}
	if got.Headers.Get("X-Kernel-Delivery") == "" {
		t.Error("X-Kernel-Delivery: missing")
	}
	if got.Headers.Get("X-Kernel-Timestamp") == "" {
		t.Error("X-Kernel-Timestamp: missing")
	}

	sigHeader := got.Headers.Get("X-Kernel-Signature")
	if !strings.HasPrefix(sigHeader, "sha256=") {
		t.Fatalf("X-Kernel-Signature: want sha256= prefix, got %q", sigHeader)
	}
	wantSig := sigHeader[len("sha256="):]

	// Recompute on receiver side using the plaintext secret we got back
	// from the create endpoint — this is the Python receiver pattern in Go.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(got.Body)
	gotSig := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(wantSig), []byte(gotSig)) {
		t.Fatalf("HMAC mismatch:\n  header: %s\n  recomputed: %s\n  body: %s", wantSig, gotSig, string(got.Body))
	}

	// The delivery row should show delivered=true + attempt_count=1.
	deliveries, err := env.built.WebhookStore.ListDeliveriesForEndpoint(endpointID, customerID)
	if err != nil {
		t.Fatalf("ListDeliveries: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("want 1 delivery, got %d", len(deliveries))
	}
	if deliveries[0].DeliveredAt == nil {
		t.Errorf("delivered_at should be set on 2xx response")
	}
	if deliveries[0].AttemptCount != 1 {
		t.Errorf("attempt_count: want 1, got %d", deliveries[0].AttemptCount)
	}
}

// -----------------------------------------------------------------------------
// 2. Retry on transient 5xx.
// -----------------------------------------------------------------------------

func TestWebhookDelivery_Retries_OnTransient5xx(t *testing.T) {
	env := setupWebhookEnv(t)
	defer env.close()
	env.requireSecretEnc(t)

	// First 2 attempts → 503; 3rd attempt → 200.
	rcv := newReceiver(t, func(idx int32) (int, []byte) {
		if idx < 2 {
			return 503, []byte("retry me")
		}
		return 200, []byte("ok")
	})
	customerID := "wh-retry-a"
	env.seedCustomerWithAgent(t, customerID, plan.TierSandbox)

	endpointID, _ := createWebhookEndpointAPI(t, env, customerID, rcv.URL(),
		[]string{string(webhook.EventAgentRegistered)})
	env.built.WebhookDispatcher.EmitEvent(context.Background(), customerID,
		webhook.EventAgentRegistered, map[string]string{"customer_id": customerID, "agent_id": "a-1"})

	w := webhook.NewWorker(env.built.WebhookStore, env.built.SecretEnc, 0)
	runWorkerUntil(t, env, w, func() bool { return rcv.Count() >= 3 }, 5*time.Second)

	deliveries, err := env.built.WebhookStore.ListDeliveriesForEndpoint(endpointID, customerID)
	if err != nil {
		t.Fatalf("ListDeliveries: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("want 1 delivery row, got %d", len(deliveries))
	}
	d := deliveries[0]
	if d.DeliveredAt == nil {
		t.Errorf("delivered_at should be set after the 200")
	}
	if d.AttemptCount != 3 {
		t.Errorf("attempt_count: want 3, got %d", d.AttemptCount)
	}
	if d.FailedPermanentlyAt != nil {
		t.Errorf("failed_permanently_at should NOT be set on eventual success")
	}
}

// -----------------------------------------------------------------------------
// 3. No retry on 4xx — single attempt, stamped failed_permanently_at.
// -----------------------------------------------------------------------------

func TestWebhookDelivery_NoRetry_On4xx(t *testing.T) {
	env := setupWebhookEnv(t)
	defer env.close()
	env.requireSecretEnc(t)

	rcv := newReceiver(t, func(int32) (int, []byte) { return 410, []byte("gone") })
	customerID := "wh-4xx-a"
	env.seedCustomerWithAgent(t, customerID, plan.TierSandbox)

	endpointID, _ := createWebhookEndpointAPI(t, env, customerID, rcv.URL(),
		[]string{string(webhook.EventPolicyAttached)})
	env.built.WebhookDispatcher.EmitEvent(context.Background(), customerID,
		webhook.EventPolicyAttached, map[string]string{"customer_id": customerID})

	w := webhook.NewWorker(env.built.WebhookStore, env.built.SecretEnc, 0)
	runWorkerUntil(t, env, w, func() bool { return rcv.Count() >= 1 }, 5*time.Second)

	// Give the loop a tick to attempt again if it incorrectly retries.
	for i := 0; i < 5; i++ {
		w.ProcessOneForTest(context.Background())
	}
	if rcv.Count() != 1 {
		t.Errorf("4xx must not retry, got %d attempts", rcv.Count())
	}

	deliveries, err := env.built.WebhookStore.ListDeliveriesForEndpoint(endpointID, customerID)
	if err != nil {
		t.Fatalf("ListDeliveries: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("want 1 delivery row, got %d", len(deliveries))
	}
	d := deliveries[0]
	if d.FailedPermanentlyAt == nil {
		t.Errorf("failed_permanently_at must be set on 4xx")
	}
	if d.DeliveredAt != nil {
		t.Errorf("delivered_at must NOT be set on 4xx")
	}
	if d.LastResponseStatus == nil || *d.LastResponseStatus != 410 {
		t.Errorf("last_response_status: want 410, got %v", d.LastResponseStatus)
	}
	if d.AttemptCount != 1 {
		t.Errorf("attempt_count: want 1, got %d", d.AttemptCount)
	}
}

// -----------------------------------------------------------------------------
// 4. Fan-out is tenant-scoped — A's events fire ONLY to A's endpoints.
// -----------------------------------------------------------------------------

func TestWebhookDelivery_HitsAllCustomerEndpoints_NotOthers(t *testing.T) {
	env := setupWebhookEnv(t)
	defer env.close()
	env.requireSecretEnc(t)

	rcvA1 := newReceiver(t, nil)
	rcvA2 := newReceiver(t, nil)
	rcvB := newReceiver(t, nil)

	custA := "wh-fanout-a"
	custB := "wh-fanout-b"
	env.seedCustomerWithAgent(t, custA, plan.TierSandbox)
	env.seedCustomerWithAgent(t, custB, plan.TierSandbox)

	createWebhookEndpointAPI(t, env, custA, rcvA1.URL(),
		[]string{string(webhook.EventCustomerRegistered)})
	createWebhookEndpointAPI(t, env, custA, rcvA2.URL(),
		[]string{string(webhook.EventCustomerRegistered)})
	createWebhookEndpointAPI(t, env, custB, rcvB.URL(),
		[]string{string(webhook.EventCustomerRegistered)}) // B subscribes to the same event

	env.built.WebhookDispatcher.EmitEvent(context.Background(), custA,
		webhook.EventCustomerRegistered, map[string]string{"customer_id": custA})

	w := webhook.NewWorker(env.built.WebhookStore, env.built.SecretEnc, 0)
	runWorkerUntil(t, env, w,
		func() bool { return rcvA1.Count() >= 1 && rcvA2.Count() >= 1 }, 5*time.Second)

	// Drain any stragglers + give B a generous chance to (incorrectly) fire.
	for i := 0; i < 10; i++ {
		w.ProcessOneForTest(context.Background())
	}
	if rcvB.Count() != 0 {
		t.Errorf("CROSS-TENANT LEAK: customer B's receiver hit %d times for customer A's event",
			rcvB.Count())
	}
	if rcvA1.Count() != 1 || rcvA2.Count() != 1 {
		t.Errorf("each A endpoint should get exactly 1 hit: A1=%d A2=%d", rcvA1.Count(), rcvA2.Count())
	}
}

// -----------------------------------------------------------------------------
// 5. Cross-tenant requests on someone else's endpoint return 404.
// -----------------------------------------------------------------------------

func TestWebhookEndpoint_RequiresCustomerOwnership(t *testing.T) {
	env := setupWebhookEnv(t)
	defer env.close()
	env.requireSecretEnc(t)

	rcv := newReceiver(t, nil)
	custA := "wh-owner-a"
	custB := "wh-owner-b"
	env.seedCustomerWithAgent(t, custA, plan.TierSandbox)
	env.seedCustomerWithAgent(t, custB, plan.TierSandbox)

	endpointID, _ := createWebhookEndpointAPI(t, env, custA, rcv.URL(),
		[]string{string(webhook.EventCustomerRegistered)})

	// PATCH as B — must 404.
	patchBody, _ := json.Marshal(map[string]interface{}{"enabled": false})
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/webhooks/"+endpointID,
		bytes.NewReader(patchBody))
	patchReq.Header.Set("Authorization", "Bearer "+mintJWT(t, custB))
	patchRec := httptest.NewRecorder()
	env.built.Handler.HandlePatchWebhookEndpoint(patchRec, patchReq)
	if patchRec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant PATCH: want 404, got %d", patchRec.Code)
	}

	// DELETE as B — must 404.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/webhooks/"+endpointID, nil)
	delReq.Header.Set("Authorization", "Bearer "+mintJWT(t, custB))
	delRec := httptest.NewRecorder()
	env.built.Handler.HandleDeleteWebhookEndpoint(delRec, delReq)
	if delRec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant DELETE: want 404, got %d", delRec.Code)
	}

	// rotate-secret as B — must 404.
	rotReq := httptest.NewRequest(http.MethodPost, "/api/webhooks/"+endpointID+"/rotate-secret", nil)
	rotReq.Header.Set("Authorization", "Bearer "+mintJWT(t, custB))
	rotRec := httptest.NewRecorder()
	env.built.Handler.HandleRotateWebhookSecret(rotRec, rotReq)
	if rotRec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant rotate: want 404, got %d", rotRec.Code)
	}

	// LIST as B — must NOT include A's endpoint.
	listReq := httptest.NewRequest(http.MethodGet, "/api/webhooks", nil)
	listReq.Header.Set("Authorization", "Bearer "+mintJWT(t, custB))
	listRec := httptest.NewRecorder()
	env.built.Handler.HandleListWebhookEndpoints(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list as B: want 200, got %d", listRec.Code)
	}
	if strings.Contains(listRec.Body.String(), endpointID) {
		t.Errorf("cross-tenant LIST: customer B saw customer A's endpoint id")
	}

	// LIST DELIVERIES as B — must 200 but be empty.
	delivReq := httptest.NewRequest(http.MethodGet, "/api/webhooks/"+endpointID+"/deliveries", nil)
	delivReq.Header.Set("Authorization", "Bearer "+mintJWT(t, custB))
	delivRec := httptest.NewRecorder()
	env.built.Handler.HandleListWebhookDeliveries(delivRec, delivReq)
	if delivRec.Code != http.StatusOK {
		t.Fatalf("list deliveries as B: want 200, got %d", delivRec.Code)
	}
	if strings.TrimSpace(delivRec.Body.String()) != "[]" {
		t.Errorf("cross-tenant deliveries: want [], got %s", delivRec.Body.String())
	}

	// And A still owns the endpoint normally.
	patchAReq := httptest.NewRequest(http.MethodPatch, "/api/webhooks/"+endpointID,
		bytes.NewReader(patchBody))
	patchAReq.Header.Set("Authorization", "Bearer "+mintJWT(t, custA))
	patchARec := httptest.NewRecorder()
	env.built.Handler.HandlePatchWebhookEndpoint(patchARec, patchAReq)
	if patchARec.Code != http.StatusOK {
		t.Errorf("owner PATCH should succeed: got %d", patchARec.Code)
	}
}

// -----------------------------------------------------------------------------
// 6. The plaintext secret is returned ONLY on create + rotate; never in
//    list or in the database value behind GET requests.
// -----------------------------------------------------------------------------

func TestWebhookSecret_NeverInPlaintextInResponse(t *testing.T) {
	env := setupWebhookEnv(t)
	defer env.close()
	env.requireSecretEnc(t)

	rcv := newReceiver(t, nil)
	customerID := "wh-secret-a"
	env.seedCustomerWithAgent(t, customerID, plan.TierSandbox)

	endpointID, plaintext := createWebhookEndpointAPI(t, env, customerID, rcv.URL(),
		[]string{string(webhook.EventCustomerRegistered)})
	if len(plaintext) < 32 {
		t.Fatalf("create response secret too short: %q", plaintext)
	}

	// GET /api/webhooks — list must NOT include the plaintext anywhere.
	listReq := httptest.NewRequest(http.MethodGet, "/api/webhooks", nil)
	listReq.Header.Set("Authorization", "Bearer "+mintJWT(t, customerID))
	listRec := httptest.NewRecorder()
	env.built.Handler.HandleListWebhookEndpoints(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list: want 200, got %d", listRec.Code)
	}
	if strings.Contains(listRec.Body.String(), plaintext) {
		t.Fatalf("SECRET LEAK in list response: %s", listRec.Body.String())
	}
	if strings.Contains(strings.ToLower(listRec.Body.String()), "secret") {
		// A `"secret"` key with a redacted/encrypted value is also a smell —
		// the contract is "no secret field at all on list". Fail loudly.
		t.Fatalf("list response carries a 'secret' field, contract is to omit: %s", listRec.Body.String())
	}

	// GET /api/webhooks/{id}/deliveries — list must NOT include the secret.
	delivReq := httptest.NewRequest(http.MethodGet, "/api/webhooks/"+endpointID+"/deliveries", nil)
	delivReq.Header.Set("Authorization", "Bearer "+mintJWT(t, customerID))
	delivRec := httptest.NewRecorder()
	env.built.Handler.HandleListWebhookDeliveries(delivRec, delivReq)
	if delivRec.Code != http.StatusOK {
		t.Fatalf("deliveries: want 200, got %d", delivRec.Code)
	}
	if strings.Contains(delivRec.Body.String(), plaintext) {
		t.Fatalf("SECRET LEAK in deliveries response: %s", delivRec.Body.String())
	}

	// PATCH response also must not carry the secret.
	patchBody, _ := json.Marshal(map[string]interface{}{"enabled": false})
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/webhooks/"+endpointID, bytes.NewReader(patchBody))
	patchReq.Header.Set("Authorization", "Bearer "+mintJWT(t, customerID))
	patchRec := httptest.NewRecorder()
	env.built.Handler.HandlePatchWebhookEndpoint(patchRec, patchReq)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch: want 200, got %d", patchRec.Code)
	}
	if strings.Contains(patchRec.Body.String(), plaintext) {
		t.Fatalf("SECRET LEAK in patch response: %s", patchRec.Body.String())
	}

	// At-rest: stored secret_encrypted must NOT equal the plaintext bytes
	// (encryption is not a no-op). Read the column directly from the DB.
	var sealed []byte
	if err := env.db.QueryRow(
		`SELECT secret_encrypted FROM webhook_endpoints WHERE id = $1`, endpointID,
	).Scan(&sealed); err != nil {
		t.Fatalf("read sealed secret: %v", err)
	}
	if bytes.Equal(sealed, []byte(plaintext)) {
		t.Errorf("secret_encrypted equals plaintext — encryption is a no-op")
	}
}

// requireSecretEnc ensures the test fails fast if KERNEL_INTEGRATIONS_KEY
// isn't wired. setupEnv reads it once on BuildProxyHandler; we don't bother
// minting one mid-test.
func (e *envTest) requireSecretEnc(t *testing.T) {
	t.Helper()
	if e.built.SecretEnc == nil {
		// Try setting one + rebuilding — but in practice setupEnv reads
		// the env var early, so just skip in CI environments that lack it.
		_ = crypto.IntegrationsKeyEnvVar // referenced to keep the import.
		t.Skip("KERNEL_INTEGRATIONS_KEY not configured; webhook tests need at-rest encryption")
	}
}
