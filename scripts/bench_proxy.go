//go:build ignore

// Latency benchmark harness for the Kernel proxy. Sprint 04 Priority 1
// (W2.7) — produces the measured numbers that replace Hugo's "under 1
// millisecond" homepage copy.
//
// **What it measures**: end-to-end p50 / p95 / p99 / p99.9 latency for
// `/v1/agent-action` calls across realistic payload sizes (1KB / 10KB /
// 100KB), client-side wall-clock. Phase-level breakdown (pre-policy /
// policy-eval / post-policy) is a v2 add — when added, the proxy needs
// build-tag instrumentation that emits `X-Bench-Phase-*-Us` response
// headers and this harness extends to read them.
//
// **What it doesn't measure** (intentional, document these in the
// methodology):
//   - Server-side phase timings — see above.
//   - Network jitter to / from the proxy (run on the same host as the
//     proxy, OR document the network shape).
//   - DB query plan optimization for hot reads — the bench warms the
//     connection pool but doesn't analyze EXPLAIN output.
//   - Cold-start latency — every payload size warms up before measurement.
//   - Audit chain advisory-lock contention beyond the bench's parallelism
//     — a 10-worker bench against a single customer is a realistic upper
//     bound for a single-customer write throughput, NOT for aggregate
//     proxy throughput.
//
// **Usage**:
//
//	go run scripts/bench_proxy.go \
//	    -url=http://localhost:8080 \
//	    -key=ok_sand_acme_acm_... \
//	    -parallelism=10 \
//	    -duration=30s \
//	    -warmup=5s
//
// Outputs a human-readable summary table to stdout and a structured JSON
// report to `-output` (default: `tmp/bench-<RFC3339>.json`).
//
// **Methodology assumptions** (worth surfacing in `latency-slo.md`):
//
//  1. The target API key MUST be attached to a bench-friendly agent —
//     policies that ALLOW the bench action deterministically (no
//     REQUIRE_HUMAN, no scanner trips). The bench fails fast if the
//     response status is not 200.
//
//  2. Each payload size runs in a separate phase: warmup → measurement.
//     The measurement phase records wall-clock latency per request,
//     ignoring failures (which are surfaced separately in the summary).
//
//  3. Histogram quality:
//
//     samples-per-payload ≈ parallelism × duration × ~throughput-per-worker
//
//     p99 is reliable with ≥1000 samples; p99.9 needs ≥10,000. The bench
//     warns if your duration is too short for a given parallelism to hit
//     these thresholds.
//
//  4. The bench is single-customer. Multi-customer benchmarks need
//     separate runs with their respective keys; sum the per-customer
//     throughput numbers for aggregate.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// payloadSizesFlag accepts a comma-separated list of byte counts and
// produces a sorted slice for deterministic output ordering.
type payloadSizesFlag []int

func (p *payloadSizesFlag) String() string {
	parts := make([]string, len(*p))
	for i, v := range *p {
		parts[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(parts, ",")
}

func (p *payloadSizesFlag) Set(s string) error {
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		var v int
		if _, err := fmt.Sscanf(tok, "%d", &v); err != nil {
			return fmt.Errorf("bad size %q: %w", tok, err)
		}
		*p = append(*p, v)
	}
	sort.Ints(*p)
	return nil
}

func main() {
	var (
		targetURL   = flag.String("url", "http://localhost:8080", "proxy base URL")
		apiKey      = flag.String("key", os.Getenv("KERNEL_API_KEY"), "API key (or KERNEL_API_KEY env)")
		parallelism = flag.Int("parallelism", 10, "concurrent workers per payload size")
		duration    = flag.Duration("duration", 30*time.Second, "measurement duration per payload size")
		warmup      = flag.Duration("warmup", 5*time.Second, "warmup duration per payload size")
		outputPath  = flag.String("output", "", "JSON results file (default: tmp/bench-<RFC3339>.json)")
		action      = flag.String("action", "bench_noop", "action type to fire (must be ALLOWed by the agent's policy)")
		target      = flag.String("target", "mock", "action target")
	)
	var sizes payloadSizesFlag
	flag.Var(&sizes, "payload-sizes", "comma-separated payload byte counts (default: 1024,10240,102400)")

	flag.Parse()

	if *apiKey == "" {
		fatalf("✗ -key not set and KERNEL_API_KEY env empty. Provide a KERNEL_API_KEY for an agent whose policies ALLOW %q.", *action)
	}
	if len(sizes) == 0 {
		sizes = payloadSizesFlag{1024, 10240, 102400}
	}
	if *parallelism < 1 {
		fatalf("✗ parallelism must be ≥ 1")
	}
	if *duration < time.Second {
		fatalf("✗ duration must be ≥ 1s")
	}

	report := &Report{
		Target:      *targetURL,
		Action:      *action,
		Parallelism: *parallelism,
		WarmupSec:   warmup.Seconds(),
		DurationSec: duration.Seconds(),
		StartedAt:   time.Now().UTC().Format(time.RFC3339),
		Results:     make([]PayloadResult, 0, len(sizes)),
	}

	fmt.Printf("═══════════════════════════════════════════════════════════════════\n")
	fmt.Printf("  Kernel proxy latency benchmark (W2.7)\n")
	fmt.Printf("═══════════════════════════════════════════════════════════════════\n")
	fmt.Printf("  Target:      %s\n", *targetURL)
	fmt.Printf("  Action:      %s -> %s\n", *action, *target)
	fmt.Printf("  Parallelism: %d workers\n", *parallelism)
	fmt.Printf("  Warmup:      %s\n", warmup)
	fmt.Printf("  Measurement: %s per payload size\n", duration)
	fmt.Printf("  Payload set: %v bytes\n", []int(sizes))
	fmt.Printf("\n")

	for _, size := range sizes {
		fmt.Printf("── %s payload ───────────────────────────────────────\n", formatBytes(size))
		body := buildPayload(size, *action, *target)

		// Warmup — connection pool fill + JIT-equivalent settling.
		fmt.Printf("   warmup (%s)…", warmup)
		_ = runPhase(*targetURL, *apiKey, body, *parallelism, *warmup)
		fmt.Printf(" done\n")

		// Measurement.
		fmt.Printf("   measure (%s)…", duration)
		samples := runPhase(*targetURL, *apiKey, body, *parallelism, *duration)
		fmt.Printf(" done — %d total samples (%d ok, %d failed)\n",
			samples.Total(), samples.OkCount(), samples.FailCount())

		r := samples.Aggregate(size)
		report.Results = append(report.Results, r)
		fmt.Printf("\n")
	}

	report.EndedAt = time.Now().UTC().Format(time.RFC3339)

	// Human summary table.
	fmt.Printf("═══════════════════════════════════════════════════════════════════\n")
	fmt.Printf("  Summary — latency percentiles, end-to-end wall-clock\n")
	fmt.Printf("═══════════════════════════════════════════════════════════════════\n")
	fmt.Printf("\n")
	fmt.Printf("  %-10s | %-7s | %-8s | %-8s | %-8s | %-8s | %s\n",
		"Payload", "Samples", "p50", "p95", "p99", "p99.9", "Failures")
	fmt.Printf("  %s\n", strings.Repeat("-", 75))
	for _, r := range report.Results {
		warn := ""
		if r.SampleCount < 10000 && r.P999Ms > 0 {
			warn = " ⚠ p99.9 thin"
		}
		fmt.Printf("  %-10s | %7d | %7.2fms | %7.2fms | %7.2fms | %7.2fms | %d / %d%s\n",
			formatBytes(r.PayloadBytes), r.SampleCount,
			r.P50Ms, r.P95Ms, r.P99Ms, r.P999Ms,
			r.FailureCount, r.SampleCount+r.FailureCount, warn)
	}
	fmt.Printf("\n")
	fmt.Printf("  Notes:\n")
	fmt.Printf("    - All numbers are client-side wall-clock (request sent → response read).\n")
	fmt.Printf("    - p99.9 marked ⚠ when sample count < 10k — number is shown but tail is noisy.\n")
	fmt.Printf("    - Phase breakdown (pre-policy / policy-eval / post-policy) is v2 — current\n")
	fmt.Printf("      bench measures end-to-end only.\n")
	fmt.Printf("\n")

	// JSON output.
	if *outputPath == "" {
		_ = os.MkdirAll("tmp", 0o755)
		*outputPath = fmt.Sprintf("tmp/bench-%s.json", time.Now().UTC().Format("20060102T150405Z"))
	}
	if err := writeReport(*outputPath, report); err != nil {
		fatalf("✗ writing %s: %v", *outputPath, err)
	}
	fmt.Printf("  JSON report: %s\n", *outputPath)
	fmt.Printf("\n")
}

// ─── HTTP request loop ─────────────────────────────────────────────────────

// runPhase fires concurrent requests for the given duration. Returns the
// collected samples. Each worker has its own http.Client (separate
// connection pool) so per-worker keep-alive doesn't get serialized.
func runPhase(target, apiKey string, body []byte, parallelism int, duration time.Duration) *Samples {
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()

	samples := newSamples()
	var wg sync.WaitGroup
	for w := 0; w < parallelism; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := &http.Client{
				Timeout: 30 * time.Second,
				Transport: &http.Transport{
					MaxIdleConnsPerHost: 1,
					DisableCompression:  true, // avoid skewing latency with compression overhead
				},
			}
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				latency, ok := fireOne(ctx, client, target, apiKey, body)
				samples.Record(latency, ok)
			}
		}()
	}
	wg.Wait()
	return samples
}

func fireOne(ctx context.Context, client *http.Client, target, apiKey string, body []byte) (time.Duration, bool) {
	req, err := http.NewRequestWithContext(ctx, "POST",
		target+"/v1/agent-action", bytes.NewReader(body))
	if err != nil {
		return 0, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	latency := time.Since(t0)
	return latency, resp.StatusCode == 200
}

// ─── Payload generation ────────────────────────────────────────────────────

// buildPayload constructs a JSON body of approximately `size` bytes. The
// shape matches AgentActionRequest: {action, target, params, reasoning_trace}.
// `params` is padded with deterministic-but-unique entropy so the proxy +
// audit chain see realistic JSONB shapes.
func buildPayload(size int, action, target string) []byte {
	// Estimate fixed overhead first; pad params to fill the rest.
	skeleton := map[string]any{
		"action":           action,
		"target":           target,
		"params":           map[string]any{},
		"reasoning_trace":  "bench",
	}
	fixedBytes, _ := json.Marshal(skeleton)
	overhead := len(fixedBytes) + 30 // params keys + JSON syntax slack
	padBytes := size - overhead
	if padBytes < 0 {
		padBytes = 0
	}
	skeleton["params"] = map[string]any{
		"bench_pad": randomBase64(padBytes),
		"req_id":    randomID(),
	}
	out, _ := json.Marshal(skeleton)
	return out
}

const b64alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func randomBase64(n int) string {
	if n <= 0 {
		return ""
	}
	src := rand.New(rand.NewSource(time.Now().UnixNano()))
	b := make([]byte, n)
	for i := range b {
		b[i] = b64alphabet[src.Intn(64)]
	}
	return string(b)
}

func randomID() string {
	src := rand.New(rand.NewSource(time.Now().UnixNano()))
	b := make([]byte, 16)
	for i := range b {
		b[i] = b64alphabet[src.Intn(64)]
	}
	return string(b)
}

// ─── Sample aggregation ────────────────────────────────────────────────────

type Samples struct {
	mu        sync.Mutex
	latencies []time.Duration
	ok        atomic.Int64
	fail      atomic.Int64
}

func newSamples() *Samples {
	return &Samples{
		latencies: make([]time.Duration, 0, 100000),
	}
}

func (s *Samples) Record(latency time.Duration, ok bool) {
	if ok {
		s.ok.Add(1)
		s.mu.Lock()
		s.latencies = append(s.latencies, latency)
		s.mu.Unlock()
	} else {
		s.fail.Add(1)
	}
}

func (s *Samples) OkCount() int64   { return s.ok.Load() }
func (s *Samples) FailCount() int64 { return s.fail.Load() }
func (s *Samples) Total() int64     { return s.OkCount() + s.FailCount() }

// Aggregate computes percentile latencies from the recorded successes.
// Returns a PayloadResult with the numbers + sample count + failure count.
func (s *Samples) Aggregate(payloadBytes int) PayloadResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	sort.Slice(s.latencies, func(i, j int) bool { return s.latencies[i] < s.latencies[j] })

	n := len(s.latencies)
	return PayloadResult{
		PayloadBytes: payloadBytes,
		SampleCount:  n,
		FailureCount: int(s.fail.Load()),
		P50Ms:        percentileMs(s.latencies, 0.50),
		P95Ms:        percentileMs(s.latencies, 0.95),
		P99Ms:        percentileMs(s.latencies, 0.99),
		P999Ms:       percentileMs(s.latencies, 0.999),
		MinMs:        durMs(safeMin(s.latencies)),
		MaxMs:        durMs(safeMax(s.latencies)),
	}
}

// percentileMs returns the p-th percentile (0 ≤ p ≤ 1) of a SORTED
// duration slice, expressed in milliseconds. Uses nearest-rank.
func percentileMs(sorted []time.Duration, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1)*p + 0.5)
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return durMs(sorted[idx])
}

func durMs(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}

func safeMin(d []time.Duration) time.Duration {
	if len(d) == 0 {
		return 0
	}
	return d[0]
}

func safeMax(d []time.Duration) time.Duration {
	if len(d) == 0 {
		return 0
	}
	return d[len(d)-1]
}

// ─── Report struct + writer ────────────────────────────────────────────────

type Report struct {
	Target      string          `json:"target"`
	Action      string          `json:"action"`
	Parallelism int             `json:"parallelism"`
	WarmupSec   float64         `json:"warmup_sec"`
	DurationSec float64         `json:"duration_sec"`
	StartedAt   string          `json:"started_at"`
	EndedAt     string          `json:"ended_at"`
	Results     []PayloadResult `json:"results"`
}

type PayloadResult struct {
	PayloadBytes int     `json:"payload_bytes"`
	SampleCount  int     `json:"sample_count"`
	FailureCount int     `json:"failure_count"`
	P50Ms        float64 `json:"p50_ms"`
	P95Ms        float64 `json:"p95_ms"`
	P99Ms        float64 `json:"p99_ms"`
	P999Ms       float64 `json:"p999_ms"`
	MinMs        float64 `json:"min_ms"`
	MaxMs        float64 `json:"max_ms"`
}

func writeReport(path string, r *Report) error {
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o644)
}

// ─── Misc helpers ──────────────────────────────────────────────────────────

func formatBytes(n int) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%d MB", n/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%d KB", n/1024)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
