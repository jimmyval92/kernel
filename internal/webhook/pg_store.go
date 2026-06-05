package webhook

import (
	"database/sql"
	"errors"
	"time"

	"github.com/lib/pq"
)

// PgStore is the Postgres-backed persistence for webhook_endpoints +
// webhook_deliveries. All queries are tenant-scoped where applicable — the
// store NEVER cross-joins endpoints from different customers, so cross-
// tenant leakage is structurally impossible from this layer.
type PgStore struct {
	db *sql.DB
}

func NewPgStore(db *sql.DB) *PgStore { return &PgStore{db: db} }

// --- Endpoints ------------------------------------------------------------

func (s *PgStore) CreateEndpoint(e Endpoint) error {
	if e.EnabledEventTypes == nil {
		e.EnabledEventTypes = []string{}
	}
	_, err := s.db.Exec(
		`INSERT INTO webhook_endpoints (id, customer_id, url, secret_encrypted, enabled_event_types, enabled)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		e.ID, e.CustomerID, e.URL, e.SecretEncrypted, pq.Array(e.EnabledEventTypes), e.Enabled,
	)
	return err
}

// GetEndpointForCustomer reads one endpoint, refusing to return rows that
// don't belong to customerID. Returns sql.ErrNoRows when the row doesn't
// exist OR belongs to another customer — the caller maps both to 404 so a
// cross-tenant probe can't distinguish.
func (s *PgStore) GetEndpointForCustomer(id, customerID string) (*Endpoint, error) {
	var e Endpoint
	var anchors pq.StringArray
	err := s.db.QueryRow(
		`SELECT id, customer_id, url, secret_encrypted, enabled_event_types, enabled, created_at
		 FROM webhook_endpoints WHERE id = $1 AND customer_id = $2`,
		id, customerID,
	).Scan(&e.ID, &e.CustomerID, &e.URL, &e.SecretEncrypted, &anchors, &e.Enabled, &e.CreatedAt)
	if err != nil {
		return nil, err
	}
	e.EnabledEventTypes = []string(anchors)
	return &e, nil
}

func (s *PgStore) ListEndpointsForCustomer(customerID string) ([]Endpoint, error) {
	rows, err := s.db.Query(
		`SELECT id, customer_id, url, secret_encrypted, enabled_event_types, enabled, created_at
		 FROM webhook_endpoints WHERE customer_id = $1 ORDER BY created_at DESC`,
		customerID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		var e Endpoint
		var anchors pq.StringArray
		if err := rows.Scan(&e.ID, &e.CustomerID, &e.URL, &e.SecretEncrypted, &anchors, &e.Enabled, &e.CreatedAt); err != nil {
			continue
		}
		e.EnabledEventTypes = []string(anchors)
		out = append(out, e)
	}
	return out, nil
}

// ListEnabledEndpointsForEvent is the worker / dispatcher fan-out helper —
// returns every ENABLED endpoint for a customer that's subscribed to the
// given event type. `e.enabled_event_types` is a TEXT[]; we use the `&&`
// array-overlap operator with a single-element argument.
func (s *PgStore) ListEnabledEndpointsForEvent(customerID, eventType string) ([]Endpoint, error) {
	rows, err := s.db.Query(
		`SELECT id, customer_id, url, secret_encrypted, enabled_event_types, enabled, created_at
		 FROM webhook_endpoints
		 WHERE customer_id = $1 AND enabled = TRUE AND enabled_event_types && $2`,
		customerID, pq.Array([]string{eventType}),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		var e Endpoint
		var anchors pq.StringArray
		if err := rows.Scan(&e.ID, &e.CustomerID, &e.URL, &e.SecretEncrypted, &anchors, &e.Enabled, &e.CreatedAt); err != nil {
			continue
		}
		e.EnabledEventTypes = []string(anchors)
		out = append(out, e)
	}
	return out, nil
}

// UpdateEndpointFields patches the three customer-mutable fields. Tenant
// scoping baked into the WHERE; an UPDATE for the wrong customer returns
// sql.ErrNoRows so the handler 404s. Secret is NEVER mutable via this path
// — use RotateSecret.
type EndpointUpdate struct {
	URL                *string
	Enabled            *bool
	EnabledEventTypes  *[]string
}

func (s *PgStore) UpdateEndpointFields(id, customerID string, upd EndpointUpdate) error {
	// Build a dynamic SET clause. Bounded fields, no SQL injection surface
	// (the column names are constants chosen by upd's presence flags).
	sets := []string{}
	args := []interface{}{}
	idx := 1
	if upd.URL != nil {
		sets = append(sets, "url = $"+itoa(idx))
		args = append(args, *upd.URL)
		idx++
	}
	if upd.Enabled != nil {
		sets = append(sets, "enabled = $"+itoa(idx))
		args = append(args, *upd.Enabled)
		idx++
	}
	if upd.EnabledEventTypes != nil {
		sets = append(sets, "enabled_event_types = $"+itoa(idx))
		args = append(args, pq.Array(*upd.EnabledEventTypes))
		idx++
	}
	if len(sets) == 0 {
		return errors.New("webhook: no fields to update")
	}
	args = append(args, id, customerID)
	q := "UPDATE webhook_endpoints SET " + joinComma(sets) +
		" WHERE id = $" + itoa(idx) + " AND customer_id = $" + itoa(idx+1)
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// RotateSecret writes a freshly-sealed secret. Tenant-scoped; 0 rows → 404.
func (s *PgStore) RotateSecret(id, customerID string, newSecretEncrypted []byte) error {
	res, err := s.db.Exec(
		`UPDATE webhook_endpoints SET secret_encrypted = $1 WHERE id = $2 AND customer_id = $3`,
		newSecretEncrypted, id, customerID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SoftDeleteEndpoint flips enabled=false. Preserves the delivery history —
// the spec calls this out as load-bearing for the dashboard's "what did this
// URL receive before we disabled it" view. Hard DELETE would cascade to
// webhook_deliveries and lose the trail.
func (s *PgStore) SoftDeleteEndpoint(id, customerID string) error {
	res, err := s.db.Exec(
		`UPDATE webhook_endpoints SET enabled = FALSE WHERE id = $1 AND customer_id = $2`,
		id, customerID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// --- Deliveries -----------------------------------------------------------

func (s *PgStore) EnqueueDelivery(d Delivery) error {
	_, err := s.db.Exec(
		`INSERT INTO webhook_deliveries (id, endpoint_id, event_type, event_id, payload)
		 VALUES ($1, $2, $3, $4, $5)`,
		d.ID, d.EndpointID, d.EventType, d.EventID, d.Payload,
	)
	return err
}

// ClaimNextReady picks one delivery row that's eligible for an attempt: not
// terminal, and either never attempted OR last attempted > backoff(attempts)
// ago. Returns nil when nothing's ready. The worker calls this on a loop.
//
// NOT a SELECT-FOR-UPDATE — we have a single worker goroutine per process
// in this v1 (spec §4 architecture: simple polling worker). If we ever
// horizontally scale the proxy with multiple webhook workers, this query
// needs FOR UPDATE SKIP LOCKED to prevent dual-delivery races.
func (s *PgStore) ClaimNextReady(now time.Time) (*Delivery, error) {
	var d Delivery
	var lastAt sql.NullTime
	var lastStatus sql.NullInt32
	var lastBody sql.NullString
	var deliveredAt, failedAt sql.NullTime
	// Backoff CASE multiplied by (0.8 + random() * 0.4) — ±20% jitter.
	// Without jitter, 100 endpoints all 5xx'ing simultaneously on a brief
	// upstream outage will all retry at exactly the same intervals,
	// thundering the recovered receiver in lock-step. The ±20% spread is
	// well below the inter-bucket gap (1s → 5s, 5s → 30s, …) so it never
	// reorders attempts within a single delivery's schedule.
	//
	// random() is computed per-row by Postgres on every claim attempt, so
	// the jitter is sampled fresh each time a row is rejected for being
	// too early — not frozen at insert. A row that gets pushed back 0.8×
	// once will be sampled fresh on the next poll, which is the behavior
	// we want (the jitter is anti-correlation, not a per-row commitment).
	err := s.db.QueryRow(
		`SELECT id, endpoint_id, event_type, event_id, payload, attempt_count,
		        last_attempt_at, last_response_status, last_response_body,
		        delivered_at, failed_permanently_at, created_at
		 FROM webhook_deliveries
		 WHERE delivered_at IS NULL AND failed_permanently_at IS NULL
		   AND attempt_count < $1
		   AND (last_attempt_at IS NULL OR last_attempt_at + (
		         CASE attempt_count
		           WHEN 0 THEN INTERVAL '0 seconds'
		           WHEN 1 THEN INTERVAL '1 second'
		           WHEN 2 THEN INTERVAL '5 seconds'
		           WHEN 3 THEN INTERVAL '30 seconds'
		           WHEN 4 THEN INTERVAL '5 minutes'
		           ELSE INTERVAL '1 hour'
		         END
		       ) * (0.8 + random() * 0.4) <= $2)
		 ORDER BY created_at ASC LIMIT 1`,
		MaxAttempts, now,
	).Scan(&d.ID, &d.EndpointID, &d.EventType, &d.EventID, &d.Payload, &d.AttemptCount,
		&lastAt, &lastStatus, &lastBody, &deliveredAt, &failedAt, &d.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if lastAt.Valid {
		t := lastAt.Time
		d.LastAttemptAt = &t
	}
	if lastStatus.Valid {
		v := int(lastStatus.Int32)
		d.LastResponseStatus = &v
	}
	if lastBody.Valid {
		d.LastResponseBody = lastBody.String
	}
	if deliveredAt.Valid {
		t := deliveredAt.Time
		d.DeliveredAt = &t
	}
	if failedAt.Valid {
		t := failedAt.Time
		d.FailedPermanentlyAt = &t
	}
	return &d, nil
}

// RecordAttempt updates a delivery row after the worker has tried it.
// On success, set delivered_at + status; on retryable failure, just
// bump attempt_count + last_*; on permanent failure, also stamp
// failed_permanently_at.
type AttemptOutcome struct {
	Status              int
	Body                string // truncated to MaxResponseBodyBytes upstream
	Delivered           bool
	FailedPermanently   bool
}

func (s *PgStore) RecordAttempt(deliveryID string, now time.Time, out AttemptOutcome) error {
	body := out.Body
	if len(body) > MaxResponseBodyBytes {
		body = body[:MaxResponseBodyBytes]
	}
	var delivered, failed sql.NullTime
	if out.Delivered {
		delivered = sql.NullTime{Time: now, Valid: true}
	}
	if out.FailedPermanently {
		failed = sql.NullTime{Time: now, Valid: true}
	}
	_, err := s.db.Exec(
		`UPDATE webhook_deliveries
		 SET attempt_count = attempt_count + 1,
		     last_attempt_at = $1,
		     last_response_status = $2,
		     last_response_body = $3,
		     delivered_at = COALESCE($4, delivered_at),
		     failed_permanently_at = COALESCE($5, failed_permanently_at)
		 WHERE id = $6`,
		now, out.Status, body, delivered, failed, deliveryID,
	)
	return err
}

// ListDeliveriesForEndpoint returns the last 100 attempts for an endpoint,
// tenant-scoped (the customer can't list deliveries for another customer's
// endpoint). Newest first per spec §4 "Delivery history (last 100 attempts
// per URL)".
func (s *PgStore) ListDeliveriesForEndpoint(endpointID, customerID string) ([]Delivery, error) {
	rows, err := s.db.Query(
		`SELECT d.id, d.endpoint_id, d.event_type, d.event_id, d.payload, d.attempt_count,
		        d.last_attempt_at, d.last_response_status, d.last_response_body,
		        d.delivered_at, d.failed_permanently_at, d.created_at
		 FROM webhook_deliveries d
		 JOIN webhook_endpoints e ON e.id = d.endpoint_id
		 WHERE d.endpoint_id = $1 AND e.customer_id = $2
		 ORDER BY d.created_at DESC LIMIT 100`,
		endpointID, customerID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		var d Delivery
		var lastAt sql.NullTime
		var lastStatus sql.NullInt32
		var lastBody sql.NullString
		var deliveredAt, failedAt sql.NullTime
		if err := rows.Scan(&d.ID, &d.EndpointID, &d.EventType, &d.EventID, &d.Payload, &d.AttemptCount,
			&lastAt, &lastStatus, &lastBody, &deliveredAt, &failedAt, &d.CreatedAt); err != nil {
			continue
		}
		if lastAt.Valid {
			t := lastAt.Time
			d.LastAttemptAt = &t
		}
		if lastStatus.Valid {
			v := int(lastStatus.Int32)
			d.LastResponseStatus = &v
		}
		if lastBody.Valid {
			d.LastResponseBody = lastBody.String
		}
		if deliveredAt.Valid {
			t := deliveredAt.Time
			d.DeliveredAt = &t
		}
		if failedAt.Valid {
			t := failedAt.Time
			d.FailedPermanentlyAt = &t
		}
		out = append(out, d)
	}
	return out, nil
}

// --- tiny helpers (avoid pulling strconv just for these) ------------------

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	buf := [10]byte{}
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func joinComma(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += ", " + p
	}
	return out
}
