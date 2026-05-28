package integration

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/onkernel/kernel/internal/database"
)

// Store is the interface every consumer holds. Production wires the
// `PgStore` impl below; tests can wire a fake. Methods take `customerID`
// alongside any row identifier so one customer can't mutate another's
// integration via crafted IDs.
//
// v1 invariant: at most one integration per (customer, kind). UpsertSlack
// enforces this — if a Slack row already exists for the customer, it gets
// updated in place. workspace_id is captured for future workspace-scoped
// routing but is not part of the uniqueness key in v1, per ADR-0001
// (customer-wide routing).
type Store interface {
	// UpsertSlack creates or replaces the customer's single Slack integration.
	// Returns the persisted row with ID + CreatedAt populated. Always sets
	// enabled=true on the resulting row (re-OAuth implies re-enable).
	UpsertSlack(customerID, workspaceID string, cfg SlackConfig) (*Integration, error)

	// GetEnabled returns the customer's currently-enabled integration of the
	// given kind. ErrNotFound if none. Hot-path lookup: dispatch goroutine
	// calls this on every REQUIRE_HUMAN.
	GetEnabled(customerID string, kind Kind) (*Integration, error)

	// GetByID fetches a specific integration, scoped to customerID for
	// authorization. ErrNotFound if no row matches both.
	GetByID(id, customerID string) (*Integration, error)

	// ListByCustomer returns every integration row for the customer,
	// enabled or not, for the dashboard listing.
	ListByCustomer(customerID string) ([]Integration, error)

	// SetEnabled flips the enabled flag without touching config. Cleanup-1
	// in the W1.9 test plan: disabling preserves the bot token so re-enable
	// is a one-flag flip, not a full re-OAuth.
	SetEnabled(id, customerID string, enabled bool) error

	// Delete drops the row entirely. Cleanup-2: full disconnect, requires
	// re-OAuth to reconnect. Existing in-flight pending_approvals stay
	// resolvable via the callback (those rows live in a different table).
	Delete(id, customerID string) error

	// CountByKind reports how many rows exist for the given kind (enabled
	// or disabled). Used at boot for the fail-closed check: if Slack rows
	// exist but KERNEL_INTEGRATIONS_KEY is unset, refuse to start.
	CountByKind(kind Kind) (int, error)
}

// PgStore is the production Postgres-backed Store.
type PgStore struct {
	db *sql.DB
}

func NewPgStore(db *sql.DB) *PgStore {
	return &PgStore{db: db}
}

// --- write path -------------------------------------------------------------

func (s *PgStore) UpsertSlack(customerID, workspaceID string, cfg SlackConfig) (*Integration, error) {
	if customerID == "" {
		return nil, fmt.Errorf("customerID required")
	}
	if len(cfg.BotTokenCiphertext) == 0 || len(cfg.BotTokenNonce) == 0 {
		return nil, fmt.Errorf("%w: bot token must be encrypted before persist", ErrInvalidConfig)
	}
	configJSON, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal slack config: %w", err)
	}

	// Single-row-per-(customer,kind) invariant: tx-scope a "see if there is
	// one, update it; else insert" to avoid the race where two concurrent
	// OAuth callbacks both insert. Cheap because the conflict is rare and
	// the rows are tiny.
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // commit-or-rollback handled below

	var existingID string
	err = tx.QueryRow(
		`SELECT id FROM customer_integrations
		 WHERE customer_id = $1 AND kind = $2 LIMIT 1`,
		customerID, string(KindSlack),
	).Scan(&existingID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// fall through to INSERT
	case err != nil:
		return nil, fmt.Errorf("lookup existing: %w", err)
	}

	now := time.Now().UTC()
	if existingID != "" {
		_, err := tx.Exec(
			`UPDATE customer_integrations
			    SET workspace_id = $1, config_json = $2, enabled = true
			  WHERE id = $3 AND customer_id = $4`,
			database.NullString(workspaceID), configJSON, existingID, customerID,
		)
		if err != nil {
			return nil, fmt.Errorf("update integration: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		// Re-fetch for the canonical CreatedAt — UPDATE doesn't return it.
		return s.GetByID(existingID, customerID)
	}

	newID := uuid.New().String()
	_, err = tx.Exec(
		`INSERT INTO customer_integrations
		   (id, customer_id, workspace_id, kind, config_json, enabled, created_at)
		 VALUES ($1, $2, $3, $4, $5, true, $6)`,
		newID, customerID, database.NullString(workspaceID), string(KindSlack), configJSON, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert integration: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &Integration{
		ID:          newID,
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		Kind:        KindSlack,
		ConfigJSON:  configJSON,
		Enabled:     true,
		CreatedAt:   now,
	}, nil
}

func (s *PgStore) SetEnabled(id, customerID string, enabled bool) error {
	res, err := s.db.Exec(
		`UPDATE customer_integrations SET enabled = $1
		 WHERE id = $2 AND customer_id = $3`,
		enabled, id, customerID,
	)
	if err != nil {
		return fmt.Errorf("set enabled: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PgStore) Delete(id, customerID string) error {
	res, err := s.db.Exec(
		`DELETE FROM customer_integrations WHERE id = $1 AND customer_id = $2`,
		id, customerID,
	)
	if err != nil {
		return fmt.Errorf("delete integration: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- read path --------------------------------------------------------------

func (s *PgStore) GetEnabled(customerID string, kind Kind) (*Integration, error) {
	if err := ValidKind(kind); err != nil {
		return nil, err
	}
	row := s.db.QueryRow(
		`SELECT id, customer_id, workspace_id, kind, config_json, enabled, created_at
		   FROM customer_integrations
		  WHERE customer_id = $1 AND kind = $2 AND enabled = true
		  LIMIT 1`,
		customerID, string(kind),
	)
	return scanIntegration(row)
}

func (s *PgStore) GetByID(id, customerID string) (*Integration, error) {
	row := s.db.QueryRow(
		`SELECT id, customer_id, workspace_id, kind, config_json, enabled, created_at
		   FROM customer_integrations
		  WHERE id = $1 AND customer_id = $2`,
		id, customerID,
	)
	return scanIntegration(row)
}

func (s *PgStore) ListByCustomer(customerID string) ([]Integration, error) {
	rows, err := s.db.Query(
		`SELECT id, customer_id, workspace_id, kind, config_json, enabled, created_at
		   FROM customer_integrations
		  WHERE customer_id = $1
		  ORDER BY kind, created_at DESC`,
		customerID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Integration
	for rows.Next() {
		integ, err := scanIntegrationRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *integ)
	}
	return out, rows.Err()
}

func (s *PgStore) CountByKind(kind Kind) (int, error) {
	if err := ValidKind(kind); err != nil {
		return 0, err
	}
	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM customer_integrations WHERE kind = $1`,
		string(kind),
	).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// --- scan helpers -----------------------------------------------------------

// rowScanner abstracts *sql.Row vs *sql.Rows so both call sites share the
// nullable-workspace-id read pattern (lessons.md: nullable VARCHAR reads
// MUST use sql.NullString or they crash on NULL).
type rowScanner interface {
	Scan(dest ...any) error
}

func scanIntegration(row *sql.Row) (*Integration, error) {
	integ, err := scanIntegrationRows(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return integ, err
}

func scanIntegrationRows(row rowScanner) (*Integration, error) {
	var (
		i           Integration
		workspaceID sql.NullString
		kindStr     string
	)
	err := row.Scan(&i.ID, &i.CustomerID, &workspaceID, &kindStr, &i.ConfigJSON, &i.Enabled, &i.CreatedAt)
	if err != nil {
		return nil, err
	}
	if workspaceID.Valid {
		i.WorkspaceID = workspaceID.String
	}
	i.Kind = Kind(kindStr)
	return &i, nil
}

// SlackConfigFromJSON decodes the per-row config blob into a typed SlackConfig.
// Callers pass `integ.ConfigJSON` and get a struct back; if the row is not
// kind='slack', returns ErrInvalidConfig.
func SlackConfigFromJSON(integ *Integration) (*SlackConfig, error) {
	if integ.Kind != KindSlack {
		return nil, fmt.Errorf("%w: expected kind=slack, got %s", ErrInvalidConfig, integ.Kind)
	}
	var cfg SlackConfig
	if err := json.Unmarshal(integ.ConfigJSON, &cfg); err != nil {
		return nil, fmt.Errorf("decode slack config: %w", err)
	}
	return &cfg, nil
}
