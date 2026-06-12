package customer

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/plan"
)

type Customer struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	Phone           string        `json:"phone"`
	PlanTier        plan.PlanTier `json:"plan_tier"`
	WebhookURL      string        `json:"webhook_url"`
	WebhookSecret   string        `json:"webhook_secret"`
	SlackWebhookURL string        `json:"slack_webhook_url"`
	DashboardTheme  string        `json:"dashboard_theme"`
	PublicKeyPEM    string        `json:"public_key_pem,omitempty"`
	PublicKeyID     string        `json:"public_key_id,omitempty"`
	CreatedAt       time.Time     `json:"created_at"`

	// Admin lifecycle (migration 000019). Active customers serve normally;
	// blocked customers get a 403 with an explicit `blocked` reason before any
	// quota / policy check runs. ActionCeilingOverride bumps the ceiling for
	// a single customer without a tier change (pricing spec §1.4 mitigation).
	Active                bool       `json:"active"`
	Blocked               bool       `json:"blocked"`
	Notes                 string     `json:"notes,omitempty"`
	ActivatedAt           *time.Time `json:"activated_at,omitempty"`
	ActivatedBy           string     `json:"activated_by,omitempty"`
	ActionCeilingOverride int        `json:"action_ceiling_override,omitempty"` // 0 = no override
	// ExecutionVerificationEnabled (Sprint 04, GOV-V-01) — Pro add-on flag.
	// Enterprise is backfilled true (migration 000040); Pro defaults false and
	// the admin override endpoint flips it per add-on contract. Read per-request
	// (this struct is fetched per request) so an admin flip takes effect within
	// the session.
	ExecutionVerificationEnabled bool `json:"execution_verification_enabled"`
}

type UserRole string

const (
	RoleAdmin    UserRole = "admin"
	RoleOperator UserRole = "operator"
)

type User struct {
	ID           string    `json:"id"`
	CustomerID   string    `json:"customer_id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	Role         UserRole  `json:"role"`
	Status       string    `json:"status"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

type Target struct {
	ID         string `json:"id"`
	CustomerID string `json:"customer_id"`
	// WorkspaceID scopes the target to a sandbox or prod workspace. Nullable
	// in the DB until PR3 NOT NULL flip; new dashboard target creates set it
	// from the active workspace, the seeders set it explicitly.
	WorkspaceID   string    `json:"workspace_id,omitempty"`
	Name          string    `json:"name"`
	URL           string    `json:"url"`
	WebhookSecret string    `json:"webhook_secret,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

type UsageStats struct {
	AgentCount   int `json:"agent_count"`
	PolicyCount  int `json:"policy_count"`
	RequestCount int `json:"request_count"`
}

type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

// WorkspaceID returns the deterministic id of a customer's workspace by kind
// ("sandbox" or "prod"). Workspace IDs are built as `<customer_id>-<kind>` by
// CreateCustomer + the 000015 backfill, so this is string concatenation —
// kept as a helper so callers don't hand-format and so a future move to UUID
// IDs is a single edit. Unknown `kind` returns "".
func (s *Store) WorkspaceID(customerID, kind string) string {
	switch kind {
	case "sandbox", "prod":
		return customerID + "-" + kind
	default:
		return ""
	}
}

// CreateCustomer inserts the customer row plus a sandbox + prod workspace in a
// single transaction. The workspace bootstrap is required because the pricing
// foundation (migration 000015) added workspace_id FKs that will eventually be
// NOT NULL — every customer must have somewhere to attach agents/policies/
// targets/audit rows. Existing customers were backfilled by migration 000015;
// new customers get their workspaces here.
//
// Workspace IDs are derived deterministically (`<customer_id>-sandbox`,
// `<customer_id>-prod`) so admin queries and tests can predict them without a
// join. ON CONFLICT DO NOTHING keeps the call idempotent — re-running the
// playground seeder against a populated DB is a no-op.
func (s *Store) CreateCustomer(id, name, phone string, tier plan.PlanTier) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(
		"INSERT INTO customers (id, name, phone, plan_tier) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING",
		id, name, phone, string(tier),
	); err != nil {
		return err
	}

	for _, kind := range []string{"sandbox", "prod"} {
		if _, err := tx.Exec(
			"INSERT INTO workspaces (id, customer_id, kind) VALUES ($1, $2, $3) ON CONFLICT (customer_id, kind) DO NOTHING",
			id+"-"+kind, id, kind,
		); err != nil {
			return err
		}
	}

	// W1.10 — every customer gets a default guardrail with all 5 scanners
	// enabled. The "cannot be configured away" homepage claim depends on this
	// row existing for every customer. Backfilled for pre-existing customers
	// by migration 000024; created here for new customers. Idempotent so
	// re-running CreateCustomer (e.g. playground seeder on a populated DB)
	// is safe. Settings JSON intentionally minimal — sub-config (sensitivity,
	// patterns) is left empty so the scanner module's defaults apply.
	defaultGuardrailID := "kernel_default_" + id
	defaultGuardrailSettings := `{
		"pii":          {"enabled": true, "sensitivity": "", "block_patterns": []},
		"secrets":      {"enabled": true, "entropy_threshold": 0},
		"injection":    {"enabled": true, "threat_levels": []},
		"code_guard":   {"enabled": true, "block_exec": true},
		"exfiltration": {"enabled": true, "allowed_domains": []}
	}`
	if _, err := tx.Exec(
		`INSERT INTO guardrails (id, name, customer_id, settings)
		 VALUES ($1, $2, $3, $4::jsonb)
		 ON CONFLICT (id) DO NOTHING`,
		defaultGuardrailID, "Kernel Default Scanners", id, defaultGuardrailSettings,
	); err != nil {
		return err
	}

	return tx.Commit()
}

// DefaultGuardrailID returns the deterministic id of a customer's default
// guardrail (created by CreateCustomer + migration 000024 backfill). Used by
// the policy save hook to auto-attach + by the proxy's Layer 1 fallback. The
// id format `kernel_default_<customer_id>` is canonical — do not change
// without a migration to rename existing rows.
func (s *Store) DefaultGuardrailID(customerID string) string {
	return "kernel_default_" + customerID
}

func (s *Store) UpdateDashboardTheme(id, theme string) error {
	_, err := s.db.Exec("UPDATE customers SET dashboard_theme = $1 WHERE id = $2", theme, id)
	return err
}

func (s *Store) UpdateCustomerWebhook(id, url, secret string) error {
	_, err := s.db.Exec("UPDATE customers SET webhook_url = $1, webhook_secret = $2 WHERE id = $3",
		url, secret, id)
	return err
}

func (s *Store) UpdateCustomerSlackWebhook(id, slackURL string) error {
	_, err := s.db.Exec("UPDATE customers SET slack_webhook_url = $1 WHERE id = $2",
		slackURL, id)
	return err
}

func (s *Store) CreateUser(u User) error {
	_, err := s.db.Exec(
		"INSERT INTO users (id, customer_id, email, name, role, password_hash, status) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash, name = EXCLUDED.name, role = EXCLUDED.role, status = EXCLUDED.status",
		u.ID, u.CustomerID, u.Email, u.Name, string(u.Role), u.PasswordHash, u.Status,
	)
	return err
}

func (s *Store) GetUserByEmail(email string) (*User, error) {
	var u User
	var roleStr string
	err := s.db.QueryRow(
		"SELECT id, customer_id, email, name, role, status, password_hash, created_at FROM users WHERE email = $1",
		email,
	).Scan(&u.ID, &u.CustomerID, &u.Email, &u.Name, &roleStr, &u.Status, &u.PasswordHash, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	u.Role = UserRole(roleStr)
	return &u, nil
}

func (s *Store) ListUsers(customerID string) ([]User, error) {
	rows, err := s.db.Query("SELECT id, customer_id, email, name, role, status, created_at FROM users WHERE customer_id = $1", customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var u User
		var roleStr string
		if err := rows.Scan(&u.ID, &u.CustomerID, &u.Email, &u.Name, &roleStr, &u.Status, &u.CreatedAt); err == nil {
			u.Role = UserRole(roleStr)
			users = append(users, u)
		}
	}
	return users, nil
}

// ListActiveAdmins returns every active admin user (role='admin',
// status='active') for a customer as full User structs. Sprint 03 §5
// (multi-channel notifs) needs user IDs to gate dispatch per-user against
// notification_preferences; ListAdminEmails returns only emails and lost
// the ID, forcing a second lookup. The (id, email) pair is the only
// contract: don't add expensive joins here, this is on the hit-the-DB-
// once-per-trigger hot path.
func (s *Store) ListActiveAdmins(customerID string) ([]User, error) {
	if customerID == "" {
		return []User{}, nil
	}
	rows, err := s.db.Query(
		`SELECT id, customer_id, email, name, role, status, created_at
		 FROM users
		 WHERE customer_id = $1 AND role = $2 AND status = 'active'`,
		customerID, string(RoleAdmin),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		var roleStr string
		if err := rows.Scan(&u.ID, &u.CustomerID, &u.Email, &u.Name, &roleStr, &u.Status, &u.CreatedAt); err == nil {
			u.Role = UserRole(roleStr)
			out = append(out, u)
		}
	}
	return out, nil
}

// ListAdminEmails returns the email addresses of every active admin user
// (role='admin', status='active') for a customer. Used by the email
// dispatcher to fan out HITL + tamper-detected alerts to the people
// authorised to act on them. Returns an empty slice (never nil) so the
// caller can range over the result without a nil check.
//
// Prefer ListActiveAdmins when you need user IDs (e.g. for the per-user
// notification-preferences gate). This helper stays for the callers that
// only care about the email recipient set.
func (s *Store) ListAdminEmails(customerID string) ([]string, error) {
	if customerID == "" {
		return []string{}, nil
	}
	rows, err := s.db.Query(
		"SELECT email FROM users WHERE customer_id = $1 AND role = $2 AND status = 'active'",
		customerID, string(RoleAdmin),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var e string
		if rows.Scan(&e) == nil && e != "" {
			out = append(out, e)
		}
	}
	return out, nil
}

// SetVerificationToken stores the SHA-256 hash of a freshly-generated 32-byte
// hex verification token on the user row, with its expiry. Per PSE 2026-06-04:
// store the HASH (not bcrypt — a fast hash is correct for a high-entropy
// random token; bcrypt's slow-by-design property only defends low-entropy
// secrets), with 24h expiry, and a separate consumed_at column the FE flips
// on successful confirm. Overwriting an existing token (re-send / re-register)
// invalidates the old one and clears consumed_at — only the most recent
// token is ever valid.
func (s *Store) SetVerificationToken(userID string, tokenHash []byte, expiresAt time.Time) error {
	_, err := s.db.Exec(
		`UPDATE users SET verify_token_hash = $1, verify_token_expires_at = $2, verify_token_consumed_at = NULL WHERE id = $3`,
		tokenHash, expiresAt, userID,
	)
	return err
}

// PasswordResetRateLimit captures the two windows HandleForgotPassword
// enforces per email address (PSE 2026-06-04): an hourly count (max 3) and
// a cool-down between consecutive requests (min 60s). The table itself is
// the ledger — no separate counter store.
type PasswordResetRateLimit struct {
	HourlyCount      int // rows created in last 1h for this email
	SecondsSinceLast int // -1 if no prior row
}

// CheckPasswordResetRate returns both rate-limit signals in one round-trip.
// Caller refuses the new request when HourlyCount >= 3 OR
// (0 <= SecondsSinceLast < 60).
func (s *Store) CheckPasswordResetRate(email string) (PasswordResetRateLimit, error) {
	rl := PasswordResetRateLimit{SecondsSinceLast: -1}
	err := s.db.QueryRow(
		`SELECT
		   COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour'),
		   COALESCE(EXTRACT(EPOCH FROM (NOW() - MAX(created_at)))::int, -1)
		 FROM password_reset_tokens
		 WHERE email = $1`,
		email,
	).Scan(&rl.HourlyCount, &rl.SecondsSinceLast)
	return rl, err
}

// InsertPasswordResetToken persists a SHA-256-hashed reset token tied to a
// user + the email it was requested for. The plaintext token (32-byte hex)
// is sent in the email; we never store it — an attacker with read access to
// the table cannot forge a reset URL. Expiry = now + 1h per PSE 2026-06-04
// (shorter than verification because the reset endpoint is more sensitive).
func (s *Store) InsertPasswordResetToken(tokenHash []byte, userID, email string, expiresAt time.Time) error {
	_, err := s.db.Exec(
		`INSERT INTO password_reset_tokens (token_hash, user_id, email, expires_at)
		 VALUES ($1, $2, $3, $4) ON CONFLICT (token_hash) DO NOTHING`,
		tokenHash, userID, email, expiresAt,
	)
	return err
}

// ListAllAdminEmails returns every active admin email across ALL customers.
// Used by SendTamperDetected when verify_chain.go runs as the periodic-job
// runner and needs to alert every admin in the system (per spec §2). For a
// single-customer alert path, use ListAdminEmails(customerID) instead.
func (s *Store) ListAllAdminEmails() ([]string, error) {
	rows, err := s.db.Query(
		"SELECT email FROM users WHERE role = $1 AND status = 'active'",
		string(RoleAdmin),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var e string
		if rows.Scan(&e) == nil && e != "" {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *Store) DeleteUser(customerID, userID string) error {
	_, err := s.db.Exec("DELETE FROM users WHERE customer_id = $1 AND id = $2", customerID, userID)
	return err
}

// --- TOTP 2FA (Sprint 03 §3 / ADR-0008) -----------------------------------

// TOTPState captures the 2FA-related columns for a user. Used by the login
// flow to decide between "no 2FA needed", "2FA required, code missing",
// "2FA required, code provided", and the grace-period branches.
type TOTPState struct {
	UserID          string
	SecretEncrypted []byte
	Enabled         bool
	EnrolledAt      *time.Time
	RequiredAt      *time.Time
}

// GetTOTPState returns the 2FA state for a user. NULLs read as nil/false so
// the caller doesn't need sql.Null* awareness.
func (s *Store) GetTOTPState(userID string) (*TOTPState, error) {
	var st TOTPState
	st.UserID = userID
	var sec []byte
	var enrolled, required sql.NullTime
	err := s.db.QueryRow(
		`SELECT totp_secret_encrypted, totp_enabled, totp_enrolled_at, totp_required_at
		 FROM users WHERE id = $1`,
		userID,
	).Scan(&sec, &st.Enabled, &enrolled, &required)
	if err != nil {
		return nil, err
	}
	st.SecretEncrypted = sec
	if enrolled.Valid {
		t := enrolled.Time
		st.EnrolledAt = &t
	}
	if required.Valid {
		t := required.Time
		st.RequiredAt = &t
	}
	return &st, nil
}

// StoreTOTPSecret writes the AES-256-GCM-sealed secret onto the user row WITHOUT
// flipping totp_enabled. Enabling requires the verify-first-code step
// (HandleVerifyTOTP) — until then the user can re-run /enroll to mint a new
// secret. Clears any prior consumed_at for backup codes (regenerate flow uses
// a separate call).
func (s *Store) StoreTOTPSecret(userID string, sealed []byte) error {
	_, err := s.db.Exec(
		`UPDATE users SET totp_secret_encrypted = $1, totp_enabled = FALSE WHERE id = $2`,
		sealed, userID,
	)
	return err
}

// EnableTOTP flips totp_enabled=true and stamps totp_enrolled_at. Called from
// HandleVerifyTOTP after the user proves they own the device by submitting a
// valid 6-digit code.
func (s *Store) EnableTOTP(userID string) error {
	_, err := s.db.Exec(
		`UPDATE users SET totp_enabled = TRUE, totp_enrolled_at = NOW() WHERE id = $1`,
		userID,
	)
	return err
}

// DisableTOTP nukes the secret + flag + backup codes in one transaction.
// Called from HandleDisableTOTP, gated on current TOTP + password upstream.
func (s *Store) DisableTOTP(userID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`UPDATE users SET totp_secret_encrypted = NULL, totp_enabled = FALSE,
		   totp_enrolled_at = NULL WHERE id = $1`,
		userID,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM user_backup_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// SetGraceDeadlineIfMissing implements ADR-0008's "grace period starts on
// FIRST LOGIN after deploy, not from account creation" rule: it's an
// idempotent UPDATE that only sets the deadline when it's currently NULL.
// Returns the resulting deadline (newly-set or pre-existing) so the caller
// can compute "days remaining" for the X-Kernel-2FA-Grace-Remaining header.
func (s *Store) SetGraceDeadlineIfMissing(userID string, deadline time.Time) (time.Time, error) {
	var out time.Time
	err := s.db.QueryRow(
		`UPDATE users SET totp_required_at = COALESCE(totp_required_at, $1)
		 WHERE id = $2 RETURNING totp_required_at`,
		deadline, userID,
	).Scan(&out)
	return out, err
}

// ReplaceBackupCodes deletes any existing codes for a user and inserts a
// fresh set in a single transaction. Used by both first-time enrollment and
// the regenerate-backup-codes endpoint — the call site precomputes the bcrypt
// hashes (the slow part) so the transaction stays short.
func (s *Store) ReplaceBackupCodes(userID string, hashes [][]byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM user_backup_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(
			`INSERT INTO user_backup_codes (user_id, code_hash) VALUES ($1, $2)`,
			userID, h,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListUnusedBackupHashes returns every still-unused backup code hash for a
// user. The login flow walks them, bcrypt-comparing against the submitted
// plaintext; a match triggers MarkBackupCodeUsed.
func (s *Store) ListUnusedBackupHashes(userID string) ([][]byte, error) {
	rows, err := s.db.Query(
		`SELECT code_hash FROM user_backup_codes WHERE user_id = $1 AND used_at IS NULL`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := [][]byte{}
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			continue
		}
		out = append(out, h)
	}
	return out, nil
}

// MarkBackupCodeUsed atomically flips used_at on a specific hash for a user.
// Returns sql.ErrNoRows if the code was already consumed (race) so the
// caller fails the login rather than treating the second use as success.
func (s *Store) MarkBackupCodeUsed(userID string, codeHash []byte) error {
	res, err := s.db.Exec(
		`UPDATE user_backup_codes SET used_at = NOW()
		 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`,
		userID, codeHash,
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

func (s *Store) RegisterPublicKey(customerID, keyID, pemData string) error {
	_, err := s.db.Exec(
		"UPDATE customers SET public_key_pem = $1, public_key_id = $2 WHERE id = $3",
		pemData, keyID, customerID,
	)
	return err
}

func (s *Store) GetCustomer(id string) (*Customer, error) {
	var c Customer
	// All nullable columns must scan into sql.NullString — a plain Go string
	// can't accept SQL NULL and the row will fail to Scan. The customers.phone
	// column is nullable; pre-existing rows happen to have empty-string phones
	// (from CreateCustomer always passing ""), so this hole only surfaces when
	// a customer is created via a path that doesn't fill phone. Same pattern
	// as the policies.guardrail_id read-path lesson — read paths must mirror
	// column nullability across the board.
	var tierStr sql.NullString
	var phone, hookURL, hookSec, hookSlack, theme sql.NullString
	var pubKeyPEM, pubKeyID, notes, activatedBy sql.NullString
	var activatedAt sql.NullTime
	var actionCeilingOverride sql.NullInt64
	err := s.db.QueryRow(
		`SELECT id, name, phone, plan_tier, webhook_url, webhook_secret, slack_webhook_url, dashboard_theme, public_key_pem, public_key_id, created_at,
		        active, blocked, notes, activated_at, activated_by, action_ceiling_override, execution_verification_enabled
		 FROM customers WHERE id = $1`, id,
	).Scan(
		&c.ID, &c.Name, &phone, &tierStr, &hookURL, &hookSec, &hookSlack, &theme, &pubKeyPEM, &pubKeyID, &c.CreatedAt,
		&c.Active, &c.Blocked, &notes, &activatedAt, &activatedBy, &actionCeilingOverride, &c.ExecutionVerificationEnabled,
	)
	if err != nil {
		return nil, err
	}
	if phone.Valid {
		c.Phone = phone.String
	}
	if tierStr.Valid {
		c.PlanTier = plan.NormalizeTier(plan.PlanTier(tierStr.String))
	} else {
		c.PlanTier = plan.TierSandbox
	}
	if hookURL.Valid {
		c.WebhookURL = hookURL.String
	}
	if hookSec.Valid {
		c.WebhookSecret = hookSec.String
	}
	if hookSlack.Valid {
		c.SlackWebhookURL = hookSlack.String
	}
	if theme.Valid {
		c.DashboardTheme = theme.String
	} else {
		c.DashboardTheme = "vibrant"
	}
	if pubKeyPEM.Valid {
		c.PublicKeyPEM = pubKeyPEM.String
	}
	if pubKeyID.Valid {
		c.PublicKeyID = pubKeyID.String
	}
	if notes.Valid {
		c.Notes = notes.String
	}
	if activatedAt.Valid {
		t := activatedAt.Time
		c.ActivatedAt = &t
	}
	if activatedBy.Valid {
		c.ActivatedBy = activatedBy.String
	}
	if actionCeilingOverride.Valid {
		c.ActionCeilingOverride = int(actionCeilingOverride.Int64)
	}
	return &c, nil
}

// SetActive flips the active flag and records who flipped it (admin email).
// Used by POST /api/admin/customers/{id}/activate.
func (s *Store) SetActive(customerID, adminEmail string, active bool) error {
	if active {
		_, err := s.db.Exec(
			`UPDATE customers SET active = TRUE, blocked = FALSE, activated_at = NOW(), activated_by = $1 WHERE id = $2`,
			adminEmail, customerID,
		)
		return err
	}
	_, err := s.db.Exec(`UPDATE customers SET active = FALSE WHERE id = $1`, customerID)
	return err
}

// SetBlocked is used by POST /api/admin/customers/{id}/block. A blocked
// customer's requests fast-fail at the proxy boundary before any quota /
// policy check runs.
func (s *Store) SetBlocked(customerID, adminEmail string, blocked bool) error {
	_, err := s.db.Exec(
		`UPDATE customers SET blocked = $1, notes = COALESCE(notes, '') || $2 WHERE id = $3`,
		blocked,
		fmt.Sprintf("\n[%s] blocked=%v by %s", time.Now().UTC().Format(time.RFC3339), blocked, adminEmail),
		customerID,
	)
	return err
}

// SetActionCeilingOverride bumps the per-customer hard ceiling for actions,
// overriding the tier default. 0 clears the override. Spec §1.4: needed
// before any Pro customer approaches 150k/mo so we don't lose them while the
// upgrade conversation is in flight.
func (s *Store) SetActionCeilingOverride(customerID string, ceiling int) error {
	if ceiling <= 0 {
		_, err := s.db.Exec(`UPDATE customers SET action_ceiling_override = NULL WHERE id = $1`, customerID)
		return err
	}
	_, err := s.db.Exec(`UPDATE customers SET action_ceiling_override = $1 WHERE id = $2`, ceiling, customerID)
	return err
}

// SetExecutionVerificationEnabled flips the GOV-V-01 Pro add-on flag. Hugo's
// break-glass path until Sprint 05 ships Stripe metered billing: sign the
// add-on contract → admin override → customer unlocked. Read per-request in the
// egress gate, so the flip takes effect within the session.
func (s *Store) SetExecutionVerificationEnabled(customerID string, enabled bool) error {
	_, err := s.db.Exec(`UPDATE customers SET execution_verification_enabled = $1 WHERE id = $2`, enabled, customerID)
	return err
}

// ListCustomers returns every customer for the admin dashboard listing. No
// pagination yet — the admin user base is Jimmy + Hugo at <500 customers
// realistically. Add LIMIT/OFFSET when that count moves.
func (s *Store) ListCustomers() ([]Customer, error) {
	rows, err := s.db.Query(`SELECT id FROM customers ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Customer
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			continue
		}
		c, err := s.GetCustomer(id)
		if err == nil && c != nil {
			out = append(out, *c)
		}
	}
	return out, nil
}

func (s *Store) GetUsage(customerID string) (*UsageStats, error) {
	var stats UsageStats

	err := s.db.QueryRow("SELECT COUNT(*) FROM agents WHERE customer_id = $1", customerID).Scan(&stats.AgentCount)
	if err != nil {
		return nil, err
	}

	err = s.db.QueryRow("SELECT COUNT(*) FROM policies WHERE customer_id = $1", customerID).Scan(&stats.PolicyCount)
	if err != nil {
		return nil, err
	}

	return &stats, nil
}

func (s *Store) UpsertTarget(t Target) error {
	if t.ID == "" {
		t.ID = uuid.New().String()
	}
	_, err := s.db.Exec(
		`INSERT INTO customer_targets (id, customer_id, workspace_id, name, url, webhook_secret)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 ON CONFLICT (customer_id, name) DO UPDATE SET workspace_id = EXCLUDED.workspace_id, url = EXCLUDED.url, webhook_secret = EXCLUDED.webhook_secret`,
		t.ID, t.CustomerID, database.NullString(t.WorkspaceID), t.Name, t.URL, t.WebhookSecret,
	)
	return err
}

func (s *Store) GetTarget(customerID, name string) (*Target, error) {
	var t Target
	var secret, workspaceID sql.NullString
	err := s.db.QueryRow(
		"SELECT id, customer_id, workspace_id, name, url, webhook_secret, created_at FROM customer_targets WHERE customer_id = $1 AND name = $2",
		customerID, name,
	).Scan(&t.ID, &t.CustomerID, &workspaceID, &t.Name, &t.URL, &secret, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	if workspaceID.Valid {
		t.WorkspaceID = workspaceID.String
	}
	if secret.Valid {
		t.WebhookSecret = secret.String
	}
	return &t, nil
}

func (s *Store) ListTargets(customerID string) ([]Target, error) {
	rows, err := s.db.Query(
		"SELECT id, customer_id, workspace_id, name, url, webhook_secret, created_at FROM customer_targets WHERE customer_id = $1 ORDER BY name",
		customerID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var targets []Target
	for rows.Next() {
		var t Target
		var secret, workspaceID sql.NullString
		if err := rows.Scan(&t.ID, &t.CustomerID, &workspaceID, &t.Name, &t.URL, &secret, &t.CreatedAt); err == nil {
			if workspaceID.Valid {
				t.WorkspaceID = workspaceID.String
			}
			if secret.Valid {
				t.WebhookSecret = secret.String
			}
			targets = append(targets, t)
		}
	}
	return targets, nil
}

func (s *Store) DeleteTarget(customerID, name string) error {
	_, err := s.db.Exec("DELETE FROM customer_targets WHERE customer_id = $1 AND name = $2", customerID, name)
	return err
}
