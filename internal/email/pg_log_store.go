package email

import (
	"database/sql"
	"time"
)

// PgLogStore writes one row per email send attempt to `email_log`. Constructed
// in BuildProxyHandler; injected into every Dispatcher impl. The Insert path
// is fail-soft: a DB hiccup logs but never panics — losing a row is not worth
// crashing the caller's request.
type PgLogStore struct {
	db *sql.DB
}

func NewPgLogStore(db *sql.DB) *PgLogStore { return &PgLogStore{db: db} }

func (s *PgLogStore) Insert(row LogRow) error {
	if s == nil || s.db == nil {
		return nil
	}
	var sentAt sql.NullTime
	if row.SentAt != nil {
		sentAt = sql.NullTime{Time: *row.SentAt, Valid: true}
	}
	_, err := s.db.Exec(
		`INSERT INTO email_log (id, customer_id, user_id, event_type, recipient, status, sent_at, error_text, postmark_message_id, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		row.ID,
		nullStr(row.CustomerID),
		nullStr(row.UserID),
		string(row.EventType),
		row.Recipient,
		row.Status,
		sentAt,
		nullStr(row.ErrorText),
		nullStr(row.PostmarkMessageID),
		time.Now().UTC(),
	)
	return err
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}
