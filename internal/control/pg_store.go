package control

import (
	"database/sql"
	"fmt"

	"github.com/onkernel/kernel/internal/policy"
)

type Store interface {
	CheckLimits(agentID string, cg *policy.ControlGroup) (bool, error)
	RecordAction(agentID string, action string, amount float64) error
}

type PgControlStore struct {
	db *sql.DB
}

func NewPgControlStore(db *sql.DB) *PgControlStore {
	return &PgControlStore{db: db}
}

func (s *PgControlStore) CheckLimits(agentID string, cg *policy.ControlGroup) (bool, error) {
	if cg == nil {
		return true, nil
	}

	// 1. Check Quota (Rate Limit)
	if cg.Quota.MaxRequests > 0 {
		var count int
		query := fmt.Sprintf("SELECT COUNT(*) FROM agent_ledger WHERE agent_id = $1 AND created_at > NOW() - INTERVAL '%d seconds'", cg.Quota.WindowSeconds)
		err := s.db.QueryRow(query, agentID).Scan(&count)
		if err != nil {
			return false, err
		}
		if count >= cg.Quota.MaxRequests {
			return false, fmt.Errorf("quota_exceeded: %d/%d requests", count, cg.Quota.MaxRequests)
		}
	}

	// 2. Check Budget
	if cg.Budget.MaxAmount > 0 {
		var total float64
		query := "SELECT COALESCE(SUM(amount), 0) FROM agent_ledger WHERE agent_id = $1 AND created_at > CURRENT_DATE"
		err := s.db.QueryRow(query, agentID).Scan(&total)
		if err != nil {
			return false, err
		}
		if total >= cg.Budget.MaxAmount {
			return false, fmt.Errorf("budget_exceeded: %.2f/%s%.2f used", total, cg.Budget.Currency, cg.Budget.MaxAmount)
		}
	}

	return true, nil
}

func (s *PgControlStore) RecordAction(agentID string, action string, amount float64) error {
	_, err := s.db.Exec("INSERT INTO agent_ledger (agent_id, action, amount) VALUES ($1, $2, $3)", agentID, action, amount)
	return err
}
