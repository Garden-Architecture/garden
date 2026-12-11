package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"garden.local/architecture/internal/replayguard"
)

var ErrDPoPProofReplay = replayguard.ErrReplay

// DPoPReplayStore shares replay reservations through the target Ledger's
// database. The caller supplies the Ledger's clock; any database failure is
// returned so authentication can fail closed.
type DPoPReplayStore struct {
	db *sql.DB
}

func NewDPoPReplayStore(store *PostgresStore) *DPoPReplayStore {
	if store == nil {
		return nil
	}
	return &DPoPReplayStore{db: store.DB()}
}

func (s *DPoPReplayStore) ClaimDPoPProof(ctx context.Context, proofID string, now, expires time.Time) error {
	if s == nil || s.db == nil || ctx == nil || proofID == "" || len(proofID) > 128 || now.IsZero() || !expires.After(now) {
		return fmt.Errorf("DPoP replay store unavailable")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("DPoP replay store: %w", err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM dpop_proof_replay WHERE expires_at <= $1`, now.UTC()); err != nil {
		return fmt.Errorf("DPoP replay store: %w", err)
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO dpop_proof_replay (proof_id, expires_at) VALUES ($1, $2) ON CONFLICT (proof_id) DO NOTHING`, proofID, expires.UTC())
	if err != nil {
		return fmt.Errorf("DPoP replay store: %w", err)
	}
	claimed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("DPoP replay store: %w", err)
	}
	if claimed != 1 {
		return ErrDPoPProofReplay
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("DPoP replay store: %w", err)
	}
	return nil
}
