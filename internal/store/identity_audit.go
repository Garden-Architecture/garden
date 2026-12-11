package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// IdentityCandidate describes one Ledger-qualified identity to audit. An
// absence is only absence from this Ledger's retained authoritative history
// at the returned position; it is not a reservation or a grant to import.
type IdentityCandidate struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}
type IdentityAuditEntry struct {
	IdentityCandidate
	SeenInHistory bool `json:"seenInHistory"`
}
type IdentityAudit struct {
	Position int64                `json:"position"`
	Entries  []IdentityAuditEntry `json:"entries"`
}

// AuditIdentities reads immutable operation history in one repeatable-read
// snapshot. Callers must independently authorize disclosure of identity
// existence; this low-level store method grants no participant authority.
func (s *PostgresStore) AuditIdentities(ctx context.Context, candidates []IdentityCandidate) (IdentityAudit, error) {
	var result IdentityAudit
	if len(candidates) == 0 || len(candidates) > 512 {
		return result, fmt.Errorf("invalid identity audit size")
	}
	seen := map[IdentityCandidate]bool{}
	for _, c := range candidates {
		if (c.Kind != "node" && c.Kind != "link" && c.Kind != "material") || strings.TrimSpace(c.ID) == "" || len(c.ID) > 512 || seen[c] {
			return result, fmt.Errorf("invalid identity audit candidate")
		}
		seen[c] = true
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0) FROM operations`).Scan(&result.Position); err != nil {
		return IdentityAudit{}, err
	}
	result.Entries = make([]IdentityAuditEntry, 0, len(candidates))
	fields := map[string][2]string{"node": {"CreateNode", "node_id"}, "link": {"CreateLink", "link_id"}, "material": {"CreateMaterial", "material_id"}}
	for _, c := range candidates {
		kind, key := fields[c.Kind][0], fields[c.Kind][1]
		filter, _ := json.Marshal([]map[string]interface{}{{"kind": kind, "payload": map[string]interface{}{key: c.ID}}})
		var exists bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM operations WHERE seq <= $1 AND changes_json @> $2::jsonb)`, result.Position, string(filter)).Scan(&exists); err != nil {
			return IdentityAudit{}, err
		}
		result.Entries = append(result.Entries, IdentityAuditEntry{IdentityCandidate: c, SeenInHistory: exists})
	}
	if err = tx.Commit(); err != nil {
		return IdentityAudit{}, err
	}
	return result, nil
}
