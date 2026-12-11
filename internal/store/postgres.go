// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"garden.local/architecture/internal/domain"
	_ "github.com/lib/pq"
)

// PostgresStore implements Store using Postgres
type PostgresStore struct {
	db *sql.DB
}

// DB exposes the connection to local capability stores. It is intentionally
// limited to the concrete Postgres implementation; core ledger interfaces stay
// independent of authentication and People concerns.
func (s *PostgresStore) DB() *sql.DB { return s.db }

// NewPostgresStore creates a new Postgres store
func NewPostgresStore(dbURL string) (*PostgresStore, error) {
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	return &PostgresStore{db: db}, nil
}

// Close closes the database connection
func (s *PostgresStore) Close() error {
	return s.db.Close()
}

// OpenTx opens a new transaction
func (s *PostgresStore) OpenTx(ctx context.Context) (Tx, error) {
	if tx, ok := transactionFor(ctx, s.db); ok {
		return borrowedTx{&PostgresTx{tx: tx, db: s.db}}, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	return &PostgresTx{tx: tx, db: s.db}, nil
}

// GetNextSeq returns the next sequence number
func (s *PostgresStore) GetNextSeq(ctx context.Context) (int64, error) {
	var seq int64
	err := Connection(ctx, s.db).QueryRowContext(ctx, "SELECT COALESCE(MAX(seq), 0) + 1 FROM operations").Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("failed to get next seq: %w", err)
	}
	return seq, nil
}

// ResolveAsOf resolves an AsOf to a sequence number
func (s *PostgresStore) ResolveAsOf(ctx context.Context, asof domain.AsOf) (int64, error) {
	if asof.Seq != nil && asof.Time != nil {
		return 0, fmt.Errorf("choose a position or recorded time, not both")
	}
	if asof.Seq != nil {
		if *asof.Seq < 0 {
			return 0, fmt.Errorf("negative Ledger position")
		}
		return *asof.Seq, nil
	}
	if asof.Time != nil {
		if asof.Time.IsZero() {
			return 0, fmt.Errorf("recorded time required")
		}
		var unknown bool
		if err := Connection(ctx, s.db).QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM (SELECT recorded_at, lag(recorded_at) OVER (ORDER BY seq) AS previous FROM operations) AS ordered WHERE recorded_at IS NULL OR recorded_at < previous)`).Scan(&unknown); err != nil {
			return 0, err
		}
		if unknown {
			return 0, fmt.Errorf("recorded-time query unavailable: timestamps missing or inconsistent with Ledger order")
		}
		var seq int64
		err := Connection(ctx, s.db).QueryRowContext(ctx,
			"SELECT COALESCE(MAX(seq), 0) FROM operations WHERE recorded_at <= $1",
			*asof.Time,
		).Scan(&seq)
		if err != nil {
			return 0, fmt.Errorf("failed to resolve asof time: %w", err)
		}
		return seq, nil
	}
	// If neither is set, return latest seq
	var seq int64
	err := Connection(ctx, s.db).QueryRowContext(ctx, "SELECT COALESCE(MAX(seq), 0) FROM operations").Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("failed to get latest seq: %w", err)
	}
	return seq, nil
}

// GetNodeProjectionSeq returns the sequence of the latest projected node write.
func (s *PostgresStore) GetNodeProjectionSeq(ctx context.Context, nodeID string) (int64, error) {
	var seq int64
	if err := Connection(ctx, s.db).QueryRowContext(ctx,
		"SELECT created_seq FROM nodes WHERE node_id = $1 AND retired_seq IS NULL",
		nodeID,
	).Scan(&seq); err != nil {
		return 0, fmt.Errorf("get node projection sequence: %w", err)
	}
	return seq, nil
}

// GetLinkProjectionSeq returns the sequence of the latest active link write.
func (s *PostgresStore) GetLinkProjectionSeq(ctx context.Context, linkID string) (int64, error) {
	var seq int64
	if err := Connection(ctx, s.db).QueryRowContext(ctx,
		"SELECT created_seq FROM links WHERE link_id = $1 AND retired_seq IS NULL",
		linkID,
	).Scan(&seq); err != nil {
		return 0, fmt.Errorf("get link projection sequence: %w", err)
	}
	return seq, nil
}

// GetActivePolicySet retrieves the active policy set for a namespace.
// Exact namespace_id match is tried first; if none, the longest prefix match is used
// (e.g. namespace_id "FinLedger" applies to "FinLedger:/Kesteron/Treasury").
func (s *PostgresStore) GetActivePolicySet(ctx context.Context, namespaceID string) (*domain.PolicySet, error) {
	var policySet domain.PolicySet
	var createdAt time.Time
	var retiredSeq sql.NullInt64

	err := Connection(ctx, s.db).QueryRowContext(ctx,
		`SELECT policy_set_id, namespace_id, policy_yaml, policy_hash, created_at, created_seq, retired_seq
		 FROM policy_sets
		 WHERE is_active = TRUE AND retired_seq IS NULL
		   AND (namespace_id = $1 OR $1 LIKE namespace_id || ':%' OR $1 LIKE namespace_id || '/%')
		 ORDER BY length(namespace_id) DESC
		 LIMIT 1`,
		namespaceID,
	).Scan(&policySet.ID, &policySet.NamespaceID, &policySet.PolicyYAML, &policySet.PolicyHash, &createdAt, &policySet.CreatedSeq, &retiredSeq)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil // No active policy set is valid
		}
		return nil, fmt.Errorf("failed to get active policy set: %w", err)
	}

	policySet.CreatedAt = createdAt

	if retiredSeq.Valid {
		policySet.RetiredSeq = &retiredSeq.Int64
	}

	return &policySet, nil
}

// CreateNamespace creates a namespace
func (s *PostgresStore) CreateNamespace(ctx context.Context, namespace domain.Namespace) error {
	_, err := Connection(ctx, s.db).ExecContext(ctx,
		`INSERT INTO namespaces (namespace_id, name)
		 VALUES ($1, $2)
		 ON CONFLICT (namespace_id) DO NOTHING`,
		namespace.ID, namespace.Name,
	)
	if err != nil {
		return fmt.Errorf("failed to create namespace: %w", err)
	}
	return nil
}

// PostgresTx implements Tx using Postgres
type PostgresTx struct {
	tx *sql.Tx
	db *sql.DB
}

// Commit commits the transaction
func (t *PostgresTx) Commit() error {
	return t.tx.Commit()
}

// Rollback rolls back the transaction
func (t *PostgresTx) Rollback() error {
	return t.tx.Rollback()
}

// RequiredValidator is checked inside each write transaction. Older schemas
// without the binding table remain legacy; they cannot be used as a bound
// Product service until explicitly provisioned.
func (t *PostgresTx) RequiredValidator(ctx context.Context) (string, error) {
	var exists bool
	if err := t.tx.QueryRowContext(ctx, `SELECT to_regclass('garden_ledger_identity') IS NOT NULL`).Scan(&exists); err != nil {
		return "", err
	}
	if !exists {
		return "", nil
	}
	var validator string
	err := t.tx.QueryRowContext(ctx, `SELECT validator_id FROM garden_ledger_identity WHERE singleton`).Scan(&validator)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var active sql.NullString
	err = t.tx.QueryRowContext(ctx, `SELECT change->'payload'->>'to' FROM operations, jsonb_array_elements(changes_json) AS change WHERE change->>'kind' = 'ActivateValidator' ORDER BY seq DESC LIMIT 1`).Scan(&active)
	if err != nil && err != sql.ErrNoRows {
		return "", err
	}
	if active.Valid {
		return active.String, nil
	}
	return validator, nil
}
