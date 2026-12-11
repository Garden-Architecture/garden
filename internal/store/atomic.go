// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package store

import (
	"context"
	"database/sql"
	"fmt"
)

// SQLRunner is shared by a connection and a transaction. Transactions are
// borrowed only for the exact owning store; a different Ledger is independent.
type SQLRunner interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}
type transactionKey struct{}
type boundTransaction struct {
	db *sql.DB
	tx *sql.Tx
}

func transactionFor(ctx context.Context, db *sql.DB) (*sql.Tx, bool) {
	bound, ok := ctx.Value(transactionKey{}).(boundTransaction)
	return bound.tx, ok && bound.db == db && bound.tx != nil
}

func Connection(ctx context.Context, db *sql.DB) SQLRunner {
	if tx, ok := transactionFor(ctx, db); ok {
		return tx
	}
	return db
}

// ReadSnapshot binds all participating reads to one committed database snapshot.
func ReadSnapshot(ctx context.Context, db *sql.DB, work func(context.Context) error) error {
	if _, ok := transactionFor(ctx, db); ok {
		return work(ctx)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := work(context.WithValue(ctx, transactionKey{}, boundTransaction{db: db, tx: tx})); err != nil {
		return err
	}
	return tx.Commit()
}

// Atomic serialises ledger writers and shares one transaction through nested
// queries, Plan/Apply and capability stores. An error rolls back every write.
func Atomic(ctx context.Context, db *sql.DB, work func(context.Context) error) error {
	if _, ok := transactionFor(ctx, db); ok {
		return work(ctx)
	}
	if _, exists := ctx.Value(transactionKey{}).(boundTransaction); exists {
		return fmt.Errorf("cross-ledger atomic transaction is not supported")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(834197260)`); err != nil {
		return err
	}
	if err = work(context.WithValue(ctx, transactionKey{}, boundTransaction{db: db, tx: tx})); err != nil {
		return err
	}
	return tx.Commit()
}

type borrowedTx struct{ *PostgresTx }

func (t borrowedTx) Commit() error   { return nil }
func (t borrowedTx) Rollback() error { return nil }
func (t *PostgresTx) LockWrites(ctx context.Context) error {
	if bound, exists := ctx.Value(transactionKey{}).(boundTransaction); exists && bound.db != t.db {
		return fmt.Errorf("cross-ledger atomic transaction is not supported")
	}
	_, err := t.tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(834197260)`)
	return err
}

type SQLTransaction interface {
	SQLRunner
	Commit() error
	Rollback() error
}
type borrowedSQL struct{ *sql.Tx }

func (t borrowedSQL) Commit() error   { return nil }
func (t borrowedSQL) Rollback() error { return nil }
func Begin(ctx context.Context, db *sql.DB) (SQLTransaction, error) {
	if tx, ok := transactionFor(ctx, db); ok {
		return borrowedSQL{tx}, nil
	}
	if _, exists := ctx.Value(transactionKey{}).(boundTransaction); exists {
		return nil, fmt.Errorf("cross-ledger atomic transaction is not supported")
	}
	return db.BeginTx(ctx, nil)
}

// InWriteTransaction pins planning reads and verification to the same writer lock.
func (s *PostgresStore) InWriteTransaction(ctx context.Context, work func(context.Context) error) error {
	return Atomic(ctx, s.db, work)
}
