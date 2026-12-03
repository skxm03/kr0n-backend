package repository

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TxRunner executes a function inside a single database transaction propagated via ctx.
// When nested inside an already-active transaction in ctx, WithTx reuses that transaction
// so outer coordinators control commit/rollback atomically.
type TxRunner interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
}

type txContextKey struct{}

func withTx(ctx context.Context, tx pgx.Tx) context.Context {
	return context.WithValue(ctx, txContextKey{}, tx)
}

func txFromContext(ctx context.Context) pgx.Tx {
	if ctx == nil {
		return nil
	}
	tx, _ := ctx.Value(txContextKey{}).(pgx.Tx)
	return tx
}

type dbQuerier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func querierFromContext(ctx context.Context, pool *pgxpool.Pool) dbQuerier {
	if tx := txFromContext(ctx); tx != nil {
		return tx
	}
	return pool
}

// beginTxOrReuse returns an existing transaction from ctx (owned=false) or starts a new
// ReadCommitted transaction on pool (owned=true). Callers must only Commit/Rollback when owned is true.
func beginTxOrReuse(ctx context.Context, pool *pgxpool.Pool) (pgx.Tx, bool, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, false, nil
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, false, fmt.Errorf("begin transaction: %w", err)
	}
	return tx, true, nil
}

// beginTxOrSavepoint starts a PostgreSQL SAVEPOINT when a transaction is already active in ctx,
// or begins a new top-level ReadCommitted transaction on pool. Callers can safely Commit/Rollback
// the returned pgx.Tx in both cases (savepoint release/rollback vs top-level commit/rollback).
func beginTxOrSavepoint(ctx context.Context, pool *pgxpool.Pool) (pgx.Tx, error) {
	if outer := txFromContext(ctx); outer != nil {
		sp, err := outer.Begin(ctx)
		if err != nil {
			return nil, fmt.Errorf("begin savepoint: %w", err)
		}
		return sp, nil
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("begin transaction: %w", err)
	}
	return tx, nil
}

// PostgresTxRunner implements TxRunner backed by a pgxpool.Pool.
type PostgresTxRunner struct {
	pool *pgxpool.Pool
}

// NewPostgresTxRunner creates a new PostgresTxRunner.
func NewPostgresTxRunner(pool *pgxpool.Pool) *PostgresTxRunner {
	return &PostgresTxRunner{pool: pool}
}

// WithTx runs fn inside a single ReadCommitted transaction propagated via ctx.
func (r *PostgresTxRunner) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if txFromContext(ctx) != nil {
		return fn(ctx)
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := fn(withTx(ctx, tx)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}
