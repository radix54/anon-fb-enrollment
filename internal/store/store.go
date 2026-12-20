// Package store is enrollment-service's PostgreSQL side. It reads and writes
// enrollment.participant_keys as enroll_svc, and reads rounds.open_round, the
// only object outside its schema it may see. anon-fb's integration tests run
// it against a real database.
package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/radix54/anon-fb-enrollment/internal/api"
)

// Store implements api.Store on a connection pool.
type Store struct {
	pool *pgxpool.Pool
}

var _ api.Store = (*Store)(nil)

// New returns a Store that uses pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// RoundOpen implements api.Store.
func (s *Store) RoundOpen(ctx context.Context) (bool, error) {
	var open bool
	err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM rounds.open_round)").Scan(&open)
	return open, err
}

// Insert implements api.Store. The primary key on sub turns a second
// enrollment into ErrEnrolled.
func (s *Store) Insert(ctx context.Context, k api.Key) error {
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO enrollment.participant_keys (sub, pk, nonce, sk_wrapped, key_version)
		 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (sub) DO NOTHING`,
		k.Sub, k.PublicKey, k.Nonce, k.Wrapped, k.KeyVersion)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return api.ErrEnrolled
	}
	return nil
}

// Get implements api.Store.
func (s *Store) Get(ctx context.Context, sub string) (api.Key, error) {
	k := api.Key{Sub: sub}
	err := s.pool.QueryRow(ctx,
		"SELECT pk, nonce, sk_wrapped, key_version FROM enrollment.participant_keys WHERE sub = $1", sub).
		Scan(&k.PublicKey, &k.Nonce, &k.Wrapped, &k.KeyVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Key{}, api.ErrNotEnrolled
	}
	if err != nil {
		return api.Key{}, err
	}
	return k, nil
}
