// Package api serves enrollment-service's routes: the explicit enrollment
// request, refused while a round is open (D5), and the key handout after each
// login (D27). Every route needs the participant role.
package api

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/anon-fb-service/httpx"
	"github.com/radix54/authkit"
	"github.com/radix54/crypto-envelope/wrap"
	"github.com/radix54/crypto-lrs/lsag"
)

// KeyVersion is the version of k_S this deployment wraps with, stored in every
// row. Rotating k_S means rewrapping every row offline and raising it.
const KeyVersion = 1

var (
	// ErrEnrolled means the subject already has a key row.
	ErrEnrolled = errors.New("api: subject already enrolled")
	// ErrNotEnrolled means the subject has no key row.
	ErrNotEnrolled = errors.New("api: subject not enrolled")
)

// Key is one row of enrollment.participant_keys. Wrapped is x_i sealed under
// k_S with the AAD protocol.SecretKeyAAD(Sub, PublicKey); Nonce is the wrap
// nonce, kept in its own column.
type Key struct {
	Sub        string
	PublicKey  []byte
	Nonce      []byte
	Wrapped    []byte
	KeyVersion int
}

// Store is the database side of the handlers.
type Store interface {
	// RoundOpen reports whether a round is open, through rounds.open_round.
	RoundOpen(ctx context.Context) (bool, error)
	// Insert stores a new row, or returns ErrEnrolled if Sub has one.
	Insert(ctx context.Context, k Key) error
	// Get returns sub's row, or ErrNotEnrolled.
	Get(ctx context.Context, sub string) (Key, error)
}

// handler holds what the routes share. kS is k_S, wrap.KeySize bytes.
type handler struct {
	store Store
	kS    []byte
}

// Register adds the service's routes to mux. v checks bearer tokens.
func Register(mux *http.ServeMux, store Store, kS []byte, v authkit.Verifier) {
	h := &handler{store: store, kS: kS}
	participant := authkit.RequireRole(v, authkit.RoleParticipant)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("POST /api/enroll/v1/me", participant(http.HandlerFunc(h.enroll)))
	mux.Handle("GET /api/enroll/v1/me/key", participant(http.HandlerFunc(h.key)))
}

// enroll creates the caller's LSAG keypair and stores x_i wrapped under k_S
// (enrollment steps 3 and 4). It answers 409 while a round is open or if the
// caller is already enrolled.
func (h *handler) enroll(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	claims, _ := authkit.FromContext(ctx)
	open, err := h.store.RoundOpen(ctx)
	if err != nil {
		internal(w, "read open round", err)
		return
	}
	if open {
		httpx.WriteError(w, http.StatusConflict, protocol.CodeRoundIsOpen, "enrollment is closed while a round is open")
		return
	}
	pk, sk, err := lsag.Scheme{}.GenerateKey()
	if err != nil {
		internal(w, "generate key", err)
		return
	}
	defer clear(sk)
	sealed, err := wrap.Seal(h.kS, sk, protocol.SecretKeyAAD(claims.Subject, pk))
	if err != nil {
		internal(w, "wrap key", err)
		return
	}
	k := Key{
		Sub:        claims.Subject,
		PublicKey:  pk,
		Nonce:      sealed[:wrap.NonceSize],
		Wrapped:    sealed[wrap.NonceSize:],
		KeyVersion: KeyVersion,
	}
	if err := h.store.Insert(ctx, k); err != nil {
		if errors.Is(err, ErrEnrolled) {
			httpx.WriteError(w, http.StatusConflict, protocol.CodeEnrolled, "already enrolled")
			return
		}
		internal(w, "store key", err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, protocol.EnrollResponse{PublicKey: pk})
}

// key returns the caller's (pk_i, x_i) (enrollment step 5). The AAD binds the
// row to its subject and public key, so a copied or edited row fails to open.
func (h *handler) key(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	claims, _ := authkit.FromContext(ctx)
	k, err := h.store.Get(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, ErrNotEnrolled) {
			httpx.WriteError(w, http.StatusNotFound, protocol.CodeNotFound, "not enrolled")
			return
		}
		internal(w, "read key", err)
		return
	}
	if k.KeyVersion != KeyVersion {
		internal(w, "read key", errors.New("row wrapped under another version of k_S"))
		return
	}
	sealed := bytes.Join([][]byte{k.Nonce, k.Wrapped}, nil)
	sk, err := wrap.Open(h.kS, sealed, protocol.SecretKeyAAD(claims.Subject, k.PublicKey))
	if err != nil {
		internal(w, "unwrap key", err)
		return
	}
	defer clear(sk)
	httpx.WriteJSON(w, http.StatusOK, protocol.KeyResponse{PublicKey: k.PublicKey, SecretKey: sk})
}

// internal logs a failed step, without the caller's identity, and answers 500.
func internal(w http.ResponseWriter, step string, err error) {
	slog.Error("request failed", "step", step, "err", err)
	httpx.InternalError(w)
}
