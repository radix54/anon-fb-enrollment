package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/authkit"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// fakeVerifier accepts the tokens in its map and nothing else.
type fakeVerifier map[string]*authkit.Claims

func (v fakeVerifier) Verify(_ context.Context, raw string) (*authkit.Claims, error) {
	if c, ok := v[raw]; ok {
		return c, nil
	}
	return nil, authkit.ErrUnauthenticated
}

// fakeStore keeps rows in memory; err, if set, fails every call.
type fakeStore struct {
	open bool
	rows map[string]Key
	err  error
}

func (s *fakeStore) RoundOpen(context.Context) (bool, error) { return s.open, s.err }

func (s *fakeStore) Insert(_ context.Context, k Key) error {
	if s.err != nil {
		return s.err
	}
	if _, ok := s.rows[k.Sub]; ok {
		return ErrEnrolled
	}
	s.rows[k.Sub] = k
	return nil
}

func (s *fakeStore) Get(_ context.Context, sub string) (Key, error) {
	if s.err != nil {
		return Key{}, s.err
	}
	k, ok := s.rows[sub]
	if !ok {
		return Key{}, ErrNotEnrolled
	}
	return k, nil
}

// testService is the service under test: its routes, store and k_S.
type testService struct {
	mux   *http.ServeMux
	store *fakeStore
}

// token returns an unsigned JWT-shaped test token for name. Its header names
// EdDSA, so it passes authkit's algorithm check; the fake verifier then decides
// who it is. Real token checks are tested in authkit.
func token(name string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"EdDSA","typ":"JWT"}`)) + "." + enc([]byte(name)) + ".c2ln"
}

func newTestService(t *testing.T) *testService {
	t.Helper()
	v := fakeVerifier{
		token("alice"): {Subject: "alice", Roles: []string{authkit.RoleParticipant}},
		token("bob"):   {Subject: "bob", Roles: []string{authkit.RoleParticipant}},
		token("eve"):   {Subject: "eve", Roles: []string{authkit.RoleEvaluator}},
	}
	s := &testService{mux: http.NewServeMux(), store: &fakeStore{rows: map[string]Key{}}}
	Register(s.mux, s.store, bytes.Repeat([]byte{7}, 32), v)
	return s
}

// do sends a request, with the test token of user unless user is empty, and
// returns the recorder.
func (s *testService) do(method, path, user string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if user != "" {
		req.Header.Set("Authorization", "Bearer "+token(user))
	}
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	return rec
}

// decodeBody decodes a JSON response body into v.
func decodeBody(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
}

// errorCode returns the code of an APIError response.
func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e protocol.APIError
	decodeBody(t, rec, &e)
	return e.Code
}

// keypairMatches reports whether sk signs for pk: a signature over the ring
// {pk} verifies only if sk is pk's secret key.
func keypairMatches(t *testing.T, pk, sk []byte) bool {
	t.Helper()
	ring, err := lrs.NewRing([][]byte{pk}, len(pk))
	if err != nil {
		t.Fatal(err)
	}
	scope := lrs.Scope(protocol.TagLink, make([]byte, protocol.RoundIDSize))
	sig, err := lsag.Scheme{}.Sign([]byte("m"), ring, scope, 0, sk)
	if err != nil {
		return false
	}
	_, err = lsag.Scheme{}.Verify([]byte("m"), ring, scope, sig)
	return err == nil
}

func TestHealthz(t *testing.T) {
	s := newTestService(t)
	if rec := s.do(http.MethodGet, "/healthz", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestEnrollThenKey(t *testing.T) {
	s := newTestService(t)
	rec := s.do(http.MethodPost, "/api/enroll/v1/me", "alice")
	if rec.Code != http.StatusCreated {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	var enrolled protocol.EnrollResponse
	decodeBody(t, rec, &enrolled)

	row := s.store.rows["alice"]
	if !bytes.Equal(row.PublicKey, enrolled.PublicKey) || len(row.Nonce) != 12 || len(row.Wrapped) != 32+16 || row.KeyVersion != KeyVersion {
		t.Fatalf("stored row = %+v", row)
	}

	rec = s.do(http.MethodGet, "/api/enroll/v1/me/key", "alice")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("key: %d %v", rec.Code, rec.Header())
	}
	var key protocol.KeyResponse
	decodeBody(t, rec, &key)
	if !bytes.Equal(key.PublicKey, enrolled.PublicKey) || !keypairMatches(t, key.PublicKey, key.SecretKey) {
		t.Fatal("the handed-out key does not match the enrolled public key")
	}
	if bytes.Contains(row.Wrapped, key.SecretKey) {
		t.Fatal("x_i is stored in the clear")
	}

	// A second login gets the same key (PLAN 19).
	var again protocol.KeyResponse
	decodeBody(t, s.do(http.MethodGet, "/api/enroll/v1/me/key", "alice"), &again)
	if !bytes.Equal(again.PublicKey, key.PublicKey) || !bytes.Equal(again.SecretKey, key.SecretKey) {
		t.Fatal("two GET calls returned different keys")
	}
}

func TestEnrollRefusedWhileRoundOpen(t *testing.T) {
	s := newTestService(t)
	s.store.open = true
	rec := s.do(http.MethodPost, "/api/enroll/v1/me", "alice")
	if rec.Code != http.StatusConflict || errorCode(t, rec) != protocol.CodeRoundIsOpen {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(s.store.rows) != 0 {
		t.Fatal("a key was stored while a round is open")
	}
}

func TestEnrollTwice(t *testing.T) {
	s := newTestService(t)
	s.do(http.MethodPost, "/api/enroll/v1/me", "alice")
	first := s.store.rows["alice"]
	rec := s.do(http.MethodPost, "/api/enroll/v1/me", "alice")
	if rec.Code != http.StatusConflict || errorCode(t, rec) != protocol.CodeEnrolled {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if !bytes.Equal(s.store.rows["alice"].PublicKey, first.PublicKey) {
		t.Fatal("a second enrollment replaced the key")
	}
}

func TestKeyNotEnrolled(t *testing.T) {
	s := newTestService(t)
	rec := s.do(http.MethodGet, "/api/enroll/v1/me/key", "alice")
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != protocol.CodeNotFound {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// TestCopiedRowFailsToUnwrap covers PLAN 19: the AAD binds a row to its
// subject and public key, so moving or editing rows gives no key away.
func TestCopiedRowFailsToUnwrap(t *testing.T) {
	s := newTestService(t)
	s.do(http.MethodPost, "/api/enroll/v1/me", "alice")
	s.do(http.MethodPost, "/api/enroll/v1/me", "bob")
	alice, bob := s.store.rows["alice"], s.store.rows["bob"]

	copied := alice
	copied.Sub = "bob"
	s.store.rows["bob"] = copied
	if rec := s.do(http.MethodGet, "/api/enroll/v1/me/key", "bob"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("alice's row under bob: %d %s", rec.Code, rec.Body)
	}

	swapped := bob
	swapped.PublicKey = alice.PublicKey
	s.store.rows["bob"] = swapped
	if rec := s.do(http.MethodGet, "/api/enroll/v1/me/key", "bob"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("bob's row with alice's public key: %d %s", rec.Code, rec.Body)
	}
}

func TestKeyFromAnotherKeyVersion(t *testing.T) {
	s := newTestService(t)
	s.do(http.MethodPost, "/api/enroll/v1/me", "alice")
	row := s.store.rows["alice"]
	row.KeyVersion = KeyVersion + 1
	s.store.rows["alice"] = row
	if rec := s.do(http.MethodGet, "/api/enroll/v1/me/key", "alice"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestRoutesNeedTheParticipantRole(t *testing.T) {
	s := newTestService(t)
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/api/enroll/v1/me"},
		{http.MethodGet, "/api/enroll/v1/me/key"},
	} {
		if rec := s.do(route.method, route.path, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a token: %d", route.method, route.path, rec.Code)
		}
		if rec := s.do(route.method, route.path, "forged"); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s with a bad token: %d", route.method, route.path, rec.Code)
		}
		if rec := s.do(route.method, route.path, "eve"); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s as an evaluator: %d", route.method, route.path, rec.Code)
		}
	}
}

func TestStoreFailures(t *testing.T) {
	s := newTestService(t)
	s.store.err = errors.New("database down")
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/api/enroll/v1/me"},
		{http.MethodGet, "/api/enroll/v1/me/key"},
	} {
		if rec := s.do(route.method, route.path, "alice"); rec.Code != http.StatusInternalServerError {
			t.Errorf("%s %s: %d", route.method, route.path, rec.Code)
		}
	}
}
