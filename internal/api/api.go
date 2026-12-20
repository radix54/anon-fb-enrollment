// Package api registers the service's HTTP routes.
package api

import (
	"encoding/json"
	"net/http"

	"github.com/radix54/anon-fb-enrollment/internal/config"
)

// Register adds every route of the service to mux.
func Register(mux *http.ServeMux, cfg config.Config) {
	_ = cfg
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/enroll/v1/me", notImplemented)    // participant role: enroll; 409 while a round is open (D5)
	mux.HandleFunc("GET /api/enroll/v1/me/key", notImplemented) // participant role: (pk_i, x_i) after each login (D27)
}

// notImplemented answers 501 with the protocol's error shape.
func notImplemented(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotImplemented)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": "not_implemented", "message": "not implemented yet"})
}
