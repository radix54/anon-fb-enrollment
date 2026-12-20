// Command anon-fb-enrollment generates, wraps and hands out Participants' LSAG
// keys (D1). It migrates the enrollment schema, then serves HTTP on ADDR.
package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/radix54/anon-fb-enrollment/internal/api"
	"github.com/radix54/anon-fb-enrollment/internal/config"
	"github.com/radix54/anon-fb-enrollment/internal/store"
	"github.com/radix54/anon-fb-enrollment/migrations"
	"github.com/radix54/anon-fb-service/db"
	"github.com/radix54/anon-fb-service/httpx"
	"github.com/radix54/anon-fb-service/logx"
	"github.com/radix54/anon-fb-service/migrate"
	"github.com/radix54/anon-fb-service/secret"
	"github.com/radix54/authkit"
	"github.com/radix54/crypto-envelope/wrap"
)

func main() {
	slog.SetDefault(logx.New(os.Stdout, "addr", "migrations", "step", "err"))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// run starts the service and returns when it stops.
func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	kS, err := secret.ReadKey(cfg.KSFile, wrap.KeySize)
	if err != nil {
		return err
	}
	defer clear(kS)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := db.Open(ctx, cfg.DB)
	if err != nil {
		return err
	}
	defer pool.Close()
	n, err := migrate.Up(ctx, pool, "enrollment", migrations.Files)
	if err != nil {
		return err
	}
	slog.Info("schema migrated", "migrations", n)

	mux := http.NewServeMux()
	api.Register(mux, store.New(pool), kS, authkit.NewVerifier(ctx, cfg.OIDC))
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	slog.Info("listening", "addr", cfg.Addr)
	return httpx.Serve(ctx, ln, mux, slog.NewLogLogger(slog.Default().Handler(), slog.LevelError))
}
