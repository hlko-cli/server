// Package supervisor keeps the HTTP listener in step with the database: it
// opens the local port once an account exists and closes it again if the
// account is removed. Until then the process just waits.
package supervisor

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/saumyadip/hlko-server/internal/api"
	"github.com/saumyadip/hlko-server/internal/config"
	"github.com/saumyadip/hlko-server/internal/store"
)

// Run blocks until ctx is cancelled.
func Run(ctx context.Context, cfg config.Config, st *store.Store, log *slog.Logger) error {
	handler := api.New(st, cfg, log).Handler()
	var srv *http.Server
	var lastTry time.Time
	var waitLogged bool

	stop := func() {
		if srv == nil {
			return
		}
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(sctx)
		cancel()
		srv = nil
	}
	defer stop()

	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	purge := time.NewTicker(time.Hour)
	defer purge.Stop()

	for {
		acct, err := st.Account(ctx)
		switch {
		case err != nil:
			log.Error("read account", "err", err)
		case acct != nil && srv == nil && time.Since(lastTry) > 10*time.Second:
			lastTry = time.Now()
			s, err := start(cfg, handler, log)
			if err != nil {
				log.Error("could not open the port", "listen", cfg.Listen, "err", err)
			} else {
				srv, waitLogged = s, false
			}
		case acct == nil && srv != nil:
			log.Info("account removed: closing the port")
			stop()
		case acct == nil && !waitLogged:
			log.Info("no account yet: the port stays closed. Create one with: sudo hlko-server --login")
			waitLogged = true
		}

		select {
		case <-ctx.Done():
			return nil
		case <-purge.C:
			_ = st.PurgeExpired(ctx)
		case <-tick.C:
		}
	}
}

func start(cfg config.Config, handler http.Handler, log *slog.Logger) (*http.Server, error) {
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server stopped", "err", err)
		}
	}()
	log.Info("listening", "addr", cfg.Listen, "note", "plain HTTP on localhost: put cloudflared in front for the domain and HTTPS")
	return srv, nil
}
