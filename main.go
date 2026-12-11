package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const (
	version    = "1.0.0"
	apiVersion = 1
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig()
	if err != nil {
		log.Error("configuration error", "err", err.Error())
		os.Exit(1)
	}
	db, err := openDB(cfg.DataDir)
	if err != nil {
		log.Error("database error", "err", err.Error())
		os.Exit(1)
	}
	defer db.Close()

	a := &App{cfg: cfg, db: db, log: log, rl: newLimiter(), hashSem: make(chan struct{}, 4)}
	a.dummy = hashPasswordRaw("dummy-password-for-timing")
	if cfg.Mail.Driver == "log" {
		a.mailer = logMailer{log}
	} else {
		a.mailer = smtpMailer{cfg.Mail}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.wrap(a.health))
	mux.HandleFunc("GET /v1/info", a.wrap(a.info))

	mux.HandleFunc("POST /v1/auth/register/start", a.wrap(a.registerStart))
	mux.HandleFunc("POST /v1/auth/register/verify", a.wrap(a.registerVerify))
	mux.HandleFunc("POST /v1/auth/register/complete", a.wrap(a.registerComplete))
	mux.HandleFunc("POST /v1/auth/login", a.wrap(a.login))
	mux.HandleFunc("POST /v1/auth/login/verify", a.wrap(a.loginVerify))
	mux.HandleFunc("GET /v1/auth/session", a.authed(a.sessionInfo))
	mux.HandleFunc("POST /v1/auth/logout", a.authed(a.logout))
	mux.HandleFunc("POST /v1/auth/logout-all", a.authed(a.logoutAll))
	mux.HandleFunc("GET /v1/sessions", a.authed(a.listSessions))
	mux.HandleFunc("DELETE /v1/sessions/{id}", a.authed(a.deleteSession))

	mux.HandleFunc("GET /v1/vault", a.authed(a.getVault))
	mux.HandleFunc("POST /v1/account/password", a.authed(a.changePassword))

	mux.HandleFunc("GET /v1/servers", a.authed(a.listServers))
	mux.HandleFunc("POST /v1/servers", a.authed(a.createServer))
	mux.HandleFunc("GET /v1/servers/{id}", a.authed(a.getServer))
	mux.HandleFunc("PUT /v1/servers/{id}", a.authed(a.updateServer))
	mux.HandleFunc("DELETE /v1/servers/{id}", a.authed(a.deleteServer))
	mux.HandleFunc("/", a.wrap(func(w http.ResponseWriter, r *http.Request) error { return errNotFound }))

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           a.middleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go a.janitor(ctx)

	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	log.Info("starting", "addr", cfg.Addr, "env", cfg.Env, "tls", cfg.TLSCert != "", "trust_proxy", cfg.TrustProxy, "version", version)
	if cfg.TLSCert != "" {
		err = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server error", "err", err.Error())
		os.Exit(1)
	}
	log.Info("stopped")
}

func (a *App) health(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := a.db.PingContext(ctx); err != nil {
		return errf(503, "unhealthy", "Database unavailable.")
	}
	respond(w, 200, map[string]any{"status": "ok"})
	return nil
}

// info lets one client probe official and self-hosted servers for compatibility.
func (a *App) info(w http.ResponseWriter, r *http.Request) error {
	respond(w, 200, map[string]any{
		"name": a.cfg.ServerName, "version": version, "api_version": apiVersion,
		"registration_open": a.cfg.RegistrationOpen,
	})
	return nil
}

func (a *App) janitor(ctx context.Context) {
	t := time.NewTicker(30 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n := now()
			_, _ = a.db.Exec(`DELETE FROM challenges WHERE expires_at<?`, n-86400)
			_, _ = a.db.Exec(`DELETE FROM sessions WHERE expires_at<? OR revoked_at<?`, n-86400, n-7*86400)
			a.rl.prune(time.Hour)
		}
	}
}
