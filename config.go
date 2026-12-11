package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type MailConfig struct {
	Driver   string // smtp | log (log is development only)
	Host     string
	Port     string
	User     string
	Password string
	From     string
	TLS      string // starttls | tls | none
}

type Config struct {
	Env              string
	Addr             string
	DataDir          string
	ServerName       string
	RequireHTTPS     bool
	TrustProxy       bool
	TLSCert, TLSKey  string
	SecretKey        []byte
	SessionTTL       time.Duration
	SessionIdleTTL   time.Duration
	OTPTTL           time.Duration
	OTPMaxAttempts   int
	RegistrationOpen bool
	Mail             MailConfig
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v := strings.ToLower(env(key, ""))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes"
}

func envInt(key string, def int) int {
	if v := env(key, ""); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func loadConfig() (*Config, error) {
	c := &Config{
		Env:              env("ACCOUNT_ENV", "production"),
		Addr:             env("LISTEN_ADDR", "127.0.0.1:8080"),
		DataDir:          env("DATA_DIR", "/var/lib/account-server"),
		ServerName:       env("SERVER_NAME", "Account Server"),
		TrustProxy:       envBool("TRUST_PROXY", false),
		TLSCert:          env("TLS_CERT_FILE", ""),
		TLSKey:           env("TLS_KEY_FILE", ""),
		SecretKey:        []byte(env("SECRET_KEY", "")),
		SessionTTL:       time.Duration(envInt("SESSION_TTL_HOURS", 720)) * time.Hour,
		SessionIdleTTL:   time.Duration(envInt("SESSION_IDLE_HOURS", 336)) * time.Hour,
		OTPTTL:           time.Duration(envInt("OTP_TTL_MINUTES", 10)) * time.Minute,
		OTPMaxAttempts:   envInt("OTP_MAX_ATTEMPTS", 5),
		RegistrationOpen: envBool("REGISTRATION_OPEN", true),
		Mail: MailConfig{
			Driver:   env("EMAIL_DRIVER", "smtp"),
			Host:     env("SMTP_HOST", ""),
			Port:     env("SMTP_PORT", "587"),
			User:     env("SMTP_USERNAME", ""),
			Password: env("SMTP_PASSWORD", ""),
			From:     env("SMTP_FROM", ""),
			TLS:      env("SMTP_TLS", "starttls"),
		},
	}
	prod := c.Env == "production"
	c.RequireHTTPS = envBool("REQUIRE_HTTPS", prod)

	if len(c.SecretKey) < 32 {
		return nil, fmt.Errorf("SECRET_KEY must be set and at least 32 characters (try: openssl rand -hex 32)")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return nil, fmt.Errorf("TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}
	if prod {
		if !c.RequireHTTPS {
			return nil, fmt.Errorf("REQUIRE_HTTPS cannot be disabled in production")
		}
		if c.TLSCert == "" && !c.TrustProxy {
			return nil, fmt.Errorf("production needs TLS: set TLS_CERT_FILE/TLS_KEY_FILE, or TRUST_PROXY=true behind an HTTPS reverse proxy")
		}
		if c.Mail.Driver == "log" {
			return nil, fmt.Errorf("EMAIL_DRIVER=log is for development only")
		}
	}
	switch c.Mail.Driver {
	case "log":
	case "smtp":
		if c.Mail.Host == "" || c.Mail.From == "" {
			return nil, fmt.Errorf("SMTP_HOST and SMTP_FROM are required for EMAIL_DRIVER=smtp")
		}
		if c.Mail.TLS != "starttls" && c.Mail.TLS != "tls" && c.Mail.TLS != "none" {
			return nil, fmt.Errorf("SMTP_TLS must be starttls, tls or none")
		}
	default:
		return nil, fmt.Errorf("EMAIL_DRIVER must be smtp or log")
	}
	return c, nil
}
