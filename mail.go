package main

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

type Mailer interface {
	Send(to, subject, body string) error
}

// logMailer is for local development only; it prints message bodies (including OTPs).
type logMailer struct{ log *slog.Logger }

func (m logMailer) Send(to, subject, body string) error {
	m.log.Warn("DEV EMAIL (not sent)", "to", to, "subject", subject, "body", body)
	return nil
}

type smtpMailer struct{ cfg MailConfig }

func cleanHeader(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func (m smtpMailer) Send(to, subject, body string) error {
	from, err := mail.ParseAddress(m.cfg.From)
	if err != nil {
		return fmt.Errorf("invalid SMTP_FROM: %w", err)
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	addr := net.JoinHostPort(m.cfg.Host, m.cfg.Port)
	tlsCfg := &tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}

	var conn net.Conn
	if m.cfg.TLS == "tls" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, tlsCfg)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if m.cfg.TLS == "starttls" {
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if m.cfg.User != "" {
		if err := c.Auth(smtp.PlainAuth("", m.cfg.User, m.cfg.Password, m.cfg.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	msg := "From: " + cleanHeader(from.String()) + "\r\n" +
		"To: " + cleanHeader(to) + "\r\n" +
		"Subject: " + cleanHeader(subject) + "\r\n" +
		"Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" +
		strings.ReplaceAll(body, "\n", "\r\n")
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// sendAsync keeps response timing independent of whether an email was sent.
func (a *App) sendAsync(to, subject, body string) {
	go func() {
		if err := a.mailer.Send(to, subject, body); err != nil {
			a.log.Error("email delivery failed", "err", err.Error()) // no recipient/body in logs
		}
	}()
}

func (a *App) sendOTP(to, code, what string) {
	mins := int(a.cfg.OTPTTL.Minutes())
	a.sendAsync(to, a.cfg.ServerName+" verification code",
		fmt.Sprintf("Your %s code for %s is: %s\n\nIt expires in %d minutes. If you did not request this, you can ignore this email and consider changing your password.\n",
			what, a.cfg.ServerName, code, mins))
}
