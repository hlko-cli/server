package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 2
	argonKeyLen  = 32
)

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ---------- TOTP (RFC 6238: SHA-1, 6 digits, 30 s - what authenticator apps expect) ----------

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b32.EncodeToString(b)
}

func hotp(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	m := hmac.New(sha1.New, key)
	m.Write(buf[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	return fmt.Sprintf("%06d", v%1000000)
}

// verifyTOTP accepts the current 30 s step +/- 1 (clock drift). Steps <= lastStep are
// rejected so a code can never be used twice. Returns the matched step.
func verifyTOTP(secret, code string, lastStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	key, err := b32.DecodeString(secret)
	if err != nil || len(code) != 6 {
		return 0, false
	}
	cur := time.Now().Unix() / 30
	matched := int64(-1)
	for _, s := range []int64{cur - 1, cur, cur + 1} {
		if subtle.ConstantTimeCompare([]byte(hotp(key, s)), []byte(code)) == 1 && s > lastStep {
			matched = s
		}
	}
	return matched, matched >= 0
}

// TOTP secrets must be recoverable by the server, so they are AES-GCM encrypted
// with a key derived from SECRET_KEY: a stolen database alone cannot mint codes.
func (a *App) gcm() cipher.AEAD {
	k := sha256.Sum256(append([]byte("totp-secret-key:"), a.cfg.SecretKey...))
	block, _ := aes.NewCipher(k[:])
	g, _ := cipher.NewGCM(block)
	return g
}

func (a *App) sealSecret(secret string) string {
	g := a.gcm()
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return base64.RawStdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(secret), nil))
}

func (a *App) openSecret(enc string) (string, error) {
	raw, err := base64.RawStdEncoding.DecodeString(enc)
	g := a.gcm()
	if err != nil || len(raw) < g.NonceSize() {
		return "", errors.New("bad totp secret")
	}
	pt, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
	return string(pt), err
}

func hashPasswordRaw(password string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

func verifyPasswordRaw(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var v, m, t, p int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, uint32(t), uint32(m), uint8(p), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Hashing is memory hard; cap concurrency so bursts cannot exhaust a small EC2 instance.
func (a *App) hashPassword(pw string) string {
	a.hashSem <- struct{}{}
	defer func() { <-a.hashSem }()
	return hashPasswordRaw(pw)
}

func (a *App) verifyPassword(pw, encoded string) bool {
	a.hashSem <- struct{}{}
	defer func() { <-a.hashSem }()
	return verifyPasswordRaw(pw, encoded)
}
