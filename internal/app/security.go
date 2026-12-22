package app

import (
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
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// ---- passwords (Argon2id) ----

type argonParams struct {
	time    uint32
	memory  uint32 // KiB
	threads uint8
}

// passwordKDF follows the same second recommended Argon2id profile as the
// launcher's vault. Tests lower it to keep the suite fast.
var passwordKDF = argonParams{time: 3, memory: 64 * 1024, threads: 4}

const (
	passwordSaltLen = 16
	passwordKeyLen  = 32
)

func hashPassword(password string) (string, error) {
	salt := make([]byte, passwordSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, passwordKDF.time, passwordKDF.memory, passwordKDF.threads, passwordKeyLen)
	defer zeroBytes(key)
	return fmt.Sprintf("argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		passwordKDF.memory, passwordKDF.time, passwordKDF.threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func verifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "argon2id" || parts[1] != "v=19" {
		return false
	}
	var memory, t uint32
	var p uint8
	for _, kv := range strings.Split(parts[2], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return false
		}
		switch k {
		case "m":
			memory = uint32(n)
		case "t":
			t = uint32(n)
		case "p":
			if n == 0 || n > 255 {
				return false
			}
			p = uint8(n)
		}
	}
	// Bound parameters read from storage so a corrupted row cannot exhaust memory.
	if memory < 8 || memory > 1<<20 || t < 1 || t > 10 || p < 1 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(want) < 16 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, memory, p, uint32(len(want)))
	defer zeroBytes(got)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ---- TOTP (RFC 6238, SHA-1, 6 digits, 30 seconds) ----

const (
	totpPeriod     = 30
	totpDigits     = 6
	totpSecretSize = 20
)

func generateTOTPSecret() (string, error) {
	b := make([]byte, totpSecretSize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	if secret == "" {
		return nil, errors.New("empty totp secret")
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
}

func generateTOTPCode(secret string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	return totpForCounter(key, uint64(at.Unix()/totpPeriod)), nil
}

// verifyTOTPCode accepts the current time step and its immediate neighbors to
// tolerate small clock skew between the client and the server.
func verifyTOTPCode(secret, code string, at time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return false
	}
	for i := range code {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return false
	}
	step := int64(at.Unix() / totpPeriod)
	matched := 0
	for _, off := range []int64{-1, 0, 1} {
		if step+off < 0 {
			continue
		}
		want := totpForCounter(key, uint64(step+off))
		matched |= subtle.ConstantTimeCompare([]byte(code), []byte(want))
	}
	return matched == 1
}

func totpForCounter(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}

func totpURI(issuer, username, secret string) string {
	u := &url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + username}
	q := u.Query()
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(totpDigits))
	q.Set("period", strconv.Itoa(totpPeriod))
	u.RawQuery = q.Encode()
	return u.String()
}

// ---- one-time backup codes ----

const (
	backupCodeCount    = 10
	backupCodeHalves   = 5
	backupCodeAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
)

func generateBackupCodes() ([]string, error) {
	codes := make([]string, 0, backupCodeCount)
	for len(codes) < backupCodeCount {
		var b strings.Builder
		for i := 0; i < backupCodeHalves*2; i++ {
			if i == backupCodeHalves {
				b.WriteByte('-')
			}
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(backupCodeAlphabet))))
			if err != nil {
				return nil, err
			}
			b.WriteByte(backupCodeAlphabet[n.Int64()])
		}
		codes = append(codes, b.String())
	}
	return codes, nil
}

func hashBackupCode(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// ---- session tokens ----

func newSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ---- input validation ----

// validUsername mirrors the launcher's rule: 3-32 letters, digits, dot,
// underscore or dash.
func validUsername(s string) bool {
	if len(s) < 3 || len(s) > 32 {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if !ok {
			return false
		}
	}
	return true
}

func validPassword(pw string) error {
	if len(pw) < 10 {
		return errors.New("the password must be at least 10 characters")
	}
	if len(pw) > 1024 {
		return errors.New("the password is too long")
	}
	return nil
}

func validServerID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for _, r := range id {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}
