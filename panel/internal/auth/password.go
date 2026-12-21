package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

const (
	argonMemoryKiB uint32 = 32 * 1024 // 32 MiB
	argonTime      uint32 = 3
	argonThreads   uint8  = 1
	argonKeyLen    uint32 = 32
	argonSaltLen          = 16
)

// globalArgonSem enforces single-concurrency Argon2id execution to prevent OOM on low-RAM VPSes.
var globalArgonSem = make(chan struct{}, 1)

// ValidatePasswordPolicy checks the spec policy: >=8 chars, containing uppercase, lowercase, and digit.
func ValidatePasswordPolicy(password string) error {
	if len(password) < 8 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "password must be at least 8 characters long").
			WithField("password").
			WithSuggestion("use at least 8 characters including uppercase, lowercase, and a digit")
	}
	var hasUpper, hasLower, hasDigit bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit {
		return apierr.BadRequest(apierr.CodeValidationFailed, "password must contain uppercase letters, lowercase letters, and digits").
			WithField("password").
			WithSuggestion("include at least one uppercase letter, one lowercase letter, and one number")
	}
	return nil
}

// HashPassword computes an Argon2id PHC hash guarded by the global single-concurrency semaphore.
func HashPassword(ctx context.Context, password string) (string, error) {
	if err := acquireArgonSem(ctx); err != nil {
		return "", err
	}
	defer releaseArgonSem()

	salt := make([]byte, argonSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("generate argon2 salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemoryKiB,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword verifies a plaintext password against a stored Argon2id PHC hash
// guarded by the global single-concurrency semaphore.
func VerifyPassword(ctx context.Context, password, encodedHash string) (bool, error) {
	if err := acquireArgonSem(ctx); err != nil {
		return false, err
	}
	defer releaseArgonSem()

	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, fmt.Errorf("invalid argon2id hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, fmt.Errorf("parse argon2 version: %w", err)
	}
	var mem, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false, fmt.Errorf("parse argon2 params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("decode argon2 salt: %w", err)
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("decode argon2 hash: %w", err)
	}
	computed := argon2.IDKey([]byte(password), salt, timeCost, mem, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

func acquireArgonSem(ctx context.Context) error {
	select {
	case globalArgonSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseArgonSem() {
	<-globalArgonSem
}
