// Package service issues and checks the tokens: JWT access tokens, and refresh
// tokens, password reset tokens and one-time passwords stored in Redis.
//
// Redis never holds a usable token: only the SHA-256 hash of the random tokens
// and the bcrypt hash of the one-time passwords.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/redis/go-redis/v9"
)

var (
	// ErrInvalidToken is returned for a token that is malformed, unknown,
	// expired, already used or revoked.
	ErrInvalidToken = errors.New("invalid or expired token")
	// ErrInvalidUserID is returned for an empty user ID.
	ErrInvalidUserID = errors.New("invalid user id")

	errNilDB = errors.New("db is nil")
)

// hashToken returns what Redis stores of a token. The tokens are random and
// long: a fast hash without salt is enough.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

var globEscaper = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`)

// scanKeys calls fn with the rest of the name of each key that starts with
// prefix. A key can come twice (Redis SCAN).
func scanKeys(ctx context.Context, db *redis.Client, prefix string, fn func(rest string) error) error {
	keys := db.Scan(ctx, 0, globEscaper.Replace(prefix)+"*", 0).Iterator()
	for key := range keys.Vals(ctx) {
		if err := fn(strings.TrimPrefix(key, prefix)); err != nil {
			return err
		}
	}
	if err := keys.Err(); err != nil {
		return fmt.Errorf("scan keys: %w", err)
	}
	return nil
}

// deleteKeys deletes the keys that start with prefix.
func deleteKeys(ctx context.Context, db *redis.Client, prefix string) error {
	return scanKeys(ctx, db, prefix, func(rest string) error {
		return deleteKey(ctx, db, prefix+rest)
	})
}

// deleteKey deletes a key. The error does not give its name: a key written by
// v4 contains the token.
func deleteKey(ctx context.Context, db *redis.Client, key string) error {
	if err := db.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("delete key: %w", err)
	}
	return nil
}
