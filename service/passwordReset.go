package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"github.com/bcetienne/tools-go-token/v5/validation"
	"github.com/redis/go-redis/v9"
)

// passwordResetTokenLength is the length of the password reset tokens created.
const passwordResetTokenLength = 32

// deleteIfEqual deletes a key if it has the value expected, in one step.
var deleteIfEqual = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
	return redis.call('DEL', KEYS[1])
end
return 0
`)

// PasswordResetService manages short-lived password reset tokens in Redis. A
// user has one at most: a new token replaces the previous one.
//
// The SHA-256 of the token is stored under "<KeyPrefix>password_reset:<user ID>".
type PasswordResetService struct {
	db     *redis.Client
	prefix string
	ttl    time.Duration
}

// NewPasswordResetService returns a PasswordResetService. It needs
// PasswordResetTTL, and uses KeyPrefix.
func NewPasswordResetService(db *redis.Client, config lib.Config) (*PasswordResetService, error) {
	if db == nil {
		return nil, errNilDB
	}
	if config.PasswordResetTTL <= 0 {
		return nil, errors.New("password reset ttl is not positive")
	}
	return &PasswordResetService{db: db, prefix: config.KeyPrefix + "password_reset:", ttl: config.PasswordResetTTL}, nil
}

// CreatePasswordResetToken creates the password reset token of userID.
func (s *PasswordResetService) CreatePasswordResetToken(ctx context.Context, userID string) (string, error) {
	if userID == "" {
		return "", ErrInvalidUserID
	}
	token, err := lib.GenerateRandomString(passwordResetTokenLength)
	if err != nil {
		return "", err
	}
	if err := s.db.Set(ctx, s.prefix+userID, hashToken(token), s.ttl).Err(); err != nil {
		return "", fmt.Errorf("save password reset token: %w", err)
	}
	return token, nil
}

// VerifyPasswordResetToken checks the token of userID and leaves it valid, e.g.
// to show the form. It fails with ErrInvalidToken. Before changing the
// password, use ConsumePasswordResetToken.
func (s *PasswordResetService) VerifyPasswordResetToken(ctx context.Context, userID, token string) error {
	if err := checkPasswordReset(userID, token); err != nil {
		return err
	}
	stored, err := s.db.Get(ctx, s.prefix+userID).Result()
	if errors.Is(err, redis.Nil) {
		return ErrInvalidToken
	}
	if err != nil {
		return fmt.Errorf("read password reset token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(hashToken(token))) != 1 {
		return ErrInvalidToken
	}
	return nil
}

// ConsumePasswordResetToken checks the token of userID and revokes it, in one
// step: a token works only once, even when it is used several times at once.
// It fails with ErrInvalidToken, and a wrong token leaves the right one valid.
func (s *PasswordResetService) ConsumePasswordResetToken(ctx context.Context, userID, token string) error {
	if err := checkPasswordReset(userID, token); err != nil {
		return err
	}
	deleted, err := deleteIfEqual.Run(ctx, s.db, []string{s.prefix + userID}, hashToken(token)).Int()
	if err != nil {
		return fmt.Errorf("consume password reset token: %w", err)
	}
	if deleted == 0 {
		return ErrInvalidToken
	}
	return nil
}

// RevokeAllPasswordResetTokens revokes the password reset tokens of every user.
func (s *PasswordResetService) RevokeAllPasswordResetTokens(ctx context.Context) error {
	return deleteKeys(ctx, s.db, s.prefix)
}

func checkPasswordReset(userID, token string) error {
	if userID == "" {
		return ErrInvalidUserID
	}
	if err := validation.IsIncomingTokenValid(token, passwordResetTokenLength); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return nil
}
