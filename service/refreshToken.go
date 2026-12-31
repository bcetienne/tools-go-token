package service

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"github.com/bcetienne/tools-go-token/v5/validation"
	"github.com/redis/go-redis/v9"
)

// refreshTokenLength is the length of the refresh tokens created.
const refreshTokenLength = 255

// RefreshTokenService manages long-lived refresh tokens in Redis. A user can
// have several of them, one per device.
//
// A token is stored under "<KeyPrefix>refresh:<user ID>:<SHA-256 of the
// token>", with its data as value and its lifetime as TTL.
type RefreshTokenService struct {
	db     *redis.Client
	prefix string
	ttl    time.Duration
}

// RefreshToken is a refresh token as Redis knows it, without its secret.
type RefreshToken struct {
	// ID is the hash of the token. It names the token to revoke it
	// (RevokeRefreshTokenByID), and cannot be used in its place.
	ID string
	// Data is what CreateRefreshTokenWithData attached to the token.
	Data      []byte
	ExpiresAt time.Time
}

// NewRefreshTokenService returns a RefreshTokenService. It needs
// RefreshTokenTTL, and uses KeyPrefix.
func NewRefreshTokenService(db *redis.Client, config lib.Config) (*RefreshTokenService, error) {
	if db == nil {
		return nil, errNilDB
	}
	if config.RefreshTokenTTL <= 0 {
		return nil, errors.New("refresh token ttl is not positive")
	}
	return &RefreshTokenService{db: db, prefix: config.KeyPrefix + "refresh:", ttl: config.RefreshTokenTTL}, nil
}

func (s *RefreshTokenService) userPrefix(userID string) string { return s.prefix + userID + ":" }

// CreateRefreshToken creates a refresh token. The others of the user stay valid.
func (s *RefreshTokenService) CreateRefreshToken(ctx context.Context, userID string) (string, error) {
	return s.CreateRefreshTokenWithData(ctx, userID, nil)
}

// CreateRefreshTokenWithData creates a refresh token that carries data: a
// device name, the scope granted… Redis stores data as it is.
func (s *RefreshTokenService) CreateRefreshTokenWithData(ctx context.Context, userID string, data []byte) (string, error) {
	if userID == "" {
		return "", ErrInvalidUserID
	}
	token, err := lib.GenerateRandomString(refreshTokenLength)
	if err != nil {
		return "", err
	}
	if err := s.db.Set(ctx, s.userPrefix(userID)+hashToken(token), data, s.ttl).Err(); err != nil {
		return "", fmt.Errorf("save refresh token: %w", err)
	}
	return token, nil
}

// VerifyRefreshToken returns a refresh token of userID and leaves it valid, or
// fails with ErrInvalidToken. To exchange it for a new one, use
// ConsumeRefreshToken.
func (s *RefreshTokenService) VerifyRefreshToken(ctx context.Context, userID, token string) (RefreshToken, error) {
	return s.read(ctx, userID, token, false)
}

// ConsumeRefreshToken returns a refresh token of userID and revokes it, in one
// step: when the same token is used several times at once, only one call
// succeeds. The others fail with ErrInvalidToken.
func (s *RefreshTokenService) ConsumeRefreshToken(ctx context.Context, userID, token string) (RefreshToken, error) {
	return s.read(ctx, userID, token, true)
}

func (s *RefreshTokenService) read(ctx context.Context, userID, token string, consume bool) (RefreshToken, error) {
	if userID == "" {
		return RefreshToken{}, ErrInvalidUserID
	}
	if err := validation.IsIncomingTokenValid(token, refreshTokenLength); err != nil {
		return RefreshToken{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return s.get(ctx, userID, hashToken(token), consume)
}

// get reads a refresh token, and deletes it in the same transaction to consume it.
func (s *RefreshTokenService) get(ctx context.Context, userID, id string, consume bool) (RefreshToken, error) {
	key := s.userPrefix(userID) + id
	var data *redis.StringCmd
	var ttl *redis.DurationCmd
	_, err := s.db.TxPipelined(ctx, func(tx redis.Pipeliner) error {
		data = tx.Get(ctx, key)
		ttl = tx.PTTL(ctx, key)
		if consume {
			tx.Del(ctx, key)
		}
		return nil
	})
	if errors.Is(err, redis.Nil) {
		return RefreshToken{}, ErrInvalidToken
	}
	if err != nil {
		return RefreshToken{}, fmt.Errorf("read refresh token: %w", err)
	}
	return RefreshToken{ID: id, Data: []byte(data.Val()), ExpiresAt: time.Now().Add(ttl.Val())}, nil
}

// ListRefreshTokens lists the valid refresh tokens of userID, the last to
// expire first.
func (s *RefreshTokenService) ListRefreshTokens(ctx context.Context, userID string) ([]RefreshToken, error) {
	if userID == "" {
		return nil, ErrInvalidUserID
	}
	ids := map[string]bool{}
	err := scanKeys(ctx, s.db, s.userPrefix(userID), func(id string) error {
		// Neither the tokens of v4, no longer valid, nor those of a user
		// whose ID starts with "<userID>:".
		if len(id) == len(hashToken("")) && !strings.Contains(id, ":") {
			ids[id] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	tokens := make([]RefreshToken, 0, len(ids))
	for id := range ids {
		token, err := s.get(ctx, userID, id, false)
		if errors.Is(err, ErrInvalidToken) {
			continue // expired or revoked since the scan
		}
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	slices.SortFunc(tokens, func(a, b RefreshToken) int {
		return cmp.Or(b.ExpiresAt.Compare(a.ExpiresAt), cmp.Compare(a.ID, b.ID))
	})
	return tokens, nil
}

// RevokeRefreshToken revokes a refresh token: sign out of one device. A token
// that is not valid any more is not an error.
func (s *RefreshTokenService) RevokeRefreshToken(ctx context.Context, token, userID string) error {
	return s.RevokeRefreshTokenByID(ctx, userID, hashToken(token))
}

// RevokeRefreshTokenByID revokes a refresh token of ListRefreshTokens. A token
// that is not valid any more is not an error.
func (s *RefreshTokenService) RevokeRefreshTokenByID(ctx context.Context, userID, id string) error {
	if userID == "" {
		return ErrInvalidUserID
	}
	return deleteKey(ctx, s.db, s.userPrefix(userID)+id)
}

// RevokeAllUserRefreshTokens revokes the refresh tokens of userID: sign out of
// every device.
func (s *RefreshTokenService) RevokeAllUserRefreshTokens(ctx context.Context, userID string) error {
	if userID == "" {
		return ErrInvalidUserID
	}
	prefix := s.userPrefix(userID)
	return scanKeys(ctx, s.db, prefix, func(rest string) error {
		if strings.Contains(rest, ":") {
			return nil // a user whose ID starts with "<userID>:"
		}
		return deleteKey(ctx, s.db, prefix+rest)
	})
}

// RevokeAllRefreshTokens revokes the refresh tokens of every user, those
// created by v4 included.
func (s *RefreshTokenService) RevokeAllRefreshTokens(ctx context.Context) error {
	return deleteKeys(ctx, s.db, s.prefix)
}
