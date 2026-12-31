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

// The scripts take the token key, then the two generation keys.
//
// A token belongs to the generation in which it was created, and is valid as
// long as it is the current one. Changing the generation revokes every token in
// one step, those about to be created included.
const generationLua = `
local function generation()
	return (redis.call('GET', KEYS[2]) or '') .. ':' .. (redis.call('GET', KEYS[3]) or '')
end
`

// refreshCreate saves a token, if the generation is still the one expected
// ("" for any). The generations live as long as the token at least.
var refreshCreate = redis.NewScript(generationLua + `
local current = generation()
if ARGV[3] ~= '' and ARGV[3] ~= current then
	return 0
end
redis.call('HSET', KEYS[1], 'data', ARGV[1], 'generation', current)
redis.call('PEXPIRE', KEYS[1], ARGV[2])
for i = 2, 3 do
	local ttl = redis.call('PTTL', KEYS[i])
	if ttl >= 0 and ttl < tonumber(ARGV[2]) then
		redis.call('PEXPIRE', KEYS[i], ARGV[2])
	end
end
return 1
`)

// refreshRead returns the data, the generation and the TTL of a valid token,
// and deletes it to consume it. A token of v5.0 is a string, without
// generation: it is valid until the first revocation.
var refreshRead = redis.NewScript(generationLua + `
local kind = redis.call('TYPE', KEYS[1]).ok
local data, created = false, ':'
if kind == 'hash' then
	data, created = unpack(redis.call('HMGET', KEYS[1], 'data', 'generation'))
elseif kind == 'string' then
	data = redis.call('GET', KEYS[1])
end
if not data or created ~= generation() then
	return false
end
local ttl = redis.call('PTTL', KEYS[1])
if ARGV[1] == '1' then
	redis.call('DEL', KEYS[1])
end
return {data, created, ttl}
`)

// RefreshTokenService manages long-lived refresh tokens in Redis. A user can
// have several of them, one per device.
//
// A token is stored under "<KeyPrefix>refresh:<user ID>:<SHA-256 of the
// token>", a Redis hash with its data and its generation. The generations are
// under "<KeyPrefix>refresh_generation", for everyone, and
// "<KeyPrefix>refresh_generation:<user ID>".
type RefreshTokenService struct {
	db            *redis.Client
	prefix        string
	generationKey string
	ttl           time.Duration
}

// RefreshToken is a refresh token as Redis knows it, without its secret.
type RefreshToken struct {
	// ID is the hash of the token. It names the token to revoke it
	// (RevokeRefreshTokenByID), and cannot be used in its place.
	ID string
	// Data is what CreateRefreshTokenWithData attached to the token.
	Data      []byte
	ExpiresAt time.Time

	generation string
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
	return &RefreshTokenService{
		db:            db,
		prefix:        config.KeyPrefix + "refresh:",
		generationKey: config.KeyPrefix + "refresh_generation",
		ttl:           config.RefreshTokenTTL,
	}, nil
}

func (s *RefreshTokenService) userPrefix(userID string) string { return s.prefix + userID + ":" }

func (s *RefreshTokenService) userGenerationKey(userID string) string {
	return s.generationKey + ":" + userID
}

// keys returns the keys of the scripts.
func (s *RefreshTokenService) keys(userID, id string) []string {
	return []string{s.userPrefix(userID) + id, s.userGenerationKey(userID), s.generationKey}
}

// CreateRefreshToken creates a refresh token. The others of the user stay valid.
func (s *RefreshTokenService) CreateRefreshToken(ctx context.Context, userID string) (string, error) {
	return s.CreateRefreshTokenWithData(ctx, userID, nil)
}

// CreateRefreshTokenWithData creates a refresh token that carries data: a
// device name, the scope granted… Redis stores data as it is.
//
// To exchange a token for a new one, use ReplaceRefreshToken. When something is
// checked first, such as a password, use CreateRefreshTokenAt.
func (s *RefreshTokenService) CreateRefreshTokenWithData(ctx context.Context, userID string, data []byte) (string, error) {
	return s.create(ctx, userID, "", data)
}

// RefreshGeneration returns the current generation of the refresh tokens of
// userID, for CreateRefreshTokenAt. Revoking every token of the user changes it.
func (s *RefreshTokenService) RefreshGeneration(ctx context.Context, userID string) (string, error) {
	if userID == "" {
		return "", ErrInvalidUserID
	}
	values, err := s.db.MGet(ctx, s.userGenerationKey(userID), s.generationKey).Result()
	if err != nil {
		return "", fmt.Errorf("read refresh token generation: %w", err)
	}
	user, _ := values[0].(string)
	everyone, _ := values[1].(string)
	return user + ":" + everyone, nil
}

// CreateRefreshTokenAt is CreateRefreshTokenWithData, but it fails with
// ErrInvalidToken when every token of the user was revoked since generation was
// read. To sign in, read the generation, then the password hash, then compare:
// a password changed in the meantime opens no session.
func (s *RefreshTokenService) CreateRefreshTokenAt(ctx context.Context, userID, generation string, data []byte) (string, error) {
	return s.create(ctx, userID, cmp.Or(generation, ":"), data)
}

// ReplaceRefreshToken creates the token that follows old, a token returned by
// ConsumeRefreshToken. It fails with ErrInvalidToken when every token of the
// user was revoked since old was consumed.
func (s *RefreshTokenService) ReplaceRefreshToken(ctx context.Context, userID string, old RefreshToken, data []byte) (string, error) {
	return s.create(ctx, userID, cmp.Or(old.generation, ":"), data)
}

// create creates a token in the generation expected, "" for the current one.
func (s *RefreshTokenService) create(ctx context.Context, userID, generation string, data []byte) (string, error) {
	if userID == "" {
		return "", ErrInvalidUserID
	}
	token, err := lib.GenerateRandomString(refreshTokenLength)
	if err != nil {
		return "", err
	}
	saved, err := refreshCreate.Run(ctx, s.db, s.keys(userID, hashToken(token)), data, s.ttl.Milliseconds(), generation).Int()
	if err != nil {
		return "", fmt.Errorf("save refresh token: %w", err)
	}
	if saved == 0 {
		return "", ErrInvalidToken
	}
	return token, nil
}

// VerifyRefreshToken returns a refresh token of userID and leaves it valid, or
// fails with ErrInvalidToken. To exchange it for a new one, use
// ConsumeRefreshToken then ReplaceRefreshToken.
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

// get reads a refresh token, and deletes it in the same step to consume it.
func (s *RefreshTokenService) get(ctx context.Context, userID, id string, consume bool) (RefreshToken, error) {
	values, err := refreshRead.Run(ctx, s.db, s.keys(userID, id), consume).Slice()
	if errors.Is(err, redis.Nil) {
		return RefreshToken{}, ErrInvalidToken
	}
	if err != nil {
		return RefreshToken{}, fmt.Errorf("read refresh token: %w", err)
	}
	data, _ := values[0].(string)
	generation, _ := values[1].(string)
	ttl, _ := values[2].(int64)
	return RefreshToken{
		ID:         id,
		Data:       []byte(data),
		ExpiresAt:  time.Now().Add(time.Duration(ttl) * time.Millisecond),
		generation: generation,
	}, nil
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
// every device. They are refused from the start of the call, and so is a token
// being replaced meanwhile (ReplaceRefreshToken, CreateRefreshTokenAt).
func (s *RefreshTokenService) RevokeAllUserRefreshTokens(ctx context.Context, userID string) error {
	if userID == "" {
		return ErrInvalidUserID
	}
	if err := s.changeGeneration(ctx, s.userGenerationKey(userID)); err != nil {
		return err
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
// created by v4 included, like RevokeAllUserRefreshTokens.
func (s *RefreshTokenService) RevokeAllRefreshTokens(ctx context.Context) error {
	if err := s.changeGeneration(ctx, s.generationKey); err != nil {
		return err
	}
	return deleteKeys(ctx, s.db, s.prefix)
}

// minGenerationTTL leaves the time to end what began before a revocation, even
// with very short tokens.
const minGenerationTTL = time.Hour

func (s *RefreshTokenService) changeGeneration(ctx context.Context, key string) error {
	generation, err := lib.GenerateRandomString(16)
	if err != nil {
		return err
	}
	if err := s.db.Set(ctx, key, generation, max(s.ttl, minGenerationTTL)).Err(); err != nil {
		return fmt.Errorf("revoke refresh tokens: %w", err)
	}
	return nil
}
