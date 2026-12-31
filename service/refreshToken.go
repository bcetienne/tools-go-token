package service

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"github.com/bcetienne/tools-go-token/v5/validation"
	"github.com/redis/go-redis/v9"
)

// refreshTokenLength is the length of the refresh tokens created.
const refreshTokenLength = 255

// The scripts take the token key, the two generation keys, then the key that
// remembers a token already used.
//
// A token belongs to the generation in which it was created, and is valid as
// long as it is the current one. Changing the generation revokes every token in
// one step, those about to be created included.
const generationLua = `
local function generation()
	return (redis.call('GET', KEYS[2]) or '') .. ':' .. (redis.call('GET', KEYS[3]) or '')
end
local function now()
	local time = redis.call('TIME')
	return tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
end
`

// refreshCreate saves a token, if the generation is still the one expected
// ("" for any) and if its family still exists, for a token that replaces
// another. The family key holds the start of the session, which limits the
// lifetime. The generations and the family live as long as the token at least.
var refreshCreate = redis.NewScript(generationLua + `
local current = generation()
if ARGV[3] ~= '' and ARGV[3] ~= current then
	return 0
end
local time = now()
local started = time
if ARGV[5] == '1' then
	started = tonumber(redis.call('GET', ARGV[4]) or nil)
	if not started then
		return 0
	end
end
local ttl, limit = tonumber(ARGV[2]), tonumber(ARGV[6])
if limit > 0 then
	ttl = math.min(ttl, started + limit - time)
end
if ttl <= 0 then
	return 0
end
redis.call('HSET', KEYS[1], 'data', ARGV[1], 'generation', current, 'family', ARGV[4], 'created', string.format('%.0f', time))
redis.call('PEXPIRE', KEYS[1], ttl)
redis.call('SET', ARGV[4], string.format('%.0f', started), 'PX', math.max(ttl, redis.call('PTTL', ARGV[4])))
for i = 2, 3 do
	local left = redis.call('PTTL', KEYS[i])
	if left >= 0 and left < ttl then
		redis.call('PEXPIRE', KEYS[i], ttl)
	end
end
return 1
`)

// refreshRead returns a valid token, and deletes it to consume it. It returns 1
// when the token was already consumed, and its family is revoked for that.
//
// A token of v5.0 is a string, without generation: it is valid until the first
// revocation. It has no family either, and starts one (ARGV[4]) when consumed.
var refreshRead = redis.NewScript(generationLua + `
local consume = ARGV[1] == '1'
local kind = redis.call('TYPE', KEYS[1]).ok
local data, created, family, at = false, ':', false, false
if kind == 'hash' then
	data, created, family, at = unpack(redis.call('HMGET', KEYS[1], 'data', 'generation', 'family', 'created'))
elseif kind == 'string' then
	data = redis.call('GET', KEYS[1])
elseif consume then
	local used = redis.call('HMGET', KEYS[4], 'family', 'generation', 'at')
	if used[1] and used[2] == generation() and now() - tonumber(used[3]) >= tonumber(ARGV[3]) then
		if redis.call('DEL', used[1]) == 1 then
			return 1
		end
	end
end
if not data or created ~= generation() then
	return false
end
local started = false
if family then
	started = redis.call('GET', family)
	if not started then
		return false
	end
end
local ttl = redis.call('PTTL', KEYS[1])
if consume then
	redis.call('DEL', KEYS[1])
	local time = string.format('%.0f', now())
	if not family then
		family = ARGV[4]
		redis.call('SET', family, time, 'PX', ARGV[2])
	end
	redis.call('HSET', KEYS[4], 'family', family, 'generation', created, 'at', time)
	redis.call('PEXPIRE', KEYS[4], ARGV[2])
end
return {data, created, ttl, family or '', at or '', started or ''}
`)

// refreshRevoke deletes a token and its family: the token that replaced it, or
// is about to, is refused.
var refreshRevoke = redis.NewScript(`
for _, key in ipairs({KEYS[1], KEYS[4]}) do
	if redis.call('TYPE', key).ok == 'hash' then
		local family = redis.call('HGET', key, 'family')
		if family then
			redis.call('DEL', family)
		end
	end
end
return redis.call('DEL', KEYS[1])
`)

// ErrRefreshTokenReused is returned by ConsumeRefreshToken for a token already
// used: someone else may have it. The session it belongs to is revoked. It is
// an ErrInvalidToken too.
var ErrRefreshTokenReused = fmt.Errorf("%w: refresh token already used", ErrInvalidToken)

// RefreshTokenService manages long-lived refresh tokens in Redis. A user can
// have several of them, one per device.
//
// A token is stored under "<KeyPrefix>refresh:<user ID>:<SHA-256 of the
// token>", a Redis hash with its data and its generation. The generations are
// under "<KeyPrefix>refresh_generation", for everyone, and
// "<KeyPrefix>refresh_generation:<user ID>".
//
// The tokens that replace each other (ReplaceRefreshToken) are a family: one
// session. Using one of them twice revokes the family.
type RefreshTokenService struct {
	db            *redis.Client
	prefix        string
	generationKey string
	usedPrefix    string
	familyPrefix  string
	ttl           time.Duration
	maxLifetime   time.Duration
	reuseGrace    time.Duration
}

// RefreshToken is a refresh token as Redis knows it, without its secret.
type RefreshToken struct {
	// ID is the hash of the token. It names the token to revoke it
	// (RevokeRefreshTokenByID), and cannot be used in its place.
	ID string
	// Data is what CreateRefreshTokenWithData attached to the token.
	Data      []byte
	ExpiresAt time.Time
	// CreatedAt is when the token was created, and StartedAt when the first
	// token of its session was. Both are zero for a token created by v5.0.
	CreatedAt time.Time
	StartedAt time.Time

	generation string
	family     string
}

// NewRefreshTokenService returns a RefreshTokenService. It needs
// RefreshTokenTTL, and uses KeyPrefix, RefreshTokenMaxLifetime and
// RefreshTokenReuseGrace.
func NewRefreshTokenService(db *redis.Client, config lib.Config) (*RefreshTokenService, error) {
	if db == nil {
		return nil, errNilDB
	}
	if config.RefreshTokenTTL <= 0 {
		return nil, errors.New("refresh token ttl is not positive")
	}
	if config.RefreshTokenMaxLifetime < 0 {
		return nil, errors.New("refresh token max lifetime is negative")
	}
	if config.RefreshTokenReuseGrace < 0 {
		return nil, errors.New("refresh token reuse grace is negative")
	}
	return &RefreshTokenService{
		db:            db,
		prefix:        config.KeyPrefix + "refresh:",
		generationKey: config.KeyPrefix + "refresh_generation",
		usedPrefix:    config.KeyPrefix + "refresh_used:",
		familyPrefix:  config.KeyPrefix + "refresh_family:",
		ttl:           config.RefreshTokenTTL,
		maxLifetime:   config.RefreshTokenMaxLifetime,
		reuseGrace:    config.RefreshTokenReuseGrace,
	}, nil
}

func (s *RefreshTokenService) userPrefix(userID string) string { return s.prefix + userID + ":" }

func (s *RefreshTokenService) userGenerationKey(userID string) string {
	return s.generationKey + ":" + userID
}

// familyKey returns the key of the family that starts with the token id.
func (s *RefreshTokenService) familyKey(userID, id string) string {
	return s.familyPrefix + userID + ":" + id
}

// keys returns the keys of the scripts.
func (s *RefreshTokenService) keys(userID, id string) []string {
	return []string{
		s.userPrefix(userID) + id,
		s.userGenerationKey(userID),
		s.generationKey,
		s.usedPrefix + userID + ":" + id,
	}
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
	return s.create(ctx, userID, "", "", data)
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
	return s.create(ctx, userID, cmp.Or(generation, ":"), "", data)
}

// ReplaceRefreshToken creates the token that follows old, a token returned by
// ConsumeRefreshToken, in the same session. It fails with ErrInvalidToken when
// the session, or every token of the user, was revoked since old was consumed,
// and when the session has reached RefreshTokenMaxLifetime.
func (s *RefreshTokenService) ReplaceRefreshToken(ctx context.Context, userID string, old RefreshToken, data []byte) (string, error) {
	return s.create(ctx, userID, cmp.Or(old.generation, ":"), old.family, data)
}

// create creates a token in the generation expected, "" for the current one, and
// in a family, "" for a new one.
func (s *RefreshTokenService) create(ctx context.Context, userID, generation, family string, data []byte) (string, error) {
	if userID == "" {
		return "", ErrInvalidUserID
	}
	token, err := lib.GenerateRandomString(refreshTokenLength)
	if err != nil {
		return "", err
	}
	replaces := family != ""
	if !replaces {
		// Named after its first token.
		family = s.familyKey(userID, hashToken(token))
	}
	saved, err := refreshCreate.Run(ctx, s.db, s.keys(userID, hashToken(token)),
		data, s.ttl.Milliseconds(), generation, family, replaces, s.maxLifetime.Milliseconds()).Int()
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
//
// A token used again after RefreshTokenReuseGrace may be stolen: the call fails
// with ErrRefreshTokenReused and revokes the session, that is the tokens created
// from this one with ReplaceRefreshToken.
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
	result, err := refreshRead.Run(ctx, s.db, s.keys(userID, id),
		consume, s.ttl.Milliseconds(), s.reuseGrace.Milliseconds(), s.familyKey(userID, id)).Result()
	if errors.Is(err, redis.Nil) {
		return RefreshToken{}, ErrInvalidToken
	}
	if err != nil {
		return RefreshToken{}, fmt.Errorf("read refresh token: %w", err)
	}
	values, ok := result.([]any)
	if !ok {
		return RefreshToken{}, ErrRefreshTokenReused
	}
	data, _ := values[0].(string)
	generation, _ := values[1].(string)
	ttl, _ := values[2].(int64)
	family, _ := values[3].(string)
	return RefreshToken{
		ID:         id,
		Data:       []byte(data),
		ExpiresAt:  time.Now().Add(time.Duration(ttl) * time.Millisecond),
		CreatedAt:  parseMilliseconds(values[4]),
		StartedAt:  parseMilliseconds(values[5]),
		generation: generation,
		family:     family,
	}, nil
}

// parseMilliseconds reads a time of the scripts, zero when there is none.
func parseMilliseconds(value any) time.Time {
	text, _ := value.(string)
	ms, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.UnixMilli(ms)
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

// RevokeRefreshToken revokes a refresh token and its session: sign out of one
// device. A token already replaced revokes the one that replaced it. A token
// that is not valid any more is not an error.
func (s *RefreshTokenService) RevokeRefreshToken(ctx context.Context, token, userID string) error {
	return s.RevokeRefreshTokenByID(ctx, userID, hashToken(token))
}

// RevokeRefreshTokenByID revokes a refresh token of ListRefreshTokens and its
// session, even if the token was replaced since it was listed. A token that is not valid any more is not an error.
func (s *RefreshTokenService) RevokeRefreshTokenByID(ctx context.Context, userID, id string) error {
	if userID == "" {
		return ErrInvalidUserID
	}
	if err := refreshRevoke.Run(ctx, s.db, s.keys(userID, id)).Err(); err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}
	return nil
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
