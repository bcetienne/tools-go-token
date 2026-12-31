package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"github.com/bcetienne/tools-go-token/v5/validation"
	"github.com/redis/go-redis/v9"
)

// MaxOTPAttempts is how many times a one-time password can be tried.
const MaxOTPAttempts = 5

var (
	// ErrInvalidOTP is returned for a one-time password that is malformed,
	// wrong, unknown, expired or already used.
	ErrInvalidOTP = errors.New("invalid or expired one-time password")
	// ErrTooManyOTPAttempts is returned once a one-time password was tried
	// MaxOTPAttempts times: even the right one is refused, and the user needs
	// a new one.
	ErrTooManyOTPAttempts = errors.New("too many one-time password attempts")
	// ErrTooManyOTPs is returned to a user who already got OTPLimit one-time
	// passwords in OTPLimitWindow. The last one stays valid.
	ErrTooManyOTPs = errors.New("too many one-time passwords")
)

// otpCount counts a one-time password created. The first one starts the window,
// and the next ones do not extend it.
var otpCount = redis.NewScript(`
local count = redis.call('INCR', KEYS[1])
if count == 1 then
	redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return count
`)

// otpAttempt counts an attempt and returns the hash to compare. The attempt is
// counted before the comparison, so that simultaneous attempts cannot exceed
// the limit. It returns nil without a one-time password, and 0 above the
// limit. A key of v4 is a string: it is not valid any more.
var otpAttempt = redis.NewScript(`
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then
	return false
end
if redis.call('HINCRBY', KEYS[1], 'attempts', 1) > tonumber(ARGV[1]) then
	return 0
end
return redis.call('HGET', KEYS[1], 'hash')
`)

// otpConsume deletes the one-time password if it is still the one compared.
var otpConsume = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'hash') == ARGV[1] then
	return redis.call('DEL', KEYS[1])
end
return 0
`)

// OTPService manages 6-digit one-time passwords in Redis. A user has one at
// most: a new one replaces the previous one and its attempts.
//
// It is stored under "<KeyPrefix>otp:<user ID>", a Redis hash with the bcrypt
// hash of the code and the number of attempts.
type OTPService struct {
	db          *redis.Client
	prefix      string
	countPrefix string
	ttl         time.Duration
	limit       int
	limitWindow time.Duration
	hasher      lib.PasswordHashInterface
	format      *validation.OTPValidation
}

// NewOTPService returns an OTPService. It needs OTPTTL, and uses KeyPrefix,
// OTPLimit and OTPLimitWindow.
func NewOTPService(db *redis.Client, config lib.Config) (*OTPService, error) {
	return NewOTPServiceWithHasher(db, config, lib.NewPasswordHash())
}

// NewOTPServiceWithHasher is NewOTPService with another hasher, e.g. a fast one
// in tests (lib.NewPasswordHashWithCost).
func NewOTPServiceWithHasher(db *redis.Client, config lib.Config, hasher lib.PasswordHashInterface) (*OTPService, error) {
	if db == nil {
		return nil, errNilDB
	}
	if config.OTPTTL <= 0 {
		return nil, errors.New("one-time password ttl is not positive")
	}
	if config.OTPLimit < 0 || config.OTPLimitWindow < 0 || (config.OTPLimit > 0) != (config.OTPLimitWindow > 0) {
		return nil, errors.New("one-time password limit and window do not go together")
	}
	if hasher == nil {
		return nil, errors.New("hasher is nil")
	}
	return &OTPService{
		db:          db,
		prefix:      config.KeyPrefix + "otp:",
		countPrefix: config.KeyPrefix + "otp_count:",
		ttl:         config.OTPTTL,
		limit:       config.OTPLimit,
		limitWindow: config.OTPLimitWindow,
		hasher:      hasher,
		format:      validation.NewOTPValidation(),
	}, nil
}

// CreateOTP creates the one-time password of userID. Limit how often a user can
// ask for one, with OTPLimit or in the application: each comes with
// MaxOTPAttempts new attempts. Above OTPLimit, it fails with ErrTooManyOTPs.
func (s *OTPService) CreateOTP(ctx context.Context, userID string) (string, error) {
	if userID == "" {
		return "", ErrInvalidUserID
	}
	if s.limit > 0 {
		count, err := otpCount.Run(ctx, s.db, []string{s.countPrefix + userID}, s.limitWindow.Milliseconds()).Int()
		if err != nil {
			return "", fmt.Errorf("count one-time passwords: %w", err)
		}
		if count > s.limit {
			return "", ErrTooManyOTPs
		}
	}
	otp, err := lib.GenerateOTP()
	if err != nil {
		return "", err
	}
	hash, err := s.hasher.Hash(otp)
	if err != nil {
		return "", fmt.Errorf("hash one-time password: %w", err)
	}
	key := s.prefix + userID
	if _, err := s.db.TxPipelined(ctx, func(tx redis.Pipeliner) error {
		tx.Del(ctx, key)
		tx.HSet(ctx, key, "hash", hash)
		tx.PExpire(ctx, key, s.ttl)
		return nil
	}); err != nil {
		return "", fmt.Errorf("save one-time password: %w", err)
	}
	return otp, nil
}

// VerifyOTP checks the one-time password of userID and revokes it: it works
// only once. It fails with ErrInvalidOTP or ErrTooManyOTPAttempts.
func (s *OTPService) VerifyOTP(ctx context.Context, userID, otp string) error {
	if userID == "" {
		return ErrInvalidUserID
	}
	if !s.format.ISOTPValid(otp) {
		return ErrInvalidOTP
	}

	keys := []string{s.prefix + userID}
	result, err := otpAttempt.Run(ctx, s.db, keys, MaxOTPAttempts).Result()
	if errors.Is(err, redis.Nil) {
		return ErrInvalidOTP
	}
	if err != nil {
		return fmt.Errorf("read one-time password: %w", err)
	}
	hash, ok := result.(string)
	if !ok {
		return ErrTooManyOTPAttempts
	}
	if !s.hasher.CheckHash(otp, hash) {
		return ErrInvalidOTP
	}

	deleted, err := otpConsume.Run(ctx, s.db, keys, hash).Int()
	if err != nil {
		return fmt.Errorf("consume one-time password: %w", err)
	}
	if deleted == 0 {
		return ErrInvalidOTP // used or replaced since it was read
	}
	return nil
}

// RevokeOTP revokes the one-time password of userID, if any.
func (s *OTPService) RevokeOTP(ctx context.Context, userID string) error {
	if userID == "" {
		return ErrInvalidUserID
	}
	return deleteKey(ctx, s.db, s.prefix+userID)
}

// RevokeAllOTPs revokes the one-time passwords of every user.
func (s *OTPService) RevokeAllOTPs(ctx context.Context) error {
	return deleteKeys(ctx, s.db, s.prefix)
}
