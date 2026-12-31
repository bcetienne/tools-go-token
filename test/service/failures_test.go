package service

import (
	"errors"
	"testing"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"github.com/bcetienne/tools-go-token/v5/service"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// Without random numbers, no token at all: never a predictable one.
func TestNoTokenWithoutRandom(t *testing.T) {
	refresh, reset, otp := newRefreshService(t, nil), newResetService(t, nil), newOTPService(t, nil)
	breakRandom(t)

	require.Error(t, refresh.RevokeAllUserRefreshTokens(t.Context(), "1"))

	token, err := refresh.CreateRefreshToken(t.Context(), "1")
	require.Error(t, err)
	assert.Empty(t, token)
	token, err = reset.CreatePasswordResetToken(t.Context(), "1")
	require.Error(t, err)
	assert.Empty(t, token)
	token, err = otp.CreateOTP(t.Context(), "1")
	require.Error(t, err)
	assert.Empty(t, token)
	assert.Empty(t, dumpRedis(t))
}

func TestAccessTokenExtraNotSerializable(t *testing.T) {
	_, err := newAccessService(t, nil).CreateAccessToken(testUser, service.WithExtra(map[string]any{"f": func() {}}))
	require.Error(t, err)
}

func TestListRefreshTokensRevokedMeanwhile(t *testing.T) {
	s := newRefreshService(t, nil)
	createRefresh(t, s, "1")
	kept := createRefresh(t, s, "1")
	keptToken, err := s.VerifyRefreshToken(t.Context(), "1", kept)
	require.NoError(t, err)

	// The other token is revoked after the scan, before it is read.
	db := hookedDB(t, func(cmd redis.Cmder) error {
		if cmd.Name() == "evalsha" && cmd.Args()[3] != "refresh:1:"+keptToken.ID {
			return redisDB.Del(t.Context(), cmd.Args()[3].(string)).Err()
		}
		return nil
	})
	racing, err := service.NewRefreshTokenService(db, testConfig())
	require.NoError(t, err)
	list, err := racing.ListRefreshTokens(t.Context(), "1")
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, keptToken.ID, list[0].ID)
}

func TestRefreshTokenRedisFailsMidway(t *testing.T) {
	s := newRefreshService(t, nil)
	token := createRefresh(t, s, "1")

	onRead, err := service.NewRefreshTokenService(hookedDB(t, failOn("evalsha")), testConfig())
	require.NoError(t, err)
	_, err = onRead.ListRefreshTokens(t.Context(), "1")
	require.ErrorIs(t, err, errRedis)

	// A revocation that fails is reported, without the name of the key. The
	// tokens stay valid if it could not start, and are refused once it did.
	for _, step := range []struct {
		command string
		valid   bool
	}{{"set", true}, {"del", false}} {
		failing, err := service.NewRefreshTokenService(hookedDB(t, failOn(step.command)), testConfig())
		require.NoError(t, err)
		for _, revoke := range []func() error{
			func() error { return failing.RevokeAllUserRefreshTokens(t.Context(), "1") },
			func() error { return failing.RevokeAllRefreshTokens(t.Context()) },
		} {
			err := revoke()
			require.ErrorIs(t, err, errRedis)
			assert.NotContains(t, err.Error(), "refresh:1:")
			assertRefresh(t, s, "1", token, step.valid)
		}
	}
}

type brokenHasher struct{ lib.PasswordHashInterface }

func (brokenHasher) Hash(string) (string, error) { return "", errors.New("cannot hash") }

func TestCreateOTPHashFails(t *testing.T) {
	newOTPService(t, nil) // empties Redis
	s, err := service.NewOTPServiceWithHasher(redisDB, testConfig(), brokenHasher{})
	require.NoError(t, err)
	otp, err := s.CreateOTP(t.Context(), "1")
	require.Error(t, err)
	assert.Empty(t, otp)
	assert.Empty(t, dumpRedis(t))
}

// hookedHasher acts between the reading of the hash and its deletion.
type hookedHasher struct {
	*lib.PasswordHash
	afterCheck func()
}

func (h hookedHasher) CheckHash(password, hash string) bool {
	ok := h.PasswordHash.CheckHash(password, hash)
	h.afterCheck()
	return ok
}

func TestVerifyOTPNotConsumed(t *testing.T) {
	hasher := lib.NewPasswordHashWithCost(bcrypt.MinCost)

	t.Run("replaced meanwhile", func(t *testing.T) {
		s := newOTPService(t, nil)
		otp := createOTP(t, s, "1")
		var replacement string
		racing, err := service.NewOTPServiceWithHasher(redisDB, testConfig(), hookedHasher{hasher, func() {
			replacement = createOTP(t, s, "1")
		}})
		require.NoError(t, err)
		require.ErrorIs(t, racing.VerifyOTP(t.Context(), "1", otp), service.ErrInvalidOTP)
		require.NoError(t, s.VerifyOTP(t.Context(), "1", replacement))
	})

	t.Run("Redis fails", func(t *testing.T) {
		otp := createOTP(t, newOTPService(t, nil), "1")
		down := false
		db := hookedDB(t, func(redis.Cmder) error {
			if down {
				return errRedis
			}
			return nil
		})
		s, err := service.NewOTPServiceWithHasher(db, testConfig(), hookedHasher{hasher, func() { down = true }})
		require.NoError(t, err)
		require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", otp), errRedis)
	})
}
