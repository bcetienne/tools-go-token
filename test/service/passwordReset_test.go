package service

import (
	"strings"
	"testing"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"github.com/bcetienne/tools-go-token/v5/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newResetService(t *testing.T, change func(*lib.Config)) *service.PasswordResetService {
	t.Helper()
	require.NoError(t, redisDB.FlushDB(t.Context()).Err())
	config := testConfig()
	if change != nil {
		change(&config)
	}
	s, err := service.NewPasswordResetService(redisDB, config)
	require.NoError(t, err)
	return s
}

func createReset(t *testing.T, s *service.PasswordResetService, userID string) string {
	t.Helper()
	token, err := s.CreatePasswordResetToken(t.Context(), userID)
	require.NoError(t, err)
	return token
}

func TestNewPasswordResetServiceInvalidConfig(t *testing.T) {
	_, err := service.NewPasswordResetService(nil, testConfig())
	require.Error(t, err)
	_, err = service.NewPasswordResetService(redisDB, lib.Config{})
	require.Error(t, err)
}

func TestPasswordResetToken(t *testing.T) {
	s := newResetService(t, nil)
	old := createReset(t, s, "1")
	token := createReset(t, s, "1")
	assert.Len(t, token, 32)
	assert.NotContains(t, dumpRedis(t), token)

	require.NoError(t, s.VerifyPasswordResetToken(t.Context(), "1", token))
	for name, wrong := range map[string]string{
		"replaced": old, "empty": "", "too long": token + "x", "unknown": strings.Repeat("a", 32),
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, s.VerifyPasswordResetToken(t.Context(), "1", wrong), service.ErrInvalidToken)
			require.ErrorIs(t, s.ConsumePasswordResetToken(t.Context(), "1", wrong), service.ErrInvalidToken)
		})
	}
	require.ErrorIs(t, s.VerifyPasswordResetToken(t.Context(), "2", token), service.ErrInvalidToken)
	require.ErrorIs(t, s.ConsumePasswordResetToken(t.Context(), "2", token), service.ErrInvalidToken)

	// Still valid after the wrong ones, then only once.
	require.NoError(t, s.ConsumePasswordResetToken(t.Context(), "1", token))
	require.ErrorIs(t, s.ConsumePasswordResetToken(t.Context(), "1", token), service.ErrInvalidToken)
	require.ErrorIs(t, s.VerifyPasswordResetToken(t.Context(), "1", token), service.ErrInvalidToken)
}

func TestConsumePasswordResetTokenAtOnce(t *testing.T) {
	s := newResetService(t, nil)
	for range 20 {
		token := createReset(t, s, "1")
		assert.Equal(t, 1, countSuccesses(10, func() error {
			return s.ConsumePasswordResetToken(t.Context(), "1", token)
		}))
	}
}

func TestPasswordResetTokenExpires(t *testing.T) {
	s := newResetService(t, func(c *lib.Config) { c.PasswordResetTTL = 50 * time.Millisecond })
	token := createReset(t, s, "1")
	time.Sleep(100 * time.Millisecond)
	require.ErrorIs(t, s.ConsumePasswordResetToken(t.Context(), "1", token), service.ErrInvalidToken)
}

func TestRevokeAllPasswordResetTokens(t *testing.T) {
	s := newResetService(t, nil)
	first, second := createReset(t, s, "1"), createReset(t, s, "2")
	require.NoError(t, redisDB.Set(t.Context(), "password_reset_cooldown:1", "1", 0).Err())

	require.NoError(t, s.RevokeAllPasswordResetTokens(t.Context()))
	require.ErrorIs(t, s.VerifyPasswordResetToken(t.Context(), "1", first), service.ErrInvalidToken)
	require.ErrorIs(t, s.VerifyPasswordResetToken(t.Context(), "2", second), service.ErrInvalidToken)
	assert.Equal(t, "password_reset_cooldown:1=1\n", dumpRedis(t))
}

func TestPasswordResetErrors(t *testing.T) {
	s, err := service.NewPasswordResetService(unreachableDB(t), testConfig())
	require.NoError(t, err)
	for name, call := range map[string]func(userID string) error{
		"create":  func(u string) error { _, err := s.CreatePasswordResetToken(t.Context(), u); return err },
		"verify":  func(u string) error { return s.VerifyPasswordResetToken(t.Context(), u, "token") },
		"consume": func(u string) error { return s.ConsumePasswordResetToken(t.Context(), u, "token") },
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, call(""), service.ErrInvalidUserID)
			err := call("1")
			require.Error(t, err)
			require.NotErrorIs(t, err, service.ErrInvalidToken)
		})
	}
	require.Error(t, s.RevokeAllPasswordResetTokens(t.Context()))
}
