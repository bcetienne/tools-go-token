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

func newRefreshService(t *testing.T, change func(*lib.Config)) *service.RefreshTokenService {
	t.Helper()
	require.NoError(t, redisDB.FlushDB(t.Context()).Err())
	config := testConfig()
	if change != nil {
		change(&config)
	}
	s, err := service.NewRefreshTokenService(redisDB, config)
	require.NoError(t, err)
	return s
}

func createRefresh(t *testing.T, s *service.RefreshTokenService, userID string) string {
	t.Helper()
	token, err := s.CreateRefreshToken(t.Context(), userID)
	require.NoError(t, err)
	return token
}

func assertRefresh(t *testing.T, s *service.RefreshTokenService, userID, token string, valid bool) {
	t.Helper()
	_, err := s.VerifyRefreshToken(t.Context(), userID, token)
	if valid {
		assert.NoError(t, err)
	} else {
		assert.ErrorIs(t, err, service.ErrInvalidToken)
	}
}

func TestNewRefreshTokenServiceInvalidConfig(t *testing.T) {
	_, err := service.NewRefreshTokenService(nil, testConfig())
	require.Error(t, err)
	_, err = service.NewRefreshTokenService(redisDB, lib.Config{})
	require.Error(t, err)
}

func TestRefreshToken(t *testing.T) {
	s := newRefreshService(t, nil)
	first, second := createRefresh(t, s, "1"), createRefresh(t, s, "1")
	assert.Len(t, first, 255)
	assert.NotEqual(t, first, second)

	got, err := s.VerifyRefreshToken(t.Context(), "1", first)
	require.NoError(t, err)
	assert.Empty(t, got.Data)
	assert.WithinDuration(t, time.Now().Add(24*time.Hour), got.ExpiresAt, 5*time.Second)

	assertRefresh(t, s, "1", first, true) // verified, not consumed
	assertRefresh(t, s, "1", second, true)
	assertRefresh(t, s, "2", first, false)
	for _, token := range []string{"", "unknown", first + "x"} {
		assertRefresh(t, s, "1", token, false)
	}
}

func TestRefreshTokenNotInRedis(t *testing.T) {
	s := newRefreshService(t, nil)
	token := createRefresh(t, s, "1")
	dump := dumpRedis(t)
	assert.NotContains(t, dump, token)

	// What Redis has is not a token.
	list, err := s.ListRefreshTokens(t.Context(), "1")
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Contains(t, dump, list[0].ID)
	assertRefresh(t, s, "1", list[0].ID, false)
}

func TestRefreshTokenExpires(t *testing.T) {
	s := newRefreshService(t, func(c *lib.Config) { c.RefreshTokenTTL = 50 * time.Millisecond })
	token := createRefresh(t, s, "1")
	time.Sleep(100 * time.Millisecond)
	assertRefresh(t, s, "1", token, false)
}

func TestConsumeRefreshToken(t *testing.T) {
	s := newRefreshService(t, nil)
	token, err := s.CreateRefreshTokenWithData(t.Context(), "1", []byte(`{"scope":"stats:read"}`))
	require.NoError(t, err)
	other := createRefresh(t, s, "1")

	_, err = s.ConsumeRefreshToken(t.Context(), "2", token)
	require.ErrorIs(t, err, service.ErrInvalidToken)

	got, err := s.ConsumeRefreshToken(t.Context(), "1", token)
	require.NoError(t, err)
	assert.JSONEq(t, `{"scope":"stats:read"}`, string(got.Data))

	_, err = s.ConsumeRefreshToken(t.Context(), "1", token)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	assertRefresh(t, s, "1", other, true)
}

func TestConsumeRefreshTokenAtOnce(t *testing.T) {
	s := newRefreshService(t, nil)
	for range 20 {
		token := createRefresh(t, s, "1")
		assert.Equal(t, 1, countSuccesses(10, func() error {
			_, err := s.ConsumeRefreshToken(t.Context(), "1", token)
			return err
		}))
	}
}

func TestRefreshTokenKeyPrefix(t *testing.T) {
	session := newRefreshService(t, nil)
	mcp, err := service.NewRefreshTokenService(redisDB, lib.Config{RefreshTokenTTL: time.Hour, KeyPrefix: "mcp:"})
	require.NoError(t, err)

	sessionToken, mcpToken := createRefresh(t, session, "1"), createRefresh(t, mcp, "1")
	assertRefresh(t, session, "1", mcpToken, false)
	assertRefresh(t, mcp, "1", sessionToken, false)

	require.NoError(t, session.RevokeAllRefreshTokens(t.Context()))
	assertRefresh(t, session, "1", sessionToken, false)
	assertRefresh(t, mcp, "1", mcpToken, true)
}

func TestListRefreshTokens(t *testing.T) {
	s := newRefreshService(t, nil)
	short, err := service.NewRefreshTokenService(redisDB, lib.Config{RefreshTokenTTL: time.Hour})
	require.NoError(t, err)
	_, err = short.CreateRefreshTokenWithData(t.Context(), "1", []byte("phone"))
	require.NoError(t, err)
	_, err = s.CreateRefreshTokenWithData(t.Context(), "1", []byte("laptop"))
	require.NoError(t, err)
	createRefresh(t, s, "2")
	createRefresh(t, s, "1:2")
	// A token of v4.
	require.NoError(t, redisDB.Set(t.Context(), "refresh:1:"+strings.Repeat("a", 255), "1", time.Hour).Err())

	list, err := s.ListRefreshTokens(t.Context(), "1")
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, "laptop", string(list[0].Data))
	assert.Equal(t, "phone", string(list[1].Data))
	assert.WithinDuration(t, time.Now().Add(time.Hour), list[1].ExpiresAt, 5*time.Second)

	list, err = s.ListRefreshTokens(t.Context(), "3")
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestRevokeRefreshToken(t *testing.T) {
	s := newRefreshService(t, nil)
	first, second, third := createRefresh(t, s, "1"), createRefresh(t, s, "1"), createRefresh(t, s, "1")

	require.NoError(t, s.RevokeRefreshToken(t.Context(), first, "1"))
	require.NoError(t, s.RevokeRefreshToken(t.Context(), first, "1")) // again
	assertRefresh(t, s, "1", first, false)

	got, err := s.VerifyRefreshToken(t.Context(), "1", second)
	require.NoError(t, err)
	require.NoError(t, s.RevokeRefreshTokenByID(t.Context(), "2", got.ID)) // another user
	assertRefresh(t, s, "1", second, true)
	require.NoError(t, s.RevokeRefreshTokenByID(t.Context(), "1", got.ID))
	assertRefresh(t, s, "1", second, false)
	assertRefresh(t, s, "1", third, true)
}

func TestRevokeAllUserRefreshTokens(t *testing.T) {
	s := newRefreshService(t, nil)
	first, second := createRefresh(t, s, "1"), createRefresh(t, s, "1")
	others := map[string]string{}
	for _, userID := range []string{"2", "11", "1:2", "*"} {
		others[userID] = createRefresh(t, s, userID)
	}
	v4 := "refresh:1:" + strings.Repeat("a", 255)
	require.NoError(t, redisDB.Set(t.Context(), v4, "1", time.Hour).Err())

	require.NoError(t, s.RevokeAllUserRefreshTokens(t.Context(), "1"))
	assertRefresh(t, s, "1", first, false)
	assertRefresh(t, s, "1", second, false)
	assert.Zero(t, redisDB.Exists(t.Context(), v4).Val())
	for userID, token := range others {
		assertRefresh(t, s, userID, token, true)
	}

	// "*" is a user ID, not a pattern.
	require.NoError(t, s.RevokeAllUserRefreshTokens(t.Context(), "*"))
	assertRefresh(t, s, "*", others["*"], false)
	assertRefresh(t, s, "2", others["2"], true)

	require.NoError(t, s.RevokeAllRefreshTokens(t.Context()))
	assert.Empty(t, dumpRedis(t))
}

func TestRefreshTokenErrors(t *testing.T) {
	config := testConfig()
	broken, err := service.NewRefreshTokenService(unreachableDB(t), config)
	require.NoError(t, err)

	calls := map[string]func(s *service.RefreshTokenService, userID string) error{
		"create": func(s *service.RefreshTokenService, u string) error {
			_, err := s.CreateRefreshToken(t.Context(), u)
			return err
		},
		"verify": func(s *service.RefreshTokenService, u string) error {
			_, err := s.VerifyRefreshToken(t.Context(), u, "secret-token")
			return err
		},
		"consume": func(s *service.RefreshTokenService, u string) error {
			_, err := s.ConsumeRefreshToken(t.Context(), u, "secret-token")
			return err
		},
		"list": func(s *service.RefreshTokenService, u string) error {
			_, err := s.ListRefreshTokens(t.Context(), u)
			return err
		},
		"revoke": func(s *service.RefreshTokenService, u string) error {
			return s.RevokeRefreshToken(t.Context(), "secret-token", u)
		},
		"revoke all": func(s *service.RefreshTokenService, u string) error {
			return s.RevokeAllUserRefreshTokens(t.Context(), u)
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, call(broken, ""), service.ErrInvalidUserID)

			// Redis down is not an invalid token, and the error has no secret.
			err := call(broken, "1")
			require.Error(t, err)
			require.NotErrorIs(t, err, service.ErrInvalidToken)
			assert.NotContains(t, err.Error(), "secret-token")
		})
	}
}
