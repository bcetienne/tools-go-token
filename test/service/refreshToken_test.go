package service

import (
	"crypto/sha256"
	"encoding/hex"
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
	for _, config := range []lib.Config{
		{},
		{RefreshTokenTTL: time.Hour, RefreshTokenMaxLifetime: -1},
		{RefreshTokenTTL: time.Hour, RefreshTokenReuseGrace: -1},
	} {
		_, err = service.NewRefreshTokenService(redisDB, config)
		require.Error(t, err)
	}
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
	for userID, token := range others {
		assertRefresh(t, s, userID, token, false)
	}
	assert.NotContains(t, dumpRedis(t), "refresh:")
}

// A rotation or a sign-in under way while the tokens are revoked must not leave
// a valid token behind.
func TestRevokeAllDuringRotation(t *testing.T) {
	revocations := map[string]func(*service.RefreshTokenService) error{
		"user":     func(s *service.RefreshTokenService) error { return s.RevokeAllUserRefreshTokens(t.Context(), "1") },
		"everyone": func(s *service.RefreshTokenService) error { return s.RevokeAllRefreshTokens(t.Context()) },
	}
	for name, revoke := range revocations {
		t.Run(name, func(t *testing.T) {
			s := newRefreshService(t, nil)
			generation, err := s.RefreshGeneration(t.Context(), "1")
			require.NoError(t, err)
			old, err := s.ConsumeRefreshToken(t.Context(), "1", createRefresh(t, s, "1"))
			require.NoError(t, err)

			require.NoError(t, revoke(s))
			_, err = s.ReplaceRefreshToken(t.Context(), "1", old, nil)
			require.ErrorIs(t, err, service.ErrInvalidToken)
			_, err = s.CreateRefreshTokenAt(t.Context(), "1", generation, nil)
			require.ErrorIs(t, err, service.ErrInvalidToken)

			// The user signs in again, and rotates.
			generation, err = s.RefreshGeneration(t.Context(), "1")
			require.NoError(t, err)
			token, err := s.CreateRefreshTokenAt(t.Context(), "1", generation, []byte("phone"))
			require.NoError(t, err)
			old, err = s.ConsumeRefreshToken(t.Context(), "1", token)
			require.NoError(t, err)
			token, err = s.ReplaceRefreshToken(t.Context(), "1", old, old.Data)
			require.NoError(t, err)
			got, err := s.VerifyRefreshToken(t.Context(), "1", token)
			require.NoError(t, err)
			assert.Equal(t, "phone", string(got.Data))
		})
	}
}

// The tokens are refused from the start of the revocation, even when their
// deletion fails or misses one.
func TestRevokeAllBeforeDeletion(t *testing.T) {
	s := newRefreshService(t, nil)
	token := createRefresh(t, s, "1")
	other := createRefresh(t, s, "2")
	broken, err := service.NewRefreshTokenService(hookedDB(t, failOn("scan")), testConfig())
	require.NoError(t, err)

	require.ErrorIs(t, broken.RevokeAllUserRefreshTokens(t.Context(), "1"), errRedis)
	assertRefresh(t, s, "1", token, false)
	assertRefresh(t, s, "2", other, true)
	list, err := s.ListRefreshTokens(t.Context(), "1")
	require.NoError(t, err)
	assert.Empty(t, list)

	require.ErrorIs(t, broken.RevokeAllRefreshTokens(t.Context()), errRedis)
	assertRefresh(t, s, "2", other, false)
}

// rotate exchanges a token for a new one.
func rotate(t *testing.T, s *service.RefreshTokenService, userID, token string) string {
	t.Helper()
	old, err := s.ConsumeRefreshToken(t.Context(), userID, token)
	require.NoError(t, err)
	next, err := s.ReplaceRefreshToken(t.Context(), userID, old, old.Data)
	require.NoError(t, err)
	return next
}

func TestRefreshTokenReused(t *testing.T) {
	s := newRefreshService(t, nil)
	first := createRefresh(t, s, "1")
	other := createRefresh(t, s, "1")
	second := rotate(t, s, "1", first)
	third := rotate(t, s, "1", second)

	// Reading is not using.
	assertRefresh(t, s, "1", first, false)
	assertRefresh(t, s, "1", third, true)

	_, err := s.ConsumeRefreshToken(t.Context(), "1", first)
	require.ErrorIs(t, err, service.ErrRefreshTokenReused)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	assertRefresh(t, s, "1", third, false)
	assertRefresh(t, s, "1", other, true) // another session
	list, err := s.ListRefreshTokens(t.Context(), "1")
	require.NoError(t, err)
	assert.Len(t, list, 1)

	// Reported once.
	for _, token := range []string{first, second, third} {
		_, err = s.ConsumeRefreshToken(t.Context(), "1", token)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		require.NotErrorIs(t, err, service.ErrRefreshTokenReused)
	}
}

// The session is revoked while the other holder of the token is getting the
// next one.
func TestRefreshTokenReusedDuringRotation(t *testing.T) {
	s := newRefreshService(t, nil)
	token := createRefresh(t, s, "1")
	old, err := s.ConsumeRefreshToken(t.Context(), "1", token)
	require.NoError(t, err)
	_, err = s.ConsumeRefreshToken(t.Context(), "1", token)
	require.ErrorIs(t, err, service.ErrRefreshTokenReused)
	_, err = s.ReplaceRefreshToken(t.Context(), "1", old, nil)
	require.ErrorIs(t, err, service.ErrInvalidToken)
}

func TestRefreshTokenReuseGrace(t *testing.T) {
	s := newRefreshService(t, func(c *lib.Config) { c.RefreshTokenReuseGrace = 300 * time.Millisecond })
	first := createRefresh(t, s, "1")
	second := rotate(t, s, "1", first)

	_, err := s.ConsumeRefreshToken(t.Context(), "1", first)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	require.NotErrorIs(t, err, service.ErrRefreshTokenReused)
	assertRefresh(t, s, "1", second, true)

	time.Sleep(350 * time.Millisecond)
	_, err = s.ConsumeRefreshToken(t.Context(), "1", first)
	require.ErrorIs(t, err, service.ErrRefreshTokenReused)
	assertRefresh(t, s, "1", second, false)
}

// After signing out everywhere, an old token says nothing about a theft.
func TestRefreshTokenReusedAfterRevokeAll(t *testing.T) {
	s := newRefreshService(t, nil)
	first := createRefresh(t, s, "1")
	rotate(t, s, "1", first)
	require.NoError(t, s.RevokeAllUserRefreshTokens(t.Context(), "1"))
	_, err := s.ConsumeRefreshToken(t.Context(), "1", first)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	require.NotErrorIs(t, err, service.ErrRefreshTokenReused)
}

func TestRefreshTokenMaxLifetime(t *testing.T) {
	const lifetime = 500 * time.Millisecond
	s := newRefreshService(t, func(c *lib.Config) { c.RefreshTokenMaxLifetime = lifetime })
	token := createRefresh(t, s, "1")
	started, err := s.VerifyRefreshToken(t.Context(), "1", token)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), started.StartedAt, 5*time.Second)
	assert.Equal(t, started.StartedAt, started.CreatedAt)

	time.Sleep(50 * time.Millisecond)
	token = rotate(t, s, "1", token)
	got, err := s.VerifyRefreshToken(t.Context(), "1", token)
	require.NoError(t, err)
	assert.Equal(t, started.StartedAt, got.StartedAt)
	assert.True(t, got.CreatedAt.After(got.StartedAt))
	assert.WithinDuration(t, started.StartedAt.Add(lifetime), got.ExpiresAt, 40*time.Millisecond)

	// Consumed before the end, replaced after it.
	old, err := s.ConsumeRefreshToken(t.Context(), "1", token)
	require.NoError(t, err)
	time.Sleep(lifetime)
	_, err = s.ReplaceRefreshToken(t.Context(), "1", old, nil)
	require.ErrorIs(t, err, service.ErrInvalidToken)
}

// Signing out during a rotation, or with a token already replaced, ends the
// session.
func TestRevokeRefreshTokenAlreadyUsed(t *testing.T) {
	s := newRefreshService(t, nil)
	first := createRefresh(t, s, "1")
	second := rotate(t, s, "1", first)
	require.NoError(t, s.RevokeRefreshToken(t.Context(), first, "1"))
	assertRefresh(t, s, "1", second, false)

	token := createRefresh(t, s, "1")
	old, err := s.ConsumeRefreshToken(t.Context(), "1", token)
	require.NoError(t, err)
	require.NoError(t, s.RevokeRefreshTokenByID(t.Context(), "1", old.ID))
	_, err = s.ReplaceRefreshToken(t.Context(), "1", old, nil)
	require.ErrorIs(t, err, service.ErrInvalidToken)
}

// The generation lives as long as the tokens created in it.
func TestRefreshGenerationOutlivesTokens(t *testing.T) {
	s := newRefreshService(t, nil)
	short, err := service.NewRefreshTokenService(redisDB, lib.Config{RefreshTokenTTL: time.Hour})
	require.NoError(t, err)
	require.NoError(t, short.RevokeAllRefreshTokens(t.Context()))
	require.NoError(t, short.RevokeAllUserRefreshTokens(t.Context(), "1"))
	createRefresh(t, s, "1")
	createRefresh(t, short, "1") // does not shorten it
	for _, key := range []string{"refresh_generation", "refresh_generation:1"} {
		assert.Greater(t, redisDB.PTTL(t.Context(), key).Val(), 23*time.Hour, key)
	}
}

// The tokens of v5.0 are Redis strings: they stay valid until they are revoked.
func TestRefreshTokenOfV50(t *testing.T) {
	s := newRefreshService(t, nil)
	set := func(token string) {
		sum := sha256.Sum256([]byte(token))
		require.NoError(t, redisDB.Set(t.Context(), "refresh:1:"+hex.EncodeToString(sum[:]), "phone", time.Hour).Err())
	}
	set("old")
	old, err := s.ConsumeRefreshToken(t.Context(), "1", "old")
	require.NoError(t, err)
	assert.Equal(t, "phone", string(old.Data))
	assertRefresh(t, s, "1", "old", false)
	assert.Zero(t, old.StartedAt)
	next, err := s.ReplaceRefreshToken(t.Context(), "1", old, old.Data)
	require.NoError(t, err)
	_, err = s.ConsumeRefreshToken(t.Context(), "1", "old")
	require.ErrorIs(t, err, service.ErrRefreshTokenReused)
	assertRefresh(t, s, "1", next, false)

	require.NoError(t, s.RevokeAllUserRefreshTokens(t.Context(), "1"))
	set("missed by the deletion")
	assertRefresh(t, s, "1", "missed by the deletion", false)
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
		"create at": func(s *service.RefreshTokenService, u string) error {
			_, err := s.CreateRefreshTokenAt(t.Context(), u, "", nil)
			return err
		},
		"replace": func(s *service.RefreshTokenService, u string) error {
			_, err := s.ReplaceRefreshToken(t.Context(), u, service.RefreshToken{}, nil)
			return err
		},
		"generation": func(s *service.RefreshTokenService, u string) error {
			_, err := s.RefreshGeneration(t.Context(), u)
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
