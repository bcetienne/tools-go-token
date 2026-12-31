package service

import (
	"strings"
	"testing"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	modelAuth "github.com/bcetienne/tools-go-token/v5/model/auth"
	"github.com/bcetienne/tools-go-token/v5/service"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testUser = modelAuth.NewUser("user-1", "user@example.com")

func newAccessService(t *testing.T, change func(*lib.Config)) *service.AccessTokenService {
	t.Helper()
	config := testConfig()
	if change != nil {
		change(&config)
	}
	s, err := service.NewAccessTokenService(config)
	require.NoError(t, err)
	return s
}

func TestNewAccessTokenServiceInvalidConfig(t *testing.T) {
	for name, change := range map[string]func(*lib.Config){
		"no issuer":    func(c *lib.Config) { c.Issuer = "" },
		"short secret": func(c *lib.Config) { c.JWTSecret = strings.Repeat("s", lib.MinJWTSecretLength-1) },
		"no ttl":       func(c *lib.Config) { c.AccessTokenTTL = 0 },
		"negative ttl": func(c *lib.Config) { c.AccessTokenTTL = -time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			config := testConfig()
			change(&config)
			_, err := service.NewAccessTokenService(config)
			require.Error(t, err)
		})
	}
}

func TestAccessToken(t *testing.T) {
	s := newAccessService(t, nil)
	token, err := s.CreateAccessToken(testUser)
	require.NoError(t, err)

	claim, err := s.VerifyAccessToken(token)
	require.NoError(t, err)
	assert.Equal(t, "user-1", claim.Subject)
	assert.Equal(t, "user@example.com", claim.Email)
	assert.Equal(t, "tests", claim.Issuer)
	assert.NotEmpty(t, claim.ID)
	assert.Empty(t, claim.Audience)
	assert.WithinDuration(t, time.Now().Add(15*time.Minute), claim.ExpiresAt.Time, 5*time.Second)

	for _, user := range []*modelAuth.User{nil, modelAuth.NewUser("", "user@example.com")} {
		_, err := s.CreateAccessToken(user)
		require.ErrorIs(t, err, service.ErrInvalidUserID)
	}
}

func TestAccessTokenOptions(t *testing.T) {
	s := newAccessService(t, func(c *lib.Config) { c.Audience = "mcp" })
	token, err := s.CreateAccessToken(testUser,
		service.WithScope("stats:read decks:read"),
		service.WithClientID("claude"),
		// Kept apart: it cannot replace the subject.
		service.WithExtra(map[string]any{"sub": "admin", "league": "l-1"}),
	)
	require.NoError(t, err)

	claim, err := s.VerifyAccessToken(token)
	require.NoError(t, err)
	assert.Equal(t, jwt.ClaimStrings{"mcp"}, claim.Audience)
	assert.Equal(t, "claude", claim.ClientID)
	assert.Equal(t, "user-1", claim.Subject)
	assert.Equal(t, map[string]any{"sub": "admin", "league": "l-1"}, claim.Extra)
	assert.True(t, claim.HasScope("stats:read"))
	assert.True(t, claim.HasScope("decks:read"))
	assert.False(t, claim.HasScope("stats"))
	assert.False(t, claim.HasScope(""))
}

func TestAccessTokenOfAnotherService(t *testing.T) {
	session := newAccessService(t, nil)
	for name, other := range map[string]*service.AccessTokenService{
		"audience": newAccessService(t, func(c *lib.Config) { c.Audience = "mcp" }),
		"issuer":   newAccessService(t, func(c *lib.Config) { c.Issuer = "other" }),
		"secret":   newAccessService(t, func(c *lib.Config) { c.JWTSecret = strings.Repeat("x", 32) }),
	} {
		t.Run(name, func(t *testing.T) {
			token, err := other.CreateAccessToken(testUser)
			require.NoError(t, err)
			_, err = session.VerifyAccessToken(token)
			require.ErrorIs(t, err, service.ErrInvalidToken)

			token, err = session.CreateAccessToken(testUser)
			require.NoError(t, err)
			_, err = other.VerifyAccessToken(token)
			require.ErrorIs(t, err, service.ErrInvalidToken)
		})
	}
}

func TestVerifyAccessTokenRefused(t *testing.T) {
	s := newAccessService(t, nil)
	secret := []byte(testConfig().JWTSecret)
	past := jwt.NewNumericDate(time.Now().Add(-time.Hour))
	future := jwt.NewNumericDate(time.Now().Add(time.Hour))

	tests := map[string]struct {
		method  jwt.SigningMethod
		key     any
		change  func(*modelAuth.Claim)
		expired bool
	}{
		"expired":                  {change: func(c *modelAuth.Claim) { c.ExpiresAt = past }, expired: true},
		"expired and wrong issuer": {change: func(c *modelAuth.Claim) { c.ExpiresAt, c.Issuer = past, "other" }},
		"expired and wrong type":   {change: func(c *modelAuth.Claim) { c.ExpiresAt, c.KeyType = past, "refresh" }},
		"expired with an audience": {change: func(c *modelAuth.Claim) { c.ExpiresAt, c.Audience = past, jwt.ClaimStrings{"mcp"} }},
		"no expiry":                {change: func(c *modelAuth.Claim) { c.ExpiresAt = nil }},
		"not valid yet":            {change: func(c *modelAuth.Claim) { c.NotBefore = future }},
		"issued in the future":     {change: func(c *modelAuth.Claim) { c.IssuedAt = future }},
		"no type":                  {change: func(c *modelAuth.Claim) { c.KeyType = "" }},
		"no subject":               {change: func(c *modelAuth.Claim) { c.Subject = "" }},
		"other algorithm":          {method: jwt.SigningMethodHS512},
		"no signature":             {method: jwt.SigningMethodNone, key: jwt.UnsafeAllowNoneSignatureType},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			claim := modelAuth.Claim{KeyType: modelAuth.KeyTypeAccess, RegisteredClaims: jwt.RegisteredClaims{
				Issuer: "tests", Subject: "user-1", ExpiresAt: future,
			}}
			if tt.change != nil {
				tt.change(&claim)
			}
			if tt.method == nil {
				tt.method = jwt.SigningMethodHS256
			}
			if tt.key == nil {
				tt.key = secret
			}
			token, err := jwt.NewWithClaims(tt.method, claim).SignedString(tt.key)
			require.NoError(t, err)

			got, err := s.VerifyAccessToken(token)
			require.ErrorIs(t, err, service.ErrInvalidToken)
			assert.Nil(t, got)
			if tt.expired {
				assert.ErrorIs(t, err, jwt.ErrTokenExpired)
			} else {
				assert.NotErrorIs(t, err, jwt.ErrTokenExpired)
			}
		})
	}

	for _, token := range []string{"", "a.b.c", "not a token"} {
		_, err := s.VerifyAccessToken(token)
		require.ErrorIs(t, err, service.ErrInvalidToken)
	}
}
