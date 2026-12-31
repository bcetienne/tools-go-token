package service

import (
	"errors"
	"fmt"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	modelAuth "github.com/bcetienne/tools-go-token/v5/model/auth"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// accessTokenLeeway is the clock difference accepted between two servers.
const accessTokenLeeway = 5 * time.Second

// AccessTokenService issues and checks stateless JWT access tokens (HS256).
type AccessTokenService struct {
	issuer   string
	audience string
	secret   []byte
	ttl      time.Duration
	parser   *jwt.Parser
}

// NewAccessTokenService returns an AccessTokenService. It needs Issuer,
// JWTSecret and AccessTokenTTL, and uses Audience.
func NewAccessTokenService(config lib.Config) (*AccessTokenService, error) {
	switch {
	case config.Issuer == "":
		return nil, errors.New("issuer is empty")
	case len(config.JWTSecret) < lib.MinJWTSecretLength:
		return nil, fmt.Errorf("jwt secret is shorter than %d bytes", lib.MinJWTSecretLength)
	case config.AccessTokenTTL <= 0:
		return nil, errors.New("access token ttl is not positive")
	}

	options := []jwt.ParserOption{
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(config.Issuer),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(accessTokenLeeway),
	}
	if config.Audience != "" {
		options = append(options, jwt.WithAudience(config.Audience))
	}
	return &AccessTokenService{
		issuer:   config.Issuer,
		audience: config.Audience,
		secret:   []byte(config.JWTSecret),
		ttl:      config.AccessTokenTTL,
		parser:   jwt.NewParser(options...),
	}, nil
}

// AccessTokenOption adds claims to an access token.
type AccessTokenOption func(*modelAuth.Claim)

// WithScope sets the scope claim, a space-separated list.
func WithScope(scope string) AccessTokenOption {
	return func(c *modelAuth.Claim) { c.Scope = scope }
}

// WithClientID sets the client_id claim: the OAuth client the token is for.
func WithClientID(clientID string) AccessTokenOption {
	return func(c *modelAuth.Claim) { c.ClientID = clientID }
}

// WithExtra sets the claims of the application (Claim.Extra). Anyone who holds
// the token can read them. Numbers are read back as float64.
func WithExtra(extra map[string]any) AccessTokenOption {
	return func(c *modelAuth.Claim) { c.Extra = extra }
}

// CreateAccessToken returns a signed access token for user.
func (s *AccessTokenService) CreateAccessToken(user *modelAuth.User, options ...AccessTokenOption) (string, error) {
	if user == nil || user.ID == "" {
		return "", ErrInvalidUserID
	}

	now := time.Now()
	claim := &modelAuth.Claim{
		KeyType: modelAuth.KeyTypeAccess,
		Email:   user.Email,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.issuer,
			Subject:   user.ID,
			ExpiresAt: jwt.NewNumericDate(now.Add(s.ttl)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ID:        uuid.NewString(),
		},
	}
	if s.audience != "" {
		claim.Audience = jwt.ClaimStrings{s.audience}
	}
	for _, option := range options {
		option(claim)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claim).SignedString(s.secret)
	if err != nil {
		return "", fmt.Errorf("sign access token: %w", err)
	}
	return token, nil
}

// VerifyAccessToken checks the signature, the algorithm, the lifetime, the
// issuer, the audience and the type of an access token, and returns its claims.
//
// Every error is an ErrInvalidToken. It is a jwt.ErrTokenExpired too when the
// token is right but for its expiry: the client can refresh its session.
// The scope is up to the caller (Claim.HasScope).
func (s *AccessTokenService) VerifyAccessToken(token string) (*modelAuth.Claim, error) {
	claim := &modelAuth.Claim{}
	_, err := s.parser.ParseWithClaims(token, claim, func(*jwt.Token) (any, error) { return s.secret, nil })

	expired := errors.Is(err, jwt.ErrTokenExpired)
	if err != nil && !expired {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	// A token that is expired can have other faults: they come first.
	for _, fault := range []error{jwt.ErrTokenInvalidIssuer, jwt.ErrTokenInvalidAudience, jwt.ErrTokenNotValidYet, jwt.ErrTokenUsedBeforeIssued, jwt.ErrTokenRequiredClaimMissing} {
		if errors.Is(err, fault) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidToken, fault)
		}
	}
	switch {
	case claim.KeyType != modelAuth.KeyTypeAccess:
		return nil, fmt.Errorf("%w: not an access token", ErrInvalidToken)
	case claim.Subject == "":
		return nil, fmt.Errorf("%w: no subject", ErrInvalidToken)
	case s.audience == "" && len(claim.Audience) > 0:
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, jwt.ErrTokenInvalidAudience)
	case expired:
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, jwt.ErrTokenExpired)
	}
	return claim, nil
}
