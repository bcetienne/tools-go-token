package lib

import "time"

// Config configures the services. Each constructor checks the fields it needs
// and refuses a missing one: there are no default lifetimes.
type Config struct {
	// Issuer is the iss claim of the access tokens. Required by
	// AccessTokenService.
	Issuer string

	// JWTSecret signs the access tokens (HS256): MinJWTSecretLength bytes at
	// least. Required by AccessTokenService.
	JWTSecret string

	// Audience is the aud claim of the access tokens. When it is empty, the
	// tokens have no audience, and a token that has one is refused.
	Audience string

	// KeyPrefix comes first in the name of every Redis key, e.g. "mcp:" for
	// "mcp:refresh:<user ID>:<hash>". Two services with different prefixes
	// never accept each other's tokens.
	KeyPrefix string

	// Lifetimes, each required by its own service.
	AccessTokenTTL   time.Duration
	RefreshTokenTTL  time.Duration
	PasswordResetTTL time.Duration
	OTPTTL           time.Duration
}

// MinJWTSecretLength is the shortest accepted JWTSecret, in bytes: a key for
// HS256 has at least 256 bits (RFC 7518, section 3.2).
const MinJWTSecretLength = 32
