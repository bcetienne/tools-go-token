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

	// RefreshTokenMaxLifetime is how long a session can last, however often its
	// refresh token is replaced. Without it, there is no limit.
	RefreshTokenMaxLifetime time.Duration

	// RefreshTokenReuseGrace is how long a refresh token already used is only
	// refused, for a client that sends it twice by accident. After that, using
	// it again revokes the session. Without it, that happens at once.
	RefreshTokenReuseGrace time.Duration

	// OTPLimit is how many one-time passwords a user can get in OTPLimitWindow,
	// counted from the first one. Set both, or none for no limit: each code
	// comes with new attempts, and costs a bcrypt hash.
	OTPLimit       int
	OTPLimitWindow time.Duration
}

// MinJWTSecretLength is the shortest accepted JWTSecret, in bytes: a key for
// HS256 has at least 256 bits (RFC 7518, section 3.2).
const MinJWTSecretLength = 32
