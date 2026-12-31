# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [5.1.0] - 2026-12-31

### Security

- Revoking every refresh token (`RevokeAllUserRefreshTokens`, `RevokeAllRefreshTokens`) takes effect in one step. Before, a token being exchanged for a new one at the same moment could leave a valid token behind
- Using a refresh token twice revokes the session it belongs to, that is the tokens created from it with `ReplaceRefreshToken`. `ConsumeRefreshToken` then fails with `ErrRefreshTokenReused`, which is an `ErrInvalidToken` too
- `RevokeRefreshToken` and `RevokeRefreshTokenByID` revoke the session: a token being replaced at the same moment does not survive
- `CheckHash` takes as long for an empty hash as for a wrong password: the time of the answer does not tell that an account does not exist
- `NewPasswordHashWithCost` with a cost under 4 gives the default cost, 14. bcrypt silently gave 10

**To do in the application**, the new version alone is not enough:

- Exchange a token with `ConsumeRefreshToken` then `ReplaceRefreshToken`, instead of `CreateRefreshToken`
- When something is checked before a token is created, such as a password, read `RefreshGeneration` before it and create the token with `CreateRefreshTokenAt`
- Set `RefreshTokenReuseGrace` (a few seconds) if a client can send the same token twice by accident
- Set `OTPLimit` and `OTPLimitWindow`, unless the application already limits how often a user can ask for a code

### Added

- Refresh tokens: `ReplaceRefreshToken`, `RefreshGeneration`, `CreateRefreshTokenAt`, `RefreshToken.CreatedAt`, `RefreshToken.StartedAt`
- `Config.RefreshTokenMaxLifetime`: how long a session can last, however often its token is replaced
- `Config.RefreshTokenReuseGrace`
- `Config.OTPLimit` and `Config.OTPLimitWindow`: how many one-time passwords a user can get, `ErrTooManyOTPs` above
- `validation.MaxPasswordLength` and `PasswordHasMaxLength`

### Changed

- `IsPasswordStrengthEnough` refuses a password over 72 bytes, which `Hash` could not hash
- A refresh token is a Redis hash instead of a string. The tokens of v5.0 stay valid, and join a session when they are replaced. Going back to v5.0 signs out the users who signed in or refreshed since the upgrade: v5.0 fails to read their tokens (`WRONGTYPE`)

## [5.0.0] - 2026-12-31

### Security

- Redis no longer holds usable tokens: refresh tokens and password reset tokens are stored as SHA-256 hashes
- `ConsumeRefreshToken` and `ConsumePasswordResetToken` check and revoke a token in one step: it works only once, even when it is used several times at the same moment
- OTP: an attempt is counted before the code is compared, so simultaneous attempts cannot exceed the limit, and a code works only once
- `VerifyAccessToken` checks the algorithm, the issuer, the audience and the type of the token, and requires an expiry
- The JWT secret has 32 bytes at least
- Errors no longer contain the names of the Redis keys
- A user ID with `*`, `?`, `[` or `:` cannot revoke the tokens of another user

### Added

- Access tokens: `Config.Audience`, `WithScope`, `WithClientID`, `WithExtra`, `Claim.HasScope`
- Refresh tokens: `CreateRefreshTokenWithData`, `ListRefreshTokens`, `RevokeRefreshTokenByID`
- `Config.KeyPrefix`, to keep several kinds of tokens apart in one Redis
- Errors to compare with `errors.Is`: `ErrInvalidToken`, `ErrInvalidUserID`, `ErrInvalidOTP`, `ErrTooManyOTPAttempts`
- `lib.NewPasswordHashWithCost` and `service.NewOTPServiceWithHasher`: choose the bcrypt cost, e.g. a low one in tests

### Changed - BREAKING

- `lib.Config` is filled by field, with `time.Duration` lifetimes and no default value; the constructors take it by value, without a context, and return an error
- The `Create…` methods return a `string` instead of a `*string`
- The `Verify…` methods return an error for an invalid token instead of `false`
- A nil context is no longer accepted
- Go 1.26

### Removed

- `lib.NewConfig`, and the Redis and `OTPSecret` fields of `Config`
- `lib.RedisClient`: use `redis.NewClient`
- `RevokePasswordResetToken`: use `ConsumePasswordResetToken`
- `model/refresh-token`, deprecated in 4.1.0: use `model/auth`
- The interfaces of the services: declare the one you need where you use it

### Migration from v4

**The tokens in Redis are no longer valid after the upgrade**: every user signs in again once, and a pending password reset or OTP must be asked again. The keys of v4 expire by themselves; `RevokeAllUserRefreshTokens` and `RevokeAllRefreshTokens` delete them too. The access tokens of v4 stay valid until they expire.

```go
// v4
ttl := "168h"
config := lib.NewConfig(issuer, secret, "15m", "", "", "", 0, &ttl, nil, nil)
refresh, err := service.NewRefreshTokenService(ctx, rdb, config)
token, err := refresh.CreateRefreshToken(ctx, userID) // *string

valid, err := refresh.VerifyRefreshToken(ctx, userID, token)
if err != nil || !valid { /* … */ }
err = refresh.RevokeRefreshToken(ctx, token, userID)

// v5
config := lib.Config{Issuer: issuer, JWTSecret: secret, AccessTokenTTL: 15 * time.Minute, RefreshTokenTTL: 168 * time.Hour}
refresh, err := service.NewRefreshTokenService(rdb, config)
token, err := refresh.CreateRefreshToken(ctx, userID) // string

_, err = refresh.ConsumeRefreshToken(ctx, userID, token)
switch {
case errors.Is(err, service.ErrInvalidToken): // sign in again
case err != nil: // Redis
}
```

### Internal

- GitLab CI: formatting, lint, `go mod tidy`, tests against a Redis service
- Dependencies updated
- Tests use the Redis of `TEST_REDIS_URL` instead of testcontainers

---

## [4.1.0] - 2026-02-19

### Added

- New `model/auth` package with `User`, `UserInterface`, and `Claim` types
  - `auth.NewUser(id, email string)` replaces `refresh_token.NewAuthUser`
  - `auth.User` replaces `refresh_token.AuthUser`
  - `auth.UserInterface` replaces `refresh_token.AuthUserInterface`
  - `auth.Claim` replaces `refresh_token.Claim`

### Deprecated

- `model/refresh-token` models moved to `model/auth` — will be removed in v5.0.0
  - `refresh_token.AuthUser` → use `auth.User`
  - `refresh_token.AuthUserInterface` → use `auth.UserInterface`
  - `refresh_token.Claim` → use `auth.Claim`
  - `refresh_token.NewAuthUser` → use `auth.NewUser`
  - Aliases are in place: existing code continues to compile without changes

### Internal

- `service/accessToken.go` updated to use `model/auth` types directly

---

## [4.0.0] - 2026-02-10

### Changed - BREAKING

- **User ID Type**: All user IDs changed from `int` to `string` across all services
  - `RefreshTokenService`: `CreateRefreshToken(ctx, userID string)` (was `int`)
  - `PasswordResetService`: `CreatePasswordResetToken(ctx, userID string)` (was `int`)
  - `OTPService`: `CreateOTP(ctx, userID string)` (was `int`)
  - Validation: User IDs validated as non-empty strings (was `> 0` for ints)
- **AuthUser Model**: Unified identifier structure
  - Old: `NewAuthUser(userID int, uuid string, email string)` with separate `UserID` and `UserUUID` fields
  - New: `NewAuthUser(id string, email string)` with single `ID` field
  - Supports UUIDs, numeric IDs as strings, or any unique identifier
- **JWT Claim Structure**: Aligned with RFC 7519 standards
  - User ID moved from custom `user_id` claim to standard `sub` (Subject) claim
  - Email moved from `sub` to custom `email` claim
  - Access user ID via `claim.Subject` instead of `claim.UserID`
- **Module Path**: Updated to `github.com/bcetienne/tools-go-token/v3` for semantic versioning

### Benefits

- **Platform Flexibility**: Support for both UUID-based and numeric ID systems
- **Standards Compliance**: JWT tokens now follow RFC 7519 recommendations
- **Unified API**: Single ID field simplifies user identity management
- **Type Safety**: String IDs prevent accidental ID confusion across different platforms

### Migration Guide

```go
// v3.x (old)
user := NewAuthUser(123, "550e8400-...", "user@example.com")
token, _ := refreshService.CreateRefreshToken(ctx, 123)
userID := claim.UserID  // int

// v4.x (new)
user := NewAuthUser("123", "user@example.com")  // or UUID: "550e8400-..."
token, _ := refreshService.CreateRefreshToken(ctx, "123")
userID := claim.Subject  // string
```

### Implementation Details

- Redis key patterns remain compatible: `refresh:{userID}:{token}`, `password_reset:{userID}`, `otp:{userID}`
- All 116 tests updated and passing
- Complete documentation update in CLAUDE.md and README.md

---

## [3.1.0] - 2026-02-06

### Added
- Complete godoc documentation for all public API elements (36 items)
  - Service layer: AccessTokenService, RefreshTokenService, PasswordResetService
  - Validation layer: IsIncomingTokenValid function
  - Library layer: Config and RedisClient types
  - Model layer: AuthUser and Claim types
- Documentation follows godoc standards with examples and detailed descriptions

### Fixed
- test/lib/config_test.go: Add missing otpSecret and otpTTL parameters to NewConfig calls (8 fixes)
- test/service/otp_test.go: Fix TestOTPInvalidConfig to expect error from NewOTPService
- All tests now pass (exit code 0)

## [3.0.0] - 2026-02-06

### Added
- **OTP (One-Time Password) service** for passwordless authentication via email
  - 6-digit numeric codes generated with crypto/rand
  - Bcrypt hashing (cost factor 14) for secure storage in Redis
  - Rate limiting: maximum 5 verification attempts per OTP
  - Single-use enforcement: auto-revoked after successful verification
  - Single active code per user (creating new code invalidates previous)
  - Configurable TTL (default: 10 minutes)
  - Automatic expiration via Redis TTL for both OTP and attempts counter
- OTP validation module (`validation/otp.go`)
- GenerateOTP function in `lib/misc.go`
- 40 comprehensive tests for OTP service (116 total tests in project)
- Complete OTP documentation in README.md

### Changed
- **BREAKING**: `lib.NewConfig()` signature changed - added `otpSecret` and `otpTTL` parameters
  - Old: `NewConfig(issuer, jwtSecret, jwtExpiry, redisAddr, redisPwd, redisDB, refreshTokenTTL, passwordResetTTL)`
  - New: `NewConfig(issuer, jwtSecret, jwtExpiry, redisAddr, redisPwd, otpSecret, redisDB, refreshTokenTTL, passwordResetTTL, otpTTL)`
- Updated README with OTP usage examples, Redis key patterns, and security considerations
- Test count: 76 → 116 tests

### Fixed
- Race condition in OTP `incrementAttempts` (INCR then EXPIRE) - now uses atomic SET operations
- Rate limiting now checks before OTP verification (prevents brute force attacks)

### Security
- OTP codes hashed with bcrypt (cost 14) preventing rainbow table attacks
- Rate limiting prevents brute force (5 attempts max)
- Automatic TTL expiration for both OTP and attempts counter
- Single-use tokens prevent replay attacks

---

## [2.0.0] - 2026-02-04

### Changed
- **BREAKING**: Migrated from PostgreSQL to Redis for token storage
  - Removed PostgreSQL dependencies and query builder
  - Removed automatic schema/table management
  - All tokens now stored in Redis with automatic TTL expiration
- **BREAKING**: Simplified service initialization (no more database migrations)
- Refactored RefreshToken service for Redis storage
  - Multi-token pattern: `refresh:{userID}:{token}`
  - Value: "1" (existence check)
- Refactored PasswordReset service for Redis storage
  - Single-token pattern: `password_reset:{userID}`
  - Value: token string (comparison check)
- Updated all tests to use TestContainers with Redis instead of PostgreSQL
- Complete README rewrite with Redis-specific documentation

### Added
- Redis client utilities (`lib/redisClient.go`)
- Automatic token expiration via Redis TTL
- Flexible TTL configuration (RefreshTokenTTL, PasswordResetTTL)

### Removed
- PostgreSQL dependencies
- Query builder module (`lib/queryBuilder.go`)
- Token model (`model/token.go`)
- Database migration system

### Performance
- Significantly faster operations (in-memory Redis vs disk-based PostgreSQL)
- No manual cleanup jobs needed (Redis TTL handles expiration)
- Connection pooling built into go-redis client

---

## [1.0.0] - 2025-09-12

### Added
- JWT Access Token service with secure authentication
- Refresh Tokens service with PostgreSQL persistence
- Password Reset service with temporary tokens
- Password validation (complexity, length, prohibited words)
- RFC-compliant email validation
- Secure password hashing with bcrypt
- Automatic management of PostgreSQL schemas and tables
- Comprehensive testing with TestContainers
- Complete documentation

### Security
- Bcrypt with cost factor 14
- Cryptographically secure tokens
- Protection against SQL injection
- Strict validation of user input
