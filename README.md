# tools-go-token

Tokens for Go applications: JWT access tokens, and refresh tokens, password reset tokens and one-time passwords (OTP) stored in Redis. With password hashing and a few validators.

- **Access tokens**: stateless JWT (HS256), with issuer, audience, scope, client and custom claims
- **Refresh tokens**: several per user (one per device), with data attached, listed and revoked one by one or all at once
- **Password reset tokens**: one per user, short-lived
- **One-time passwords**: 6 digits, one per user, 5 attempts
- Redis never holds a usable token, only hashes
- A token to use once works once, even when it is used several times at the same moment

## Installation

```bash
go get github.com/bcetienne/tools-go-token/v5
```

Go 1.26+ and Redis 6.0+. Coming from v4: see the migration guide in [CHANGELOG.md](CHANGELOG.md).

## Configuration

```go
config := lib.Config{
	Issuer:           "https://api.example.com",
	JWTSecret:        os.Getenv("JWT_SECRET"), // 32 bytes at least
	AccessTokenTTL:   15 * time.Minute,
	RefreshTokenTTL:  7 * 24 * time.Hour,
	PasswordResetTTL: 15 * time.Minute,
	OTPTTL:           10 * time.Minute,
}
rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
```

| Field | Used by | |
|---|---|---|
| `Issuer`, `JWTSecret`, `AccessTokenTTL` | access tokens | required |
| `Audience` | access tokens | optional |
| `RefreshTokenTTL` | refresh tokens | required |
| `RefreshTokenMaxLifetime`, `RefreshTokenReuseGrace` | refresh tokens | optional |
| `PasswordResetTTL` | password reset tokens | required |
| `OTPTTL` | one-time passwords | required |
| `OTPLimit`, `OTPLimitWindow` | one-time passwords | optional, together |
| `KeyPrefix` | everything in Redis | optional |

There are no default values: a constructor fails without a field it requires.

## Usage

### Access tokens

```go
access, err := service.NewAccessTokenService(config)

token, err := access.CreateAccessToken(auth.NewUser(userID, email))

claim, err := access.VerifyAccessToken(token)
switch {
case errors.Is(err, jwt.ErrTokenExpired):
	// right but expired: the client can refresh its session
case err != nil:
	// refused
}
userID := claim.Subject
```

`VerifyAccessToken` checks the signature, the algorithm, the lifetime, the issuer, the audience and the type of the token. More claims:

```go
token, err := access.CreateAccessToken(user,
	service.WithScope("stats:read"),
	service.WithClientID("claude"),
	service.WithExtra(map[string]any{"league": leagueID}),
)

if !claim.HasScope("stats:read") {
	// forbidden: the scope is up to the caller
}
```

### Refresh tokens

```go
refresh, err := service.NewRefreshTokenService(rdb, config)

token, err := refresh.CreateRefreshToken(ctx, userID)
token, err := refresh.CreateRefreshTokenWithData(ctx, userID, []byte("iPhone"))

// Rotation: only one call succeeds for a given token.
old, err := refresh.ConsumeRefreshToken(ctx, userID, token)
if errors.Is(err, service.ErrInvalidToken) {
	// sign in again
}
token, err = refresh.ReplaceRefreshToken(ctx, userID, old, old.Data)

sessions, err := refresh.ListRefreshTokens(ctx, userID)       // ID, Data, ExpiresAt
err = refresh.RevokeRefreshTokenByID(ctx, userID, sessions[0].ID)
err = refresh.RevokeRefreshToken(ctx, token, userID)          // sign out
err = refresh.RevokeAllUserRefreshTokens(ctx, userID)         // sign out everywhere
```

The tokens that replace each other are one session. Using a token twice means that someone else may have it: `ConsumeRefreshToken` fails with `ErrRefreshTokenReused` (an `ErrInvalidToken` too) and revokes the session. `RefreshTokenReuseGrace` leaves a few seconds to a client that sends a token twice by accident, and `RefreshTokenMaxLifetime` ends a session however often its token is replaced.

Signing out everywhere also refuses the token of a rotation under way, as `ReplaceRefreshToken` then fails with `ErrInvalidToken`. To get the same for a sign-in, read the generation before what you check:

```go
generation, err := refresh.RefreshGeneration(ctx, userID)
// then read the password hash and compare it
token, err := refresh.CreateRefreshTokenAt(ctx, userID, generation, nil)
```

After a password change, save the new password and then revoke, so that a sign-in with the old one opens no session.

`VerifyRefreshToken` reads a token and leaves it valid. The services need the user ID with the token: send both to the client, e.g. `<user ID>.<token>`.

### Password reset tokens

```go
resets, err := service.NewPasswordResetService(rdb, config)

token, err := resets.CreatePasswordResetToken(ctx, userID) // replaces the previous one
err = resets.VerifyPasswordResetToken(ctx, userID, token)  // e.g. to show the form
err = resets.ConsumePasswordResetToken(ctx, userID, token) // before saving the new password
```

### One-time passwords

```go
otps, err := service.NewOTPService(rdb, config)

otp, err := otps.CreateOTP(ctx, userID) // replaces the previous one
err = otps.VerifyOTP(ctx, userID, otp)  // works once
switch {
case errors.Is(err, service.ErrTooManyOTPAttempts):
	// a new code is needed
case errors.Is(err, service.ErrInvalidOTP):
	// wrong or expired
}
```

Limit how often a user can ask for a code, since each one comes with new attempts: `OTPLimit: 5, OTPLimitWindow: time.Hour` makes `CreateOTP` fail with `ErrTooManyOTPs` after 5 codes in an hour.

### Two kinds of tokens in one application

Give each its own configuration, so that neither accepts the tokens of the other:

```go
mcpConfig := config
mcpConfig.JWTSecret = mcpSecret
mcpConfig.Audience = "mcp"
mcpConfig.KeyPrefix = "mcp:"
```

### Passwords and validators

```go
hasher := lib.NewPasswordHash() // bcrypt, cost 14
hash, err := hasher.Hash(password)
ok := hasher.CheckHash(password, hash) // for an unknown account, give "" as the hash

passwords := validation.NewPasswordValidation()
passwords.SetMinLength(12)
ok = passwords.IsPasswordStrengthEnough(password)
ok = validation.NewEmailValidation().IsValidEmail(email)
```

## Redis keys

| Key | Value |
|---|---|
| `<prefix>refresh:<user ID>:<SHA-256 of the token>` | hash: the data, the generation, the session and the creation of the token |
| `<prefix>refresh_generation`, `<prefix>refresh_generation:<user ID>` | changed to revoke every token |
| `<prefix>refresh_family:<user ID>:<SHA-256 of the first token>` | start of a session |
| `<prefix>refresh_used:<user ID>:<SHA-256 of the token>` | hash: a token already used and its session |
| `<prefix>password_reset:<user ID>` | SHA-256 of the token |
| `<prefix>otp_count:<user ID>` | one-time passwords created in the window |
| `<prefix>otp:<user ID>` | hash: bcrypt of the code, number of attempts |

Each key expires with its token, a generation with the last token created in it.

## Development

```bash
# The tests empty this database: give a disposable Redis
docker run -d --rm -p 6399:6379 redis:7-alpine
export TEST_REDIS_URL=redis://localhost:6399/0

go test -race ./...
golangci-lint run
```

## License

MIT, see [LICENSE](LICENSE).
