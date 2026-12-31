package service

import (
	"testing"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"github.com/bcetienne/tools-go-token/v5/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func newOTPService(t *testing.T, change func(*lib.Config)) *service.OTPService {
	t.Helper()
	require.NoError(t, redisDB.FlushDB(t.Context()).Err())
	config := testConfig()
	if change != nil {
		change(&config)
	}
	s, err := service.NewOTPServiceWithHasher(redisDB, config, lib.NewPasswordHashWithCost(bcrypt.MinCost))
	require.NoError(t, err)
	return s
}

func createOTP(t *testing.T, s *service.OTPService, userID string) string {
	t.Helper()
	otp, err := s.CreateOTP(t.Context(), userID)
	require.NoError(t, err)
	return otp
}

// wrongOTP returns a well-formed code other than otp.
func wrongOTP(otp string) string {
	if otp == "000000" {
		return "000001"
	}
	return "000000"
}

func TestNewOTPServiceInvalidConfig(t *testing.T) {
	_, err := service.NewOTPService(nil, testConfig())
	require.Error(t, err)
	_, err = service.NewOTPService(redisDB, lib.Config{})
	require.Error(t, err)
	for _, config := range []lib.Config{
		{OTPTTL: time.Hour, OTPLimit: 3},
		{OTPTTL: time.Hour, OTPLimitWindow: time.Hour},
		{OTPTTL: time.Hour, OTPLimit: -1, OTPLimitWindow: time.Hour},
		{OTPTTL: time.Hour, OTPLimitWindow: -time.Hour},
	} {
		_, err = service.NewOTPService(redisDB, config)
		require.Error(t, err)
	}
	_, err = service.NewOTPServiceWithHasher(redisDB, testConfig(), nil)
	require.Error(t, err)
	_, err = service.NewOTPService(redisDB, testConfig())
	require.NoError(t, err)
}

func TestOTP(t *testing.T) {
	s := newOTPService(t, nil)
	otp := createOTP(t, s, "1")
	assert.Regexp(t, `^\d{6}$`, otp)

	for _, wrong := range []string{"", "12345", "1234567", "abcdef", wrongOTP(otp)} {
		require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", wrong), service.ErrInvalidOTP)
	}
	require.ErrorIs(t, s.VerifyOTP(t.Context(), "2", otp), service.ErrInvalidOTP)

	require.NoError(t, s.VerifyOTP(t.Context(), "1", otp))
	require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", otp), service.ErrInvalidOTP) // only once
}

func TestOTPNotInRedis(t *testing.T) {
	s := newOTPService(t, nil)
	createOTP(t, s, "1")
	fields, err := redisDB.HGetAll(t.Context(), "otp:1").Result()
	require.NoError(t, err)
	require.Len(t, fields, 1)
	_, err = bcrypt.Cost([]byte(fields["hash"]))
	require.NoError(t, err)
}

func TestOTPAttempts(t *testing.T) {
	s := newOTPService(t, nil)
	otp := createOTP(t, s, "1")
	for range service.MaxOTPAttempts - 1 {
		require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", wrongOTP(otp)), service.ErrInvalidOTP)
	}
	require.NoError(t, s.VerifyOTP(t.Context(), "1", otp)) // the last attempt

	otp = createOTP(t, s, "1")
	for range service.MaxOTPAttempts {
		require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", wrongOTP(otp)), service.ErrInvalidOTP)
	}
	require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", otp), service.ErrTooManyOTPAttempts)

	// A new code comes with new attempts.
	otp = createOTP(t, s, "1")
	require.NoError(t, s.VerifyOTP(t.Context(), "1", otp))
}

func TestOTPLimit(t *testing.T) {
	limit := func(c *lib.Config) { c.OTPLimit, c.OTPLimitWindow = 3, 500*time.Millisecond }
	s := newOTPService(t, limit)
	assert.Equal(t, 3, countSuccesses(10, func() error { _, err := s.CreateOTP(t.Context(), "1"); return err }))
	_, err := s.CreateOTP(t.Context(), "1")
	require.ErrorIs(t, err, service.ErrTooManyOTPs)
	createOTP(t, s, "2") // another user

	time.Sleep(550 * time.Millisecond) // the refused calls did not extend it
	createOTP(t, s, "1")
	createOTP(t, s, "1")
	otp := createOTP(t, s, "1")
	_, err = s.CreateOTP(t.Context(), "1")
	require.ErrorIs(t, err, service.ErrTooManyOTPs)
	require.NoError(t, s.VerifyOTP(t.Context(), "1", otp)) // the last one stays valid

	config := testConfig()
	limit(&config)
	broken, err := service.NewOTPServiceWithHasher(hookedDB(t, failOn("evalsha")), config, lib.NewPasswordHashWithCost(bcrypt.MinCost))
	require.NoError(t, err)
	_, err = broken.CreateOTP(t.Context(), "1")
	require.ErrorIs(t, err, errRedis)
}

// countingHasher counts the codes compared.
type countingHasher struct {
	*lib.PasswordHash
	compared chan struct{}
}

func (h countingHasher) CheckHash(password, hash string) bool {
	h.compared <- struct{}{}
	return h.PasswordHash.CheckHash(password, hash)
}

func TestOTPAttemptsAtOnce(t *testing.T) {
	require.NoError(t, redisDB.FlushDB(t.Context()).Err())
	hasher := countingHasher{lib.NewPasswordHashWithCost(bcrypt.MinCost), make(chan struct{}, 100)}
	s, err := service.NewOTPServiceWithHasher(redisDB, testConfig(), hasher)
	require.NoError(t, err)

	otp := createOTP(t, s, "1")
	assert.Zero(t, countSuccesses(50, func() error { return s.VerifyOTP(t.Context(), "1", wrongOTP(otp)) }))
	assert.Len(t, hasher.compared, service.MaxOTPAttempts)

	otp = createOTP(t, s, "1")
	assert.Equal(t, 1, countSuccesses(service.MaxOTPAttempts, func() error { return s.VerifyOTP(t.Context(), "1", otp) }))
}

func TestOTPExpires(t *testing.T) {
	s := newOTPService(t, func(c *lib.Config) { c.OTPTTL = 100 * time.Millisecond })
	otp := createOTP(t, s, "1")
	require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", wrongOTP(otp)), service.ErrInvalidOTP)
	time.Sleep(200 * time.Millisecond)
	require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", otp), service.ErrInvalidOTP)
	assert.Empty(t, dumpRedis(t))
}

func TestOTPOfV4(t *testing.T) {
	s := newOTPService(t, nil)
	require.NoError(t, redisDB.Set(t.Context(), "otp:1", "$2a$04$hash", time.Hour).Err())
	require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", "123456"), service.ErrInvalidOTP)
	otp := createOTP(t, s, "1")
	require.NoError(t, s.VerifyOTP(t.Context(), "1", otp))
}

func TestRevokeOTP(t *testing.T) {
	s := newOTPService(t, nil)
	first, second, third := createOTP(t, s, "1"), createOTP(t, s, "2"), createOTP(t, s, "3")

	require.NoError(t, s.RevokeOTP(t.Context(), "1"))
	require.NoError(t, s.RevokeOTP(t.Context(), "1")) // again
	require.ErrorIs(t, s.VerifyOTP(t.Context(), "1", first), service.ErrInvalidOTP)
	require.NoError(t, s.VerifyOTP(t.Context(), "2", second))

	require.NoError(t, s.RevokeAllOTPs(t.Context()))
	require.ErrorIs(t, s.VerifyOTP(t.Context(), "3", third), service.ErrInvalidOTP)
}

func TestOTPErrors(t *testing.T) {
	s, err := service.NewOTPServiceWithHasher(unreachableDB(t), testConfig(), lib.NewPasswordHashWithCost(bcrypt.MinCost))
	require.NoError(t, err)
	for name, call := range map[string]func(userID string) error{
		"create": func(u string) error { _, err := s.CreateOTP(t.Context(), u); return err },
		"verify": func(u string) error { return s.VerifyOTP(t.Context(), u, "123456") },
		"revoke": func(u string) error { return s.RevokeOTP(t.Context(), u) },
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, call(""), service.ErrInvalidUserID)
			err := call("1")
			require.Error(t, err)
			require.NotErrorIs(t, err, service.ErrInvalidOTP)
		})
	}
}
