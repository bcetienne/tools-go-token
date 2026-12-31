package service

import (
	"context"
	"log"
	"os"
	"testing"

	"github.com/bcetienne/tools-go-token/v4/lib"
	"github.com/redis/go-redis/v9"
)

var (
	// Redis client for all token services
	redisDB *redis.Client

	// Shared config
	config *lib.Config
)

// TestMain connects to the Redis of TEST_REDIS_URL. There is no default: the
// tests delete every token of that database.
func TestMain(m *testing.M) {
	url := os.Getenv("TEST_REDIS_URL")
	if url == "" {
		log.Fatal("TEST_REDIS_URL is not set: give a disposable Redis, e.g. redis://localhost:6399/0")
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		log.Fatalf("Cannot parse TEST_REDIS_URL: %s", err)
	}

	redisDB = redis.NewClient(opts)
	if err := redisDB.Ping(context.Background()).Err(); err != nil {
		log.Fatalf("Cannot ping Redis: %s", err)
	}

	// Initialize shared config
	refreshTokenTTL := "24h"
	passwordResetTTL := "24h"
	otpTTL := "24h"
	config = &lib.Config{
		RefreshTokenTTL:  &refreshTokenTTL,
		PasswordResetTTL: &passwordResetTTL,
		OTPTTL:           &otpTTL,
	}

	os.Exit(m.Run())
}
