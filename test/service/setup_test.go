package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// Redis client for all token services
var redisDB *redis.Client

func testConfig() lib.Config {
	return lib.Config{
		Issuer:           "tests",
		JWTSecret:        strings.Repeat("s", lib.MinJWTSecretLength),
		AccessTokenTTL:   15 * time.Minute,
		RefreshTokenTTL:  24 * time.Hour,
		PasswordResetTTL: 24 * time.Hour,
		OTPTTL:           24 * time.Hour,
	}
}

// unreachableDB is a Redis client that always fails.
func unreachableDB(t *testing.T) *redis.Client {
	t.Helper()
	db := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1})
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// dumpRedis returns the names and values of every key.
func dumpRedis(t *testing.T) string {
	t.Helper()
	var dump strings.Builder
	keys, err := redisDB.Keys(t.Context(), "*").Result()
	require.NoError(t, err)
	for _, key := range keys {
		value, err := redisDB.Get(t.Context(), key).Result()
		if err != nil { // the one-time passwords are Redis hashes
			fields, err := redisDB.HGetAll(t.Context(), key).Result()
			require.NoError(t, err)
			value = fmt.Sprint(fields)
		}
		dump.WriteString(key + "=" + value + "\n")
	}
	return dump.String()
}

// countSuccesses runs fn n times at once and counts the calls without error.
func countSuccesses(n int, fn func() error) int {
	var successes atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range n {
		wg.Go(func() {
			<-start
			if fn() == nil {
				successes.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(successes.Load())
}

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

	os.Exit(m.Run())
}

// commandHook runs before each command, also in a pipeline. An error fails the
// command.
type commandHook func(cmd redis.Cmder) error

func (h commandHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h commandHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if err := h(cmd); err != nil {
			cmd.SetErr(err)
			return err
		}
		return next(ctx, cmd)
	}
}

func (h commandHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, cmd := range cmds {
			if err := h(cmd); err != nil {
				cmd.SetErr(err)
				return err
			}
		}
		return next(ctx, cmds)
	}
}

// hookedDB is redisDB with a hook: Redis failing in the middle of a call, or
// another client acting between two commands.
func hookedDB(t *testing.T, hook commandHook) *redis.Client {
	t.Helper()
	db := redis.NewClient(redisDB.Options())
	db.AddHook(hook)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

var errRedis = errors.New("redis is down")

// failOn fails the commands of this name.
func failOn(name string) commandHook {
	return func(cmd redis.Cmder) error {
		if cmd.Name() == name {
			return errRedis
		}
		return nil
	}
}

// breakRandom makes crypto/rand.Reader fail for the length of the test.
func breakRandom(t *testing.T) {
	t.Helper()
	reader := rand.Reader
	rand.Reader = iotest.ErrReader(errors.New("no entropy"))
	t.Cleanup(func() { rand.Reader = reader })
}
