package lib

import (
	"testing"
	"time"

	"github.com/bcetienne/tools-go-token/v5/lib"
	"golang.org/x/crypto/bcrypt"
)

func Test_Lib_PasswordHash_Hash(t *testing.T) {
	t.Run("Success: Hash password", func(t *testing.T) {
		passwordHash := lib.NewPasswordHashWithCost(bcrypt.MinCost)
		hash, err := passwordHash.Hash("SecurePassw0rd!")
		if err != nil {
			t.Fatalf("Hash trigger an error %v", err)
		}
		if len(hash) == 0 {
			t.Fatalf("Hash password is empty")
		}
	})
}

func Test_Lib_PasswordHash_Hash_EmptyString(t *testing.T) {
	t.Run("Fail: Hash password - Empty string", func(t *testing.T) {
		passwordHash := lib.NewPasswordHashWithCost(bcrypt.MinCost)
		hash, err := passwordHash.Hash("")
		if err == nil || len(hash) > 0 {
			t.Fatal("Hash should not be generated with empty string !")
		}
	})
}

func Test_Lib_PasswordHash_CheckHash_Success(t *testing.T) {
	t.Run("Success: Check hash password", func(t *testing.T) {
		password := "SecurePassw0rd!"
		passwordHash := lib.NewPasswordHashWithCost(bcrypt.MinCost)
		hash, err := passwordHash.Hash(password)
		if err != nil {
			t.Fatalf("Hash trigger an error %v", err)
		}
		if len(hash) == 0 {
			t.Fatalf("Hash password is empty")
		}
		if passwordHash.CheckHash(password, hash) != true {
			t.Fatalf("Hash %s does not belong to this password %s !", hash, password)
		}
	})
}

func Test_Lib_PasswordHash_CheckHash_Fail(t *testing.T) {
	t.Run("Fail: Check hash with bad password", func(t *testing.T) {
		password := "SecurePassw0rd!"
		passwordHash := lib.NewPasswordHashWithCost(bcrypt.MinCost)
		hash, err := passwordHash.Hash(password)
		if err != nil {
			t.Fatalf("Hash trigger an error %v", err)
		}
		if len(hash) == 0 {
			t.Fatalf("Hash password is empty")
		}
		password = "BadPassw0rd!"
		if passwordHash.CheckHash(password, hash) != false {
			t.Fatalf("Hash %s does not belong to this password %s !", hash, password)
		}
	})
}

func Test_Lib_PasswordHash_CheckHash_Fail_InvalidHash(t *testing.T) {
	t.Run("Fail: Check hash with invalid hash", func(t *testing.T) {
		password := "SecurePassw0rd!"
		passwordHash := lib.NewPasswordHashWithCost(bcrypt.MinCost)
		hash, err := passwordHash.Hash(password)
		if err != nil {
			t.Fatalf("Hash trigger an error %v", err)
		}
		if len(hash) == 0 {
			t.Fatalf("Hash password is empty")
		}
		hash = "baadHash"
		if passwordHash.CheckHash(password, hash) != false {
			t.Fatalf("Hash %s does not belong to this password %s !", hash, password)
		}
	})
}

func Test_Lib_PasswordHash_CheckHash_Fail_EmptyHash(t *testing.T) {
	t.Run("Fail: Check hash with empty hash", func(t *testing.T) {
		password := "SecurePassw0rd!"
		passwordHash := lib.NewPasswordHashWithCost(bcrypt.MinCost)
		hash, err := passwordHash.Hash(password)
		if err != nil {
			t.Fatalf("Hash trigger an error %v", err)
		}
		if len(hash) == 0 {
			t.Fatalf("Hash password is empty")
		}
		hash = ""
		if passwordHash.CheckHash(password, hash) != false {
			t.Fatalf("Hash %s does not belong to this password %s !", hash, password)
		}
	})
}

func Test_Lib_PasswordHash_CheckHash_Fail_EmptyPassword(t *testing.T) {
	t.Run("Fail: Check hash with empty password", func(t *testing.T) {
		password := "SecurePassw0rd!"
		passwordHash := lib.NewPasswordHashWithCost(bcrypt.MinCost)
		hash, err := passwordHash.Hash(password)
		if err != nil {
			t.Fatalf("Hash trigger an error %v", err)
		}
		if len(hash) == 0 {
			t.Fatalf("Hash password is empty")
		}
		password = ""
		if passwordHash.CheckHash(password, hash) != false {
			t.Fatalf("Hash %s does not belong to this password %s !", hash, password)
		}
	})
}

// An unknown account (no hash) must take as long as a wrong password.
func Test_Lib_PasswordHash_CheckHash_EmptyHashTakesAsLong(t *testing.T) {
	passwordHash := lib.NewPasswordHashWithCost(10)
	hash, err := passwordHash.Hash("SecurePassw0rd!")
	if err != nil {
		t.Fatal(err)
	}
	measure := func(hash string) time.Duration {
		start := time.Now()
		if passwordHash.CheckHash("BadPassw0rd!", hash) {
			t.Fatal("wrong password accepted")
		}
		return time.Since(start)
	}
	if wrong, unknown := measure(hash), measure(""); unknown < wrong/4 {
		t.Fatalf("empty hash checked in %s, a wrong password in %s", unknown, wrong)
	}
}

func Test_Lib_PasswordHash_Cost(t *testing.T) {
	tests := map[string]struct {
		hasher *lib.PasswordHash
		want   int
	}{
		"default":     {lib.NewPasswordHash(), 14},
		"zero value":  {&lib.PasswordHash{}, 14},
		"custom cost": {lib.NewPasswordHashWithCost(5), 5},
		"too low":     {lib.NewPasswordHashWithCost(3), 14},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			hash, err := tt.hasher.Hash("SecurePassw0rd!")
			if err != nil {
				t.Fatal(err)
			}
			got, err := bcrypt.Cost([]byte(hash))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("cost = %d, want %d", got, tt.want)
			}
		})
	}
}
