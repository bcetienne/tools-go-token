package auth

import (
	"testing"

	"github.com/bcetienne/tools-go-token/v5/model/auth"
	"github.com/stretchr/testify/assert"
)

func TestUser(t *testing.T) {
	var user auth.UserInterface = auth.NewUser("user-1", "user@example.com")
	assert.Equal(t, "user-1", user.GetID())
	assert.Equal(t, "user@example.com", user.GetEmail())
}
