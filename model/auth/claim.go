package auth

import (
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// KeyTypeAccess is the KeyType of an access token.
const KeyTypeAccess = "access"

// Claim holds the claims of an access token. The user ID is in Subject.
type Claim struct {
	KeyType string `json:"key_type"`
	Email   string `json:"email,omitempty"`
	// Scope is a space-separated list (RFC 8693, section 4.2).
	Scope string `json:"scope,omitempty"`
	// ClientID is the OAuth client the token was issued to (RFC 8693,
	// section 4.3).
	ClientID string `json:"client_id,omitempty"`
	// Extra holds the claims of the application, apart from the others so
	// that they cannot replace one.
	Extra map[string]any `json:"ext,omitempty"`
	jwt.RegisteredClaims
}

// HasScope reports whether Scope contains scope.
func (c *Claim) HasScope(scope string) bool {
	return slices.Contains(strings.Fields(c.Scope), scope)
}
