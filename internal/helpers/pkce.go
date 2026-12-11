package helpers

import (
	"fmt"

	"github.com/giantswarm/mcp-oauth/internal/constants"
)

// ValidatePKCEStringFormat validates an RFC 7636 verifier or plain challenge.
func ValidatePKCEStringFormat(name, value string) error {
	if len(value) < constants.MinCodeVerifierLength {
		return fmt.Errorf("%s must be at least %d characters (RFC 7636)", name, constants.MinCodeVerifierLength)
	}
	if len(value) > constants.MaxCodeVerifierLength {
		return fmt.Errorf("%s must be at most %d characters (RFC 7636)", name, constants.MaxCodeVerifierLength)
	}
	for _, ch := range value {
		switch {
		case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
		case ch == '-', ch == '.', ch == '_', ch == '~':
		default:
			return fmt.Errorf("%s contains invalid characters (must be [A-Za-z0-9-._~])", name)
		}
	}
	return nil
}
