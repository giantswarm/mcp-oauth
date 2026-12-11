package providers

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"golang.org/x/oauth2"
)

// ErrRefreshTokenRejected means the provider rejected an expired, revoked or
// already used refresh token. Retrying with the same refresh token cannot
// succeed: the resource owner has to authorize again. Network failures,
// server errors, rate limits and client authentication errors never match.
var ErrRefreshTokenRejected = errors.New("provider rejected refresh token")

// ClassifyRefreshError wraps err with ErrRefreshTokenRejected when the token
// endpoint answered the RFC 6749 §5.2 invalid_grant error, or one of codes,
// the provider's own error codes for a rejected refresh token. Any other err
// is returned unchanged.
func ClassifyRefreshError(err error, codes ...string) error {
	var retrieveError *oauth2.RetrieveError
	if !errors.As(err, &retrieveError) || retrieveError == nil || retrieveError.Response == nil {
		return err
	}
	status := retrieveError.Response.StatusCode
	if (status == http.StatusBadRequest && retrieveError.ErrorCode == "invalid_grant") ||
		((status == http.StatusOK || status == http.StatusBadRequest) && slices.Contains(codes, retrieveError.ErrorCode)) {
		return fmt.Errorf("%w: %w", ErrRefreshTokenRejected, err)
	}
	return err
}
