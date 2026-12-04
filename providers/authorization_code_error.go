package providers

import "errors"

// ErrAuthorizationCodeRejected means the provider rejected an expired, invalid
// or already consumed authorization code. Provider configuration errors do not
// match this provider-adapter classification; it is not an OAuth wire error.
var ErrAuthorizationCodeRejected = errors.New("provider rejected authorization code")
