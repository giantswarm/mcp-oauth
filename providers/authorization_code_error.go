package providers

import "errors"

// ErrAuthorizationCodeRejected means the provider rejected an expired, invalid
// or already consumed authorization code. Provider configuration errors do not
// match this sentinel.
var ErrAuthorizationCodeRejected = errors.New("provider rejected authorization code")
