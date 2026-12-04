package providers

// SubjectIdentifier names one account: its issuer and its subject there, the
// iss_sub format of RFC 9493 and the pair OpenID Connect Core 5.7 calls the
// only stable identifier of an End-User. Key state that belongs to a person,
// such as a grant the person gave, on it.
type SubjectIdentifier struct {
	Issuer  string
	Subject string
}
