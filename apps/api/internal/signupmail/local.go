//go:build identityfixture

package signupmail

import (
	"net/http"
	"net/url"
)

// NewLocal confines verification delivery to the explicit local identity runtime.
func NewLocal(environment, issuer, keyFile string, transport http.RoundTripper) (*Client, error) {
	if environment != "dev" || issuer != "http://auth.tesserix.localhost:20080" || transport == nil {
		return nil, ErrUnavailable
	}
	client, err := New(keyFile, "onboarding@helivanta.com", transport)
	if err != nil {
		return nil, err
	}
	client.verificationOrigin = url.URL{Scheme: "http", Host: "helivanta.localhost:4301"}
	return client, nil
}
