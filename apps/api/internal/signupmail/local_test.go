//go:build identityfixture

package signupmail

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestLocalVerificationLinkNeverTargetsProduction(t *testing.T) {
	key := t.TempDir() + "/mail-key"
	if err := os.WriteFile(key, []byte("re_local_fixture_only"), 0600); err != nil {
		t.Fatal(err)
	}
	delivery := transport(func(r *http.Request) (*http.Response, error) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		text, _ := payload["text"].(string)
		if !strings.Contains(text, "http://helivanta.localhost:4301/signup/verify#") || strings.Contains(text, "https://helivanta.app/signup/verify") {
			t.Fatal("verification link escaped local origin")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"local-mail"}`))}, nil
	})
	client, err := NewLocal("dev", "http://auth.tesserix.localhost:20080", key, delivery)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Send(context.Background(), Message{Email: "qa-retail@helivanta.invalid", Name: "TEST", Organization: "TEST Retail Pharmacy", UserID: "owner-local-test", Code: "native-code", Phase: "email"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env, issuer string
		network     http.RoundTripper
	}{
		{"production", "http://auth.tesserix.localhost:20080", delivery},
		{"dev", "https://auth.tesserix.app", delivery},
		{"dev", "http://auth.tesserix.localhost:20080", nil},
	} {
		if _, err := NewLocal(tc.env, tc.issuer, key, tc.network); err == nil {
			t.Fatal("unsafe local delivery accepted")
		}
	}
}
