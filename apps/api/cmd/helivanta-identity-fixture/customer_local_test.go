//go:build identityfixture

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

type localWorkload string

func (v localWorkload) Verify(_ context.Context, authorization string) error {
	if authorization != "Bearer "+string(v) {
		return errors.New("denied")
	}
	return nil
}

func TestLocalCustomersCannotUseFixtureIdentityAsProvisioningAuthority(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	handler := localCustomerHandler(next, fixtureHandler(next, true, true), localWorkload("customer"), localWorkload("operator"))
	input := `{"name":"TEST Retail Pharmacy","kind":"pharmacy","countryCode":"IN","stateCode":"OD","owner":{"givenName":"TEST","familyName":"Owner","email":"retail-owner@helivanta.invalid"}}`
	for _, tc := range []struct {
		path, credential, body string
		want                   int
	}{
		{"/internal/v1/customer-signups", "", input, 401},
		{"/internal/v1/customer-signups", fixtureCredential, input, 401},
		{"/internal/v1/customer-signups", "Bearer customer", input, 204},
		{"/internal/v1/customer-signups", "Bearer customer", strings.ReplaceAll(input, "helivanta.invalid", "example.org"), 400},
		{"/internal/v1/customer-signups", "Bearer customer", strings.ReplaceAll(input, "TEST Retail", "Real Retail"), 400},
		{"/internal/v1/customer-signups/verify-email", fixtureCredential, `{}`, 401},
		{"/internal/v1/customer-signups/staff-invitations/status", "Bearer customer", `{}`, 204},
		{"/internal/v1/customer-signups/staff-invitations/email", "Bearer customer", `{}`, 204},
		{"/internal/v1/customer-signups/staff-invitations/password", "Bearer customer", `{}`, 204},
		{"/internal/v1/customer-signups/staff-invitations/resend", "Bearer customer", `{}`, 204},
		{"/internal/v1/customer-signups/staff-invitations/status", fixtureCredential, `{}`, 401},
		{"/internal/v1/customer-signups/staff-invitations/anything", "Bearer customer", `{}`, 404},
		{"/internal/v1/hospital-enrolments", "Bearer customer", `{}`, 401},
		{"/internal/v1/hospital-enrolments", "Bearer operator", `{}`, 204},
	} {
		request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		if tc.credential != "" {
			request.Header.Set("Authorization", tc.credential)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Fatalf("%s returned %d want %d", tc.path, response.Code, tc.want)
		}
	}
}

func TestLocalMailTransportCannotSendToExternalRecipientsOrProviders(t *testing.T) {
	sender := localMailTransport{t.TempDir()}
	for _, tc := range []struct{ target, to string }{
		{"https://attacker.example/emails", "retail@helivanta.invalid"},
		{"https://api.resend.com/emails", "owner@example.org"},
		{"https://api.resend.com/emails", "bad\\r\\nBcc:test@example.org"},
	} {
		request := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(`{"from":"Helivanta <onboarding@helivanta.com>","to":["`+tc.to+`"],"subject":"TEST","text":"TEST"}`))
		if _, err := sender.RoundTrip(request); err == nil {
			t.Fatal("mail escaped local synthetic delivery")
		}
	}
}

func TestLocalCustomerMailPreservesTheIsolatedRecoveryMailbox(t *testing.T) {
	directory := t.TempDir()
	id := uuid.Must(uuid.NewV7()).String()
	request := httptest.NewRequest(http.MethodPost, "https://api.resend.com/emails", strings.NewReader(`{"from":"Helivanta <onboarding@helivanta.com>","to":["e2e-password-recovery-native-admin@helivanta.dev"],"subject":"Reset your password — Helivanta","text":"12345678\n"}`))
	request.Header.Set("Authorization", "Bearer re_local_mailbox_not_a_provider_credential")
	request.Header.Set("Idempotency-Key", "helivanta-password-recovery-"+id)
	response, err := (localMailTransport{directory}).RoundTrip(request)
	if err != nil {
		t.Fatal("local customer delivery broke the recovery mailbox", err)
	}
	defer response.Body.Close()
	raw, err := os.ReadFile(filepath.Join(directory, id+".json"))
	if response.StatusCode != 200 || err != nil || string(raw) != `{"email":"e2e-password-recovery-native-admin@helivanta.dev","code":"12345678"}` {
		t.Fatal("recovery proof was not retained in its isolated mailbox")
	}
	if request.Header.Get("Authorization") != "Bearer re_local_mailbox_not_a_provider_credential" {
		t.Fatal("mail transport mutated the caller's request")
	}
}

func TestLocalStaffCreationIsConfinedToSyntheticContacts(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	handler := localCustomerHandler(next, fixtureHandler(next, true, true), localWorkload("customer"), localWorkload("operator"))
	path := "/v1/orgs/11111111-1111-1111-1111-111111111111/staff-identities/0195e71a-3233-7001-8001-010203040506"
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"email":"qa-reviewer@helivanta.invalid","given_name":"TEST QA","family_name":"Reviewer","reason":"Synthetic local QA","actor_subject":"owner"}`, 204},
		{`{"email":"reviewer@example.org","given_name":"TEST QA","family_name":"Reviewer","reason":"Synthetic local QA","actor_subject":"owner"}`, 400},
		{`{"email":"qa-reviewer@helivanta.invalid","given_name":"Real Person","family_name":"Reviewer","reason":"Synthetic local QA","actor_subject":"owner"}`, 400},
		{strings.Repeat("x", 4097), 400},
	} {
		request := httptest.NewRequest(http.MethodPut, path, strings.NewReader(tc.body))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Fatalf("synthetic contact boundary returned %d want %d", response.Code, tc.want)
		}
	}
}
