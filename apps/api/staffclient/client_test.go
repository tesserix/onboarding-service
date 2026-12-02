package staffclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/staffcontract"
)

type tokenSource func(context.Context) (string, error)

func (f tokenSource) Token(ctx context.Context) (string, error) { return f(ctx) }

type responseTransport func(*http.Request) (*http.Response, error)

func (f responseTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestClientBoundsResponsesAndDoesNotExposeProviderCredentials(t *testing.T) {
	scope := Scope{TenantID: uuid.New(), CommandID: uuid.Must(uuid.NewV7()), ActorSubject: "TEST-owner"}
	for _, tc := range []struct {
		name, body, retry string
		status            int
	}{
		{"redirect", "private-provider-body", "", 302},
		{"wrong credentials", "private-provider-body", "", 401},
		{"not found", "private-provider-body", "", 404},
		{"stale", "private-provider-body", "", 409},
		{"budget", "private-provider-body", "60", 429},
		{"unsafe header", "private-provider-body", "99999999", 429},
		{"malformed", "private-provider-body", "", 200},
		{"oversized", strings.Repeat(" ", 32769), "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := New(Config{Endpoint: "http://onboarding-api.onboarding.svc.cluster.local:8080", ProductKey: "helivanta", Tokens: tokenSource(func(context.Context) (string, error) { return "private-access-token", nil }), HTTP: &http.Client{Transport: responseTransport(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("X-Expected-Product-Key") != "helivanta" || req.Header.Get("Cookie") != "" || !strings.HasSuffix(req.URL.RawQuery, "actor_subject=TEST-owner") {
					t.Error("private request binding lost")
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Retry-After": {tc.retry}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = client.Get(t.Context(), scope); err == nil || strings.Contains(err.Error(), "private-") {
				t.Fatal("unverified response accepted or private data exposed")
			}
		})
	}
	client, err := New(Config{Endpoint: "http://onboarding-api.onboarding.svc.cluster.local:8080", ProductKey: "helivanta", Tokens: tokenSource(func(context.Context) (string, error) { return "", errors.New("private-credential-failure") })})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Get(t.Context(), scope); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "private-") {
		t.Fatal("token source failure disclosed credentials")
	}
	for _, endpoint := range []string{"https://evil.example", "http://localhost:8080", "http://onboarding-api.onboarding.svc.cluster.local:8080/path", "http://onboarding-api.onboarding.svc.cluster.local:8080?x=1"} {
		if _, err = New(Config{Endpoint: endpoint, ProductKey: "helivanta", Tokens: client.tokens}); err == nil {
			t.Fatal("untrusted owner destination accepted")
		}
	}
}

func TestClientMapsOnlyTheContactInUseProblemToErrContactInUse(t *testing.T) {
	scope := Scope{TenantID: uuid.New(), CommandID: uuid.Must(uuid.NewV7()), ActorSubject: "TEST-owner"}
	in := staffcontract.StaffIdentityCreateInput{ActorSubject: "TEST-owner", Email: "synthetic@example.invalid", GivenName: "Synthetic", FamilyName: "Staff", Reason: "Synthetic"}
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"in use", `{"type":"https://onboard.tesserix.app/problems/staff-contact-in-use","status":409}`, ErrContactInUse},
		{"changed command", `{"type":"https://onboard.tesserix.app/problems/Conflict","status":409}`, ErrConflict},
		{"foreign problem host", `{"type":"https://evil.example/problems/staff-contact-in-use"}`, ErrConflict},
		{"unreadable", "private-provider-body", ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := New(Config{Endpoint: "http://onboarding-api.onboarding.svc.cluster.local:8080", ProductKey: "helivanta", Tokens: tokenSource(func(context.Context) (string, error) { return "token", nil }), HTTP: &http.Client{Transport: responseTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Create(t.Context(), scope, in)
			if !errors.Is(err, tc.want) || !errors.Is(err, ErrConflict) || (tc.want == ErrConflict && errors.Is(err, ErrContactInUse)) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestClientSendsTheRequesterOnlyWhereTheOwnerRecordsIt(t *testing.T) {
	tenant, command, revocation, delivery := uuid.New(), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	scope := Scope{TenantID: tenant, CommandID: command, ActorSubject: "TEST-owner", RequestedBy: "TEST-other-admin"}
	var seen []string
	client, err := New(Config{Endpoint: "http://onboarding-api.onboarding.svc.cluster.local:8080", ProductKey: "helivanta", Tokens: tokenSource(func(context.Context) (string, error) { return "token", nil }), HTTP: &http.Client{Transport: responseTransport(func(req *http.Request) (*http.Response, error) {
		var body []byte
		if req.Body != nil {
			body, _ = io.ReadAll(req.Body)
		}
		seen = append(seen, req.Method+" "+req.URL.Path+"?"+req.URL.RawQuery+" "+string(body))
		response := `{"state":"email_action_required","invitation_id":"` + delivery.String() + `","phase":"email","expires_at":"2099-01-01T00:00:00Z"}`
		switch {
		case strings.Contains(req.URL.Path, "/invitation-revocations/"):
			response = `{"schema_version":1,"revocation_id":"` + revocation.String() + `","command_id":"` + command.String() + `","revoked_invitation_id":"` + delivery.String() + `","revoked_at":"2026-12-02T00:00:00Z"}`
		case req.Method == http.MethodGet:
			response = `{"schema_version":1,"command_id":"` + command.String() + `","tenant_id":"` + tenant.String() + `","product_key":"helivanta","actor_subject":"TEST-owner","command_state":"prepared","prepared_at":"2026-12-01T00:00:00Z"}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Get(t.Context(), scope); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Deliver(t.Context(), scope, delivery); err != nil {
		t.Fatal(err)
	}
	if r, err := client.RevokeInvitation(t.Context(), scope, revocation); err != nil || *r.RevokedInvitationID != delivery {
		t.Fatal(err)
	}
	want := []string{
		"GET /v1/orgs/" + tenant.String() + "/staff-identities/" + command.String() + "?actor_subject=TEST-owner&requested_by=TEST-other-admin ",
		"PUT /v1/orgs/" + tenant.String() + "/staff-identities/" + command.String() + "/invitations/" + delivery.String() + "? " + `{"actor_subject":"TEST-owner","requested_by":"TEST-other-admin"}`,
		"PUT /v1/orgs/" + tenant.String() + "/staff-identities/" + command.String() + "/invitation-revocations/" + revocation.String() + "? " + `{"actor_subject":"TEST-owner","requested_by":"TEST-other-admin"}`,
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests:\n%s\nwant:\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
	in := staffcontract.StaffIdentityCreateInput{ActorSubject: "TEST-owner", Email: "synthetic@example.invalid", GivenName: "Synthetic", FamilyName: "Staff", Reason: "Synthetic"}
	if _, err = client.Create(t.Context(), scope, in); !errors.Is(err, ErrInvalid) {
		t.Fatal("creation silently dropped the requester")
	}
	if _, err = client.Observe(t.Context(), scope); !errors.Is(err, ErrInvalid) {
		t.Fatal("observation silently dropped the requester")
	}
	if _, err = client.GetAccountUnlock(t.Context(), scope); !errors.Is(err, ErrInvalid) {
		t.Fatal("unlock silently dropped the requester")
	}
	bad := scope
	bad.RequestedBy = "bad id"
	if _, err = client.Get(t.Context(), bad); !errors.Is(err, ErrInvalid) || len(seen) != 3 {
		t.Fatal("malformed requester reached the owner")
	}
}

func TestClientRejectsAnUnboundRevocationReceipt(t *testing.T) {
	tenant, command, revocation := uuid.New(), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	scope := Scope{TenantID: tenant, CommandID: command, ActorSubject: "TEST-owner"}
	for name, body := range map[string]string{
		"other revocation": `{"schema_version":1,"revocation_id":"` + uuid.Must(uuid.NewV7()).String() + `","command_id":"` + command.String() + `","revoked_at":"2026-12-02T00:00:00Z"}`,
		"other command":    `{"schema_version":1,"revocation_id":"` + revocation.String() + `","command_id":"` + uuid.Must(uuid.NewV7()).String() + `","revoked_at":"2026-12-02T00:00:00Z"}`,
		"future":           `{"schema_version":1,"revocation_id":"` + revocation.String() + `","command_id":"` + command.String() + `","revoked_at":"2999-01-01T00:00:00Z"}`,
		"non-v7 delivery":  `{"schema_version":1,"revocation_id":"` + revocation.String() + `","command_id":"` + command.String() + `","revoked_invitation_id":"` + uuid.NewString() + `","revoked_at":"2026-12-02T00:00:00Z"}`,
		"unknown field":    `{"schema_version":1,"revocation_id":"` + revocation.String() + `","command_id":"` + command.String() + `","revoked_at":"2026-12-02T00:00:00Z","requested_by":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			client, err := New(Config{Endpoint: "http://onboarding-api.onboarding.svc.cluster.local:8080", ProductKey: "helivanta", Tokens: tokenSource(func(context.Context) (string, error) { return "token", nil }), HTTP: &http.Client{Transport: responseTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = client.RevokeInvitation(t.Context(), scope, revocation); !errors.Is(err, ErrProtocol) {
				t.Fatalf("unbound receipt accepted: %v", err)
			}
		})
	}
}
