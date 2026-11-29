package staffclient

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/customercontract"
)

func TestUnlockAccountRoutesTheExactIntentAndMapsOwnerAnswers(t *testing.T) {
	s := Scope{TenantID: uuid.New(), CommandID: uuid.Must(uuid.NewV7()), ActorSubject: "tenant-admin"}
	in := customercontract.StaffAccountUnlockInput{ActorSubject: "tenant-admin", Subject: "ordinary-staff", StaffID: uuid.NewString(), ExpectedStaffVersion: 7, Reason: "Locked out at shift start"}
	base := "/v1/orgs/" + s.TenantID.String() + "/staff-account-unlocks/" + s.CommandID.String()
	receipt := func(result string) string {
		return `{"commandId":"` + s.CommandID.String() + `","result":"` + result + `"}`
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		result string
		err    error
	}{
		{"completed", 200, receipt("completed"), "completed", nil},
		{"not_locked", 200, receipt("not_locked"), "not_locked", nil},
		{"rejected", 200, receipt("rejected"), "rejected", nil},
		{"unavailable", 503, `{"error":"x"}`, "", ErrUnavailable},
		{"not_found", 404, `{"error":"x"}`, "", ErrNotFound},
		{"changed_intent", 409, `{"error":"x"}`, "", ErrConflict},
		{"invalid", 400, `{"error":"x"}`, "", ErrInvalid},
		{"unavailable_body_on_put", 200, receipt("unavailable"), "", ErrProtocol},
		{"other_command", 200, `{"commandId":"` + uuid.Must(uuid.NewV7()).String() + `","result":"completed"}`, "", ErrProtocol},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := mfaClient(t, func(req *http.Request) (*http.Response, error) {
				var got customercontract.StaffAccountUnlockInput
				if req.Method != http.MethodPut || req.URL.Path != base || req.URL.RawQuery != "" || json.NewDecoder(req.Body).Decode(&got) != nil || got != in {
					t.Fatal("wrong unlock request")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			out, err := c.UnlockAccount(t.Context(), s, in)
			if !errors.Is(err, tc.err) || out.Result != tc.result {
				t.Fatalf("got %q %v", out.Result, err)
			}
		})
	}
	c := mfaClient(t, func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Path != base || req.URL.RawQuery != "actor_subject=tenant-admin" || req.ContentLength != 0 {
			t.Fatal("wrong receipt read")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(receipt("unavailable")))}, nil
	})
	if out, err := c.GetAccountUnlock(t.Context(), s); err != nil || out.Result != "unavailable" {
		t.Fatalf("read: %v", err)
	}
	other := in
	other.ActorSubject = "someone-else"
	if _, err := c.UnlockAccount(t.Context(), s, other); !errors.Is(err, ErrInvalid) {
		t.Fatal("actor must match the scope")
	}
}

func TestAccountLockStateReadsTheExactAccountRoute(t *testing.T) {
	tenant := uuid.New()
	route := "/v1/orgs/" + tenant.String() + "/staff-accounts/ordinary-staff/lock-state"
	for _, tc := range []struct {
		name   string
		status int
		body   string
		locked bool
		err    error
	}{
		{"locked", 200, `{"subject":"ordinary-staff","locked":true}`, true, nil},
		{"active", 200, `{"subject":"ordinary-staff","locked":false}`, false, nil},
		{"other_org", 404, `{"error":"not found"}`, false, ErrNotFound},
		{"unavailable", 503, `{"error":"x"}`, false, ErrUnavailable},
		{"other_subject", 200, `{"subject":"someone-else","locked":true}`, false, ErrProtocol},
		{"extra_field", 200, `{"subject":"ordinary-staff","locked":true,"email":"x"}`, false, ErrProtocol},
		{"missing_flag", 200, `{"subject":"ordinary-staff"}`, false, ErrProtocol},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := mfaClient(t, func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Path != route || req.URL.RawQuery != "actor_subject=tenant-admin" || req.ContentLength != 0 {
					t.Fatal("wrong lock-state route")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			locked, err := c.AccountLockState(t.Context(), tenant, "tenant-admin", "ordinary-staff")
			if !errors.Is(err, tc.err) || locked != tc.locked {
				t.Fatalf("got %v %v", locked, err)
			}
		})
	}
	c := mfaClient(t, func(*http.Request) (*http.Response, error) { t.Fatal("must not call"); return nil, nil })
	if _, err := c.AccountLockState(t.Context(), tenant, "tenant-admin", "../escape"); !errors.Is(err, ErrInvalid) {
		t.Fatal("subject must be a native id")
	}
}
