package staffclienttest_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/staffclient"
	"github.com/tesserix/onboarding-service/api/staffclienttest"
	"github.com/tesserix/onboarding-service/api/staffcontract"
)

func TestRealOwnerFixtureCreatesOnlyOnceAndCompletesPrivateRecipientSetup(t *testing.T) {
	dsn, schema := os.Getenv("ONBOARDING_TEST_DSN"), os.Getenv("ONBOARDING_TEST_SCHEMA")
	if dsn == "" || schema == "" {
		t.Fatal("database integration requires canonical schema and isolated database")
	}
	tenant := uuid.New()
	f := staffclienttest.New(t, dsn, schema, tenant)
	scope := staffclient.Scope{TenantID: tenant, CommandID: uuid.Must(uuid.NewV7()), ActorSubject: "TEST-owner"}
	input := staffcontract.StaffIdentityCreateInput{ActorSubject: scope.ActorSubject, Email: "synthetic@example.invalid", GivenName: "Synthetic", FamilyName: "Staff", Reason: "Authorized fixture account"}
	invalid := input
	invalid.Reason = ""
	if _, err := f.Client.Create(t.Context(), scope, invalid); !errors.Is(err, staffclient.ErrInvalid) {
		t.Fatal("invalid source input must remain distinguishable from an immutable-intent conflict")
	}
	for range 2 {
		receipt, err := f.Client.Create(t.Context(), scope, input)
		if err != nil || receipt.CommandState != "created" || receipt.UserID == "" {
			t.Fatalf("create receipt unavailable: %v", err)
		}
	}
	if f.Creates.Load() != 1 {
		t.Fatal("creation replay reached native twice")
	}
	foreign := scope
	foreign.TenantID = uuid.New()
	if _, err := f.Client.Get(t.Context(), foreign); err == nil {
		t.Fatal("foreign tenant read creation")
	}
	foreign = scope
	foreign.ActorSubject = "different-owner"
	if _, err := f.Client.Get(t.Context(), foreign); err == nil {
		t.Fatal("another initiator read creation")
	}
	delivery := uuid.Must(uuid.NewV7())
	for range 2 {
		receipt, err := f.Client.Deliver(t.Context(), scope, delivery)
		if err != nil || receipt.State != "email_action_required" {
			t.Fatalf("invitation unavailable: %v", err)
		}
	}
	if f.Mails.Load() != 1 {
		t.Fatal("delivery replay repeated mail")
	}
	call := func(action string) string {
		in := f.Invitation()
		payload := map[string]string{"invitation_id": in.InvitationID.String(), "ticket": in.Ticket}
		if action == "email" || action == "password" {
			payload["code"] = in.Code
		}
		if action == "password" {
			payload["password"] = "private-fixture-password"
		}
		if action == "resend" {
			payload["delivery_id"] = uuid.Must(uuid.NewV7()).String()
		}
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/internal/v1/customer-signups/staff-invitations/"+action, bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+staffclienttest.WorkloadToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		f.Router.ServeHTTP(response, request)
		if response.Code != 200 {
			t.Fatalf("recipient %s status: %d", action, response.Code)
		}
		if strings.Contains(response.Body.String(), in.Ticket) || strings.Contains(response.Body.String(), in.Code) {
			t.Fatal("private proof disclosed in receipt")
		}
		var receipt staffcontract.StaffInvitationReceipt
		if json.Unmarshal(response.Body.Bytes(), &receipt) != nil || receipt.Validate() != nil {
			t.Fatal("invalid recipient receipt")
		}
		return receipt.State
	}
	firstEmail := call("email")
	replayedEmail := call("email")
	if firstEmail != "already_verified" || replayedEmail != "already_verified" {
		t.Fatal("verification did not become redundant")
	}
	if call("resend") != "password_action_required" {
		t.Fatal("verified contact did not progress to private password setup")
	}
	firstPassword := call("password")
	replayedPassword := call("password")
	completedResend := call("resend")
	if firstPassword != "complete" || replayedPassword != "complete" || completedResend != "complete" {
		t.Fatal("password setup did not complete idempotently")
	}
	if f.Mails.Load() != 2 || f.Creates.Load() != 1 {
		t.Fatal("completion repeated external side effects")
	}
}

func TestRealOwnerFixtureRefusesAMailboxTheTenantAlreadyUses(t *testing.T) {
	dsn, schema := os.Getenv("ONBOARDING_TEST_DSN"), os.Getenv("ONBOARDING_TEST_SCHEMA")
	if dsn == "" || schema == "" {
		t.Fatal("database integration requires canonical schema and isolated database")
	}
	tenant, other := uuid.New(), uuid.New()
	f := staffclienttest.New(t, dsn, schema, tenant, other)
	f.SeedAccount(tenant, "TEST-owner-account", "Owner@Example.Invalid")
	input := staffcontract.StaffIdentityCreateInput{ActorSubject: "TEST-owner", Email: "owner@example.invalid", GivenName: "Synthetic", FamilyName: "Owner", Reason: "Authorized fixture account"}
	scope := staffclient.Scope{TenantID: tenant, CommandID: uuid.Must(uuid.NewV7()), ActorSubject: input.ActorSubject}
	if _, err := f.Client.Create(t.Context(), scope, input); !errors.Is(err, staffclient.ErrContactInUse) || f.Creates.Load() != 0 {
		t.Fatalf("owner's mailbox was not refused: %v creates=%d", err, f.Creates.Load())
	}
	elsewhere := staffclient.Scope{TenantID: other, CommandID: uuid.Must(uuid.NewV7()), ActorSubject: input.ActorSubject}
	if receipt, err := f.Client.Create(t.Context(), elsewhere, input); err != nil || receipt.CommandState != "created" {
		t.Fatalf("another tenant's account blocked creation: %v", err)
	}
}

func TestRealOwnerFixtureAnotherAdminResendsAndRevokesAndRevocationStopsRecipientResend(t *testing.T) {
	dsn, schema := os.Getenv("ONBOARDING_TEST_DSN"), os.Getenv("ONBOARDING_TEST_SCHEMA")
	if dsn == "" || schema == "" {
		t.Fatal("database integration requires canonical schema and isolated database")
	}
	tenant := uuid.New()
	f := staffclienttest.New(t, dsn, schema, tenant)
	inviter := staffclient.Scope{TenantID: tenant, CommandID: uuid.Must(uuid.NewV7()), ActorSubject: "TEST-inviter"}
	input := staffcontract.StaffIdentityCreateInput{ActorSubject: inviter.ActorSubject, Email: "synthetic@example.invalid", GivenName: "Synthetic", FamilyName: "Staff", Reason: "Authorized fixture account"}
	if _, err := f.Client.Create(t.Context(), inviter, input); err != nil {
		t.Fatal(err)
	}
	withRequester := inviter
	withRequester.RequestedBy = "TEST-inviter"
	if _, err := f.Client.Create(t.Context(), withRequester, input); !errors.Is(err, staffclient.ErrInvalid) {
		t.Fatal("creation accepted a requester it does not record")
	}
	first := uuid.Must(uuid.NewV7())
	if receipt, err := f.Client.Deliver(t.Context(), inviter, first); err != nil || receipt.State != "email_action_required" {
		t.Fatalf("first delivery: %v", err)
	}
	// The inviter left; another admin acts under the same immutable scope key.
	other := inviter
	other.RequestedBy = "TEST-other-admin"
	if receipt, err := f.Client.Get(t.Context(), other); err != nil || receipt.ActorSubject != inviter.ActorSubject {
		t.Fatalf("another admin could not read the receipt: %v", err)
	}
	if receipt, err := f.Client.Deliver(t.Context(), other, first); err != nil || receipt.State != "email_action_required" || f.Mails.Load() != 1 {
		t.Fatalf("delivery replay by another admin: %v mails=%d", err, f.Mails.Load())
	}
	stale := f.Invitation()
	recipient := func(action string, in staffcontract.StaffRecipientInput) (int, string) {
		payload := map[string]string{"invitation_id": in.InvitationID.String(), "ticket": in.Ticket}
		if action == "email" {
			payload["code"] = in.Code
		}
		if action == "resend" {
			payload["delivery_id"] = uuid.Must(uuid.NewV7()).String()
		}
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/internal/v1/customer-signups/staff-invitations/"+action, bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+staffclienttest.WorkloadToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		f.Router.ServeHTTP(response, request)
		var receipt staffcontract.StaffInvitationReceipt
		_ = json.Unmarshal(response.Body.Bytes(), &receipt)
		return response.Code, receipt.State
	}
	revocation := uuid.Must(uuid.NewV7())
	revoked, err := f.Client.RevokeInvitation(t.Context(), other, revocation)
	if err != nil || revoked.RevokedInvitationID == nil || *revoked.RevokedInvitationID != first {
		t.Fatalf("revocation by another admin: %v", err)
	}
	if code, state := recipient("status", stale); code != 200 || state != "superseded" {
		t.Fatalf("revoked link status: %d %s", code, state)
	}
	if code, _ := recipient("email", stale); code != 409 {
		t.Fatalf("revoked link admitted a proof: %d", code)
	}
	if code, _ := recipient("resend", stale); code != 409 || f.Mails.Load() != 1 {
		t.Fatalf("revoked invitation let the recipient resend: %d mails=%d", code, f.Mails.Load())
	}
	if again, err := f.Client.RevokeInvitation(t.Context(), other, revocation); err != nil || again.RevokedAt != revoked.RevokedAt {
		t.Fatalf("revocation replay: %v", err)
	}
	// The next product delivery lifts the suspension. The fixture has no clock,
	// so the owner's 60-second phase limit answers it here.
	if _, err := f.Client.Deliver(t.Context(), other, uuid.Must(uuid.NewV7())); err == nil {
		t.Fatal("a product delivery within 60 seconds bypassed the phase limit")
	} else {
		var limited staffclient.RateLimitError
		if !errors.As(err, &limited) {
			t.Fatalf("redelivery after revocation: %v", err)
		}
	}
}
