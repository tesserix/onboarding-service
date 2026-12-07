package onboarding

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/customercontract"
)

func TestAccountChoiceFailureDiagnosticsExcludeMailboxProof(t *testing.T) {
	var output bytes.Buffer
	service := New(nil, nil, nil, slog.New(slog.NewJSONHandler(&output, nil)))
	proof := customercontract.DiscoveryAccess{ID: uuid.Must(uuid.NewV7()).String(), BrowserHash: strings.Repeat("b", 64)}
	_, err := service.AccountChoices(t.Context(), proof)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("missing dependencies must remain unavailable")
	}
	if !strings.Contains(output.String(), `"phase":"dependencies"`) {
		t.Fatal("unavailable account choices did not report a fixed phase")
	}
	service.recordAccountLookupFailure(t.Context(), "scope_current_identity", time.Now(), errors.Join(ErrUnavailable, errors.New("PRIVATE-UPSTREAM-SECRET "+proof.BrowserHash)))
	for _, sensitive := range []string{proof.ID, proof.BrowserHash, "PRIVATE-UPSTREAM-SECRET"} {
		if strings.Contains(output.String(), sensitive) {
			t.Fatal("account lookup diagnostics disclosed mailbox proof")
		}
	}
}

func TestAccountScopeDenialDiagnosticsExcludeIdentityAndUpstreamDetails(t *testing.T) {
	var output bytes.Buffer
	service := New(nil, nil, nil, slog.New(slog.NewJSONHandler(&output, nil)))
	service.recordAccountLookupFailure(t.Context(), "scope_organization_record", time.Now(), errors.Join(ErrNotFound, errors.New("PRIVATE-TENANT PRIVATE-SUBJECT PRIVATE-UPSTREAM")))
	if !strings.Contains(output.String(), `"msg":"account lookup denied"`) || !strings.Contains(output.String(), `"phase":"scope_organization_record"`) {
		t.Fatal("scope denial did not report its fixed phase")
	}
	for _, sensitive := range []string{"PRIVATE-TENANT", "PRIVATE-SUBJECT", "PRIVATE-UPSTREAM"} {
		if strings.Contains(output.String(), sensitive) {
			t.Fatal("scope denial disclosed private identity or upstream details")
		}
	}
	output.Reset()
	for _, err := range []error{nil, ErrInvalid, ErrConflict} {
		service.recordAccountLookupFailure(t.Context(), "scope_organization_record", time.Now(), err)
	}
	if output.Len() != 0 {
		t.Fatal("non-scope outcomes were reported as scope denials")
	}
}
