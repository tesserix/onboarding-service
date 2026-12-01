package onboarding

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/signupmail"
	"github.com/tesserix/onboarding-service/api/internal/store"
	"github.com/tesserix/onboarding-service/api/internal/zitadel"
)

func TestOneRecoveryCodeAdoptsIntoTheChosenAccountOnly(t *testing.T) {
	svc, idp, st := newService(t)
	seedProduct(t, st, "helivanta")
	svc.idp = securityIdentity{idp}
	owned, other := uuid.New(), uuid.New()
	for _, tenant := range []uuid.UUID{owned, other} {
		if _, err := st.CreateOrganization(t.Context(), store.Organization{ID: tenant, ZitadelOrgID: "helivanta-" + tenant.String(), Name: "Hospital", CreatedByProduct: "helivanta"}); err != nil {
			t.Fatal(err)
		}
		if err := st.Grant(t.Context(), tenant, "helivanta", []string{"helivanta-user"}); err != nil {
			t.Fatal(err)
		}
	}
	ownedOrg := "helivanta-" + owned.String()
	native := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only the owned tenant has an account for this mailbox.
		users := []any{}
		if r.Header.Get("X-Zitadel-Orgid") == ownedOrg {
			users = append(users, map[string]any{"userId": "recovery-account", "state": "USER_STATE_ACTIVE", "details": map[string]string{"resourceOwner": ownedOrg}, "human": map[string]any{"email": map[string]any{"email": "person@example.test", "isVerified": true}}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"details": map[string]string{"totalResult": "1"}, "result": users})
	}))
	defer native.Close()
	svc.signupIdentity = zitadel.New(native.URL, zitadel.StaticToken("synthetic"), "platform", nil)
	key := t.TempDir() + "/key"
	if os.WriteFile(key, []byte("re_synthetic"), 0600) != nil {
		t.Fatal("key fixture")
	}
	var code, subject string
	var err error
	svc.signupMail, err = signupmail.New(key, "onboarding@helivanta.app", mailTransport(func(r *http.Request) (*http.Response, error) {
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Fatal("mail payload")
		}
		code = regexp.MustCompile(`[0-9]{8}`).FindString(body["text"].(string))
		subject, _ = body["subject"].(string)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"synthetic-message"}`))}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	start := func(purpose string) customercontract.DiscoveryAccess {
		browser := sha256.Sum256([]byte("browser-" + purpose))
		source := sha256.Sum256([]byte(uuid.NewString()))
		in := customercontract.DiscoveryStart{ID: uuid.Must(uuid.NewV7()).String(), Email: "person@example.test", BrowserHash: hex.EncodeToString(browser[:]), SourceHash: hex.EncodeToString(source[:]), Purpose: purpose}
		if err := svc.StartAccountDiscovery(t.Context(), in); err != nil {
			t.Fatal(err)
		}
		if err := svc.VerifyAccountDiscovery(t.Context(), customercontract.DiscoveryProof{ID: in.ID, BrowserHash: in.BrowserHash, Code: code}); err != nil {
			t.Fatal(err)
		}
		return customercontract.DiscoveryAccess{ID: in.ID, BrowserHash: in.BrowserHash}
	}
	adopt := func(proof customercontract.DiscoveryAccess, tenant uuid.UUID) (customercontract.PasswordRecoveryAdoption, error) {
		in := customercontract.PasswordRecoveryAdoption{ID: uuid.Must(uuid.NewV7()).String(), TenantID: tenant.String(), BrowserHash: strings.Repeat("c", 64), SourceHash: strings.Repeat("d", 64), DiscoveryID: proof.ID, DiscoveryBrowserHash: proof.BrowserHash}
		return in, svc.AdoptPasswordRecovery(t.Context(), in)
	}

	finder := start("")
	if !strings.Contains(subject, "sign-in code") {
		t.Fatal("finder proof not mailed as a sign-in code:", subject)
	}
	if _, err = adopt(finder, owned); !errors.Is(err, ErrNotFound) {
		t.Fatal("a Find my accounts code authorized a reset", err)
	}

	recovery := start("password_recovery")
	if !strings.Contains(subject, "Reset your password") {
		t.Fatal("recovery proof not mailed as the reset message:", subject)
	}
	if _, err = adopt(recovery, other); !errors.Is(err, ErrNotFound) {
		t.Fatal("tenant without an account for the mailbox adopted", err)
	}
	adopted, err := adopt(recovery, owned)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = adopt(recovery, owned); !errors.Is(err, ErrNotFound) {
		t.Fatal("one code adopted twice", err)
	}
	status, err := svc.ReadPasswordRecovery(t.Context(), customercontract.PasswordRecoveryRead{ID: adopted.ID, BrowserHash: adopted.BrowserHash})
	if err != nil || status.State != "ready" {
		t.Fatal("adopted recovery is not ready", status, err)
	}
}

func TestAdoptionRejectsInvalidInputAndMissingDependencies(t *testing.T) {
	svc := &Service{}
	if err := svc.AdoptPasswordRecovery(t.Context(), customercontract.PasswordRecoveryAdoption{}); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid adoption admitted", err)
	}
	hash := strings.Repeat("a", 64)
	in := customercontract.PasswordRecoveryAdoption{ID: uuid.Must(uuid.NewV7()).String(), TenantID: uuid.NewString(), BrowserHash: hash, SourceHash: hash, DiscoveryID: uuid.Must(uuid.NewV7()).String(), DiscoveryBrowserHash: hash}
	if err := svc.AdoptPasswordRecovery(t.Context(), in); !errors.Is(err, ErrUnavailable) {
		t.Fatal("adoption without dependencies admitted", err)
	}
	in.TenantID = uuid.Nil.String()
	if err := svc.AdoptPasswordRecovery(t.Context(), in); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil tenant admitted", err)
	}
}
