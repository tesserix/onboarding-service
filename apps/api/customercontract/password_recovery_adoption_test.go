package customercontract

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestDiscoveryPurposeIsOptionalAndClosed(t *testing.T) {
	for _, purpose := range []string{"", "accounts", "password_recovery"} {
		if (DiscoveryRequest{Email: "person@example.test", Purpose: purpose}).Validate() != nil {
			t.Fatal("valid purpose refused:", purpose)
		}
	}
	for _, purpose := range []string{"reset", "ACCOUNTS", " password_recovery"} {
		if (DiscoveryRequest{Email: "person@example.test", Purpose: purpose}).Validate() == nil {
			t.Fatal("unknown purpose admitted:", purpose)
		}
	}
	start := DiscoveryStart{ID: uuid.Must(uuid.NewV7()).String(), BrowserHash: strings.Repeat("a", 64), SourceHash: strings.Repeat("b", 64), Email: "person@example.test", Purpose: "admin"}
	if start.Validate() == nil {
		t.Fatal("unknown start purpose admitted")
	}
}

func TestAdoptionInputsAreStrict(t *testing.T) {
	hash := strings.Repeat("a", 64)
	valid := `{"id":"` + uuid.Must(uuid.NewV7()).String() + `","tenantId":"` + uuid.NewString() + `","browserHash":"` + hash + `","sourceHash":"` + hash + `","discoveryId":"` + uuid.Must(uuid.NewV7()).String() + `","discoveryBrowserHash":"` + hash + `"}`
	var in PasswordRecoveryAdoption
	if json.Unmarshal([]byte(valid), &in) != nil {
		t.Fatal("valid adoption refused")
	}
	for _, raw := range []string{`{}`, strings.Replace(valid, `"discoveryId":"`, `"discoveryId":"x`, 1), strings.TrimSuffix(valid, "}") + `,"email":"person@example.test"}`, strings.Replace(valid, `"tenantId":"`, `"tenantId":"00000000-0000-0000-0000-000000000000","x":"`, 1)} {
		if json.Unmarshal([]byte(raw), &in) == nil {
			t.Fatal("invalid adoption admitted:", raw)
		}
	}
	request := `{"auth_request_id":"V2_abc","request_id":"` + uuid.Must(uuid.NewV7()).String() + `"}`
	var browser PasswordRecoveryAdoptionRequest
	if json.Unmarshal([]byte(request), &browser) != nil {
		t.Fatal("unscoped-shape request refused")
	}
	if json.Unmarshal([]byte(strings.TrimSuffix(request, "}")+`,"tenant_id":"`+uuid.NewString()+`"}`), &browser) != nil || browser.TenantID == "" {
		t.Fatal("tenant selection refused")
	}
	for _, raw := range []string{`{"auth_request_id":"V2_abc"}`, `{"auth_request_id":"V2 abc","request_id":"` + uuid.Must(uuid.NewV7()).String() + `"}`, `{"auth_request_id":"V2_abc","request_id":"` + uuid.NewString() + `"}`, strings.TrimSuffix(request, "}") + `,"tenant_id":"nope"}`, strings.TrimSuffix(request, "}") + `,"email":"a@b.test"}`} {
		if json.Unmarshal([]byte(raw), &browser) == nil {
			t.Fatal("invalid browser adoption admitted:", raw)
		}
	}
}
