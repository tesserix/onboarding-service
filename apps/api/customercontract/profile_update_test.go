package customercontract_test

import (
	"encoding/json"
	"testing"

	"github.com/tesserix/onboarding-service/api/customercontract"
)

func validProfile(t *testing.T) customercontract.OrganizationProfile {
	t.Helper()
	var in customercontract.Signup
	if err := json.Unmarshal([]byte(profileSignup), &in); err != nil {
		t.Fatal(err)
	}
	return *in.Profile
}

func TestBusinessProfileUpdateRequiresAValidProfileAndVersion(t *testing.T) {
	profile := validProfile(t)
	if err := (customercontract.BusinessProfileUpdate{Profile: profile, ExpectedVersion: 0}).Validate(); err != nil {
		t.Fatalf("first save refused: %v", err)
	}
	if err := (customercontract.BusinessProfileUpdate{Profile: profile, ExpectedVersion: 7}).Validate(); err != nil {
		t.Fatalf("later save refused: %v", err)
	}
	if (customercontract.BusinessProfileUpdate{Profile: profile, ExpectedVersion: -1}).Validate() == nil {
		t.Fatal("negative version accepted")
	}
	broken := profile
	broken.Contact.Phone = "9876543210"
	if (customercontract.BusinessProfileUpdate{Profile: broken}).Validate() == nil {
		t.Fatal("invalid profile accepted")
	}
	// The head office may sit in any supported state after signup (helivanta#1767 decision 5).
	other := profile
	other.HeadOffice.StateCode = customercontract.Odisha
	if err := (customercontract.BusinessProfileUpdate{Profile: other}).Validate(); err != nil {
		t.Fatalf("supported head-office state refused: %v", err)
	}
}

func TestBusinessProfileViewVersionMatchesPresence(t *testing.T) {
	profile := validProfile(t)
	for _, tc := range []struct {
		name  string
		view  customercontract.BusinessProfileView
		valid bool
	}{
		{"empty", customercontract.BusinessProfileView{}, true},
		{"saved", customercontract.BusinessProfileView{Profile: &profile, Version: 3}, true},
		{"empty_with_version", customercontract.BusinessProfileView{Version: 1}, false},
		{"saved_without_version", customercontract.BusinessProfileView{Profile: &profile}, false},
		{"negative", customercontract.BusinessProfileView{Profile: &profile, Version: -1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.view.Validate() == nil; got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
	raw, err := json.Marshal(customercontract.BusinessProfileView{})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"profile":null,"version":0}` {
		t.Fatalf("empty view wire = %s", raw)
	}
}

func TestBusinessProfileUpdateWireNames(t *testing.T) {
	var in customercontract.BusinessProfileUpdate
	raw := `{"profile":` + mustJSON(t, validProfile(t)) + `,"expectedVersion":2}`
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatal(err)
	}
	if in.ExpectedVersion != 2 || in.Profile.Contact.Email != "office@example.test" {
		t.Fatalf("decoded %+v", in)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
