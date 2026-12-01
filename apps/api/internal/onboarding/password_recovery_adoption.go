package onboarding

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/store"
	"github.com/tesserix/onboarding-service/api/internal/zitadel"
)

// AdoptPasswordRecovery continues recovery for one tenant with this browser's
// verified password_recovery discovery proof, so Forgot password needs one code
// (helivanta#1939). The tenant only selects among accounts this service proves
// for the verified mailbox; every refusal is the same ErrNotFound, so a probe
// learns nothing about other tenants. Prepare and completion recheck scope and
// the native account again before any credential write.
func (s *Service) AdoptPasswordRecovery(ctx context.Context, in customercontract.PasswordRecoveryAdoption) error {
	if in.Validate() != nil {
		return ErrInvalid
	}
	if s.store == nil || s.signupIdentity == nil || s.idp == nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	discovery, _ := uuid.Parse(in.DiscoveryID)
	discoveryBrowser, _ := hex.DecodeString(in.DiscoveryBrowserHash)
	email, err := s.store.RecoveryDiscoveryEmail(ctx, discovery, discoveryBrowser, time.Now().UTC())
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	org, err := s.customerIdentityScope(ctx, in.TenantID)
	if err != nil {
		return err
	}
	// No transaction spans this native read; the store rechecks the proof.
	if _, err = s.signupIdentity.TenantRecoveryAccount(ctx, org, email); errors.Is(err, zitadel.ErrIdentityMissing) {
		return ErrNotFound
	} else if err != nil {
		return ErrUnavailable
	}
	id, _ := uuid.Parse(in.ID)
	tenant, _ := uuid.Parse(in.TenantID)
	browser, _ := hex.DecodeString(in.BrowserHash)
	source, _ := hex.DecodeString(in.SourceHash)
	err = s.store.AdoptPasswordRecovery(ctx, store.PasswordRecoveryAdoption{ID: id, TenantID: tenant, BrowserHash: browser, SourceHash: source, DiscoveryID: discovery, DiscoveryBrowserHash: discoveryBrowser}, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, store.ErrConflict):
		return ErrConflict
	case err != nil:
		return ErrUnavailable
	}
	return nil
}
