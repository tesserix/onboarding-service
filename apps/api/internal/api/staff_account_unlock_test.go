package api

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/onboarding"
	"github.com/tesserix/onboarding-service/api/internal/store"
	"github.com/tesserix/onboarding-service/api/internal/zitadel"
)

type apiUnlockSource struct {
	state   string
	err     error
	readErr error
	writes  atomic.Int32
}

func (s *apiUnlockSource) StaffAccountLockState(context.Context, string, string) (zitadel.StaffAccountState, error) {
	if s.readErr != nil {
		return zitadel.StaffAccountState{}, s.readErr
	}
	return zitadel.StaffAccountState{State: s.state, Sequence: "41"}, nil
}
func (s *apiUnlockSource) UnlockStaffAccount(context.Context, string, string) (zitadel.StaffAccountState, error) {
	s.writes.Add(1)
	return zitadel.StaffAccountState{State: "active", Sequence: "42"}, s.err
}

func TestStaffAccountUnlockHTTPContract(t *testing.T) {
	source := &apiUnlockSource{state: "locked", err: zitadel.ErrIdentityUnavailable}
	h := newHarness(t, onboarding.WithStaffAccountUnlock("helivanta", source))
	require.NoError(t, h.store.CreateProduct(t.Context(), store.Product{Key: "helivanta", DisplayName: "Helivanta", ZitadelProjectID: "proj-helivanta", MachineUserID: "svc-helivanta", Identity: store.IdentityZitadel, TenantSecrets: store.TenantSecretsOpenBao, Tenancy: store.TenancyOrg, Roles: []string{"helivanta-user"}, DataResidency: "in"}))
	tenant := uuid.New()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := h.fixturePool.Exec(ctx, `DELETE FROM staff_account_unlock_commands WHERE org_id=$1`, tenant)
		require.NoError(t, err)
	})
	_, err := h.store.CreateOrganization(t.Context(), store.Organization{ID: tenant, ZitadelOrgID: "helivanta-" + tenant.String(), Name: "Synthetic employer", CreatedByProduct: "helivanta"})
	require.NoError(t, err)
	require.NoError(t, h.store.Grant(t.Context(), tenant, "helivanta", nil))
	h.identity.verify = func(_ context.Context, org, tenant, project string) (zitadel.OrganizationIdentity, error) {
		return identityObservation(org, tenant, project), nil
	}
	command := uuid.Must(uuid.NewV7()).String()
	path := "/v1/orgs/" + tenant.String() + "/staff-account-unlocks/" + command
	in := customercontract.StaffAccountUnlockInput{ActorSubject: "synthetic-admin", Subject: "synthetic-staff", StaffID: uuid.NewString(), ExpectedStaffVersion: 3, Reason: "Locked out at shift start"}
	body := mfaHTTPJSON(t, in)

	for _, bad := range []string{
		strings.Replace(body, `"reason":"Locked out at shift start"`, `"reason":""`, 1),
		strings.Replace(body, `"Locked out at shift start"`, `"`+strings.Repeat("r", 501)+`"`, 1),
		strings.Replace(body, `"reason"`, `"Reason"`, 1),
	} {
		require.Equal(t, http.StatusBadRequest, h.do(t, http.MethodPut, path, helivantaToken, bad).Code)
	}
	require.Equal(t, http.StatusBadRequest, h.do(t, http.MethodPut, "/v1/orgs/"+tenant.String()+"/staff-account-unlocks/"+uuid.NewString(), helivantaToken, body).Code, "command id must be UUIDv7")

	response := h.do(t, http.MethodPut, path, helivantaToken, body)
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	response = h.do(t, http.MethodGet, path+"?actor_subject=synthetic-admin", helivantaToken, "")
	require.Equal(t, http.StatusOK, response.Code)
	require.JSONEq(t, `{"commandId":"`+command+`","result":"unavailable"}`, response.Body.String())

	source.err = nil
	response = h.do(t, http.MethodPut, path, helivantaToken, body)
	require.Equal(t, http.StatusOK, response.Code)
	require.JSONEq(t, `{"commandId":"`+command+`","result":"completed"}`, response.Body.String())
	require.NotContains(t, response.Body.String(), "Locked out")
	require.Equal(t, http.StatusOK, h.do(t, http.MethodPut, path, helivantaToken, body).Code)
	require.Equal(t, int32(2), source.writes.Load())
	require.Equal(t, http.StatusConflict, h.do(t, http.MethodPut, path, helivantaToken, strings.Replace(body, "shift start", "shift end", 1)).Code)
	require.Equal(t, http.StatusNotFound, h.do(t, http.MethodGet, path+"?actor_subject=other-admin", helivantaToken, "").Code)
}

func TestStaffAccountLockStateHTTPContract(t *testing.T) {
	source := &apiUnlockSource{state: "locked"}
	h := newHarness(t, onboarding.WithStaffAccountUnlock("helivanta", source))
	require.NoError(t, h.store.CreateProduct(t.Context(), store.Product{Key: "helivanta", DisplayName: "Helivanta", ZitadelProjectID: "proj-helivanta", MachineUserID: "svc-helivanta", Identity: store.IdentityZitadel, TenantSecrets: store.TenantSecretsOpenBao, Tenancy: store.TenancyOrg, Roles: []string{"helivanta-user"}, DataResidency: "in"}))
	tenant := uuid.New()
	_, err := h.store.CreateOrganization(t.Context(), store.Organization{ID: tenant, ZitadelOrgID: "helivanta-" + tenant.String(), Name: "Synthetic employer", CreatedByProduct: "helivanta"})
	require.NoError(t, err)
	require.NoError(t, h.store.Grant(t.Context(), tenant, "helivanta", nil))
	h.identity.verify = func(_ context.Context, org, tenant, project string) (zitadel.OrganizationIdentity, error) {
		return identityObservation(org, tenant, project), nil
	}
	path := "/v1/orgs/" + tenant.String() + "/staff-accounts/synthetic-staff/lock-state"
	response := h.do(t, http.MethodGet, path+"?actor_subject=synthetic-admin", helivantaToken, "")
	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	require.JSONEq(t, `{"subject":"synthetic-staff","locked":true}`, response.Body.String())
	source.state = "active"
	response = h.do(t, http.MethodGet, path+"?actor_subject=synthetic-admin", helivantaToken, "")
	require.JSONEq(t, `{"subject":"synthetic-staff","locked":false}`, response.Body.String())
	require.Zero(t, source.writes.Load())
	require.Equal(t, http.StatusBadRequest, h.do(t, http.MethodGet, path, helivantaToken, "").Code)
	require.Equal(t, http.StatusBadRequest, h.do(t, http.MethodGet, path+"?actor_subject=a&extra=1", helivantaToken, "").Code)
	source.readErr = zitadel.ErrIdentityMissing
	require.Equal(t, http.StatusNotFound, h.do(t, http.MethodGet, path+"?actor_subject=synthetic-admin", helivantaToken, "").Code)
	source.readErr = zitadel.ErrIdentityUnavailable
	require.Equal(t, http.StatusServiceUnavailable, h.do(t, http.MethodGet, path+"?actor_subject=synthetic-admin", helivantaToken, "").Code)
}
