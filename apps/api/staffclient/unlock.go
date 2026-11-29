package staffclient

import (
	"context"
	"net/http"
	"net/url"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/customercontract"
)

// UnlockAccount performs one administrator unlock (helivanta#855). The owner
// answers completed, not_locked or rejected; ErrUnavailable means retry the same
// Scope.CommandID, which never repeats a completed unlock.
func (c *Client) UnlockAccount(ctx context.Context, s Scope, in customercontract.StaffAccountUnlockInput) (customercontract.StaffAccountUnlockReceipt, error) {
	if in.Validate() != nil || in.ActorSubject != s.ActorSubject {
		return customercontract.StaffAccountUnlockReceipt{}, ErrInvalid
	}
	return c.unlockReceipt(ctx, s, http.MethodPut, "", in)
}

// GetAccountUnlock reads the receipt of the actor's own command.
func (c *Client) GetAccountUnlock(ctx context.Context, s Scope) (customercontract.StaffAccountUnlockReceipt, error) {
	query := url.Values{"actor_subject": {s.ActorSubject}}
	return c.unlockReceipt(ctx, s, http.MethodGet, "?"+query.Encode(), nil)
}

func (c *Client) unlockReceipt(ctx context.Context, s Scope, method, suffix string, in any) (customercontract.StaffAccountUnlockReceipt, error) {
	var out customercontract.StaffAccountUnlockReceipt
	if err := c.ownerCommand(ctx, s, "/staff-account-unlocks/", method, suffix, in, &out); err != nil {
		return customercontract.StaffAccountUnlockReceipt{}, err
	}
	if out.Validate() != nil || out.CommandID != s.CommandID.String() || method == http.MethodPut && out.Result == "unavailable" {
		return customercontract.StaffAccountUnlockReceipt{}, ErrProtocol
	}
	return out, nil
}

// AccountLockState reports whether the tenant's native account subject is
// locked now. It is keyed by the account, not by a creation command, and never
// writes. A missing, machine or other organisation's account is ErrNotFound.
func (c *Client) AccountLockState(ctx context.Context, tenant uuid.UUID, actor, subject string) (bool, error) {
	var out customercontract.StaffAccountLockState
	if c == nil || c.product != "helivanta" || tenant == uuid.Nil || tenant.Variant() != uuid.RFC4122 || !idPattern.MatchString(actor) ||
		(customercontract.StaffAccountLockState{Subject: subject}).Validate() != nil {
		return false, ErrInvalid
	}
	query := url.Values{"actor_subject": {actor}}
	if err := c.ownerPath(ctx, http.MethodGet, "/v1/orgs/"+tenant.String()+"/staff-accounts/"+subject+"/lock-state?"+query.Encode(), nil, &out); err != nil {
		return false, err
	}
	if out.Subject != subject {
		return false, ErrProtocol
	}
	return out.Locked, nil
}
