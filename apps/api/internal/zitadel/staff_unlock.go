package zitadel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

// ErrStaffUnlockRefused is Zitadel answering the unlock with a client error: no
// lock was cleared, and the command is final (helivanta#855).
var ErrStaffUnlockRefused = errors.New("native account unlock refused")

// StaffAccountState is the owner's current read of one staff account's lock.
type StaffAccountState struct {
	State    string // active, inactive, initial or locked
	Sequence string
}

func (c *Client) unlockClient(ctx context.Context) (*http.Client, string, error) {
	if c == nil || c.tokens == nil || c.http == nil {
		return nil, "", ErrIdentityUnavailable
	}
	token, err := c.tokens.Token(ctx)
	if err != nil || token == "" {
		return nil, "", ErrIdentityUnavailable
	}
	client := *c.http
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client, token, nil
}

// StaffAccountLockState reads the account in org. A user owned by another
// organisation is ErrIdentityMissing, never disclosed; a non-ordinary member
// (owner/manager) is ErrRecoveryTargetIneligible with its state, as for reset.
func (c *Client) StaffAccountLockState(ctx context.Context, org, subject string) (_ StaffAccountState, result error) {
	stage := "configuration"
	defer func() {
		if c != nil && c.log != nil && errors.Is(result, ErrIdentityUnavailable) {
			c.log.Warn("Staff account lock state unavailable", "stage", stage)
		}
	}()
	if !identitySourceID.MatchString(org) || !identitySourceID.MatchString(subject) {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stage = "token"
	client, token, err := c.unlockClient(ctx)
	if err != nil {
		return StaffAccountState{}, err
	}
	stage = "user_read"
	state, err := c.staffAccountState(ctx, client, token, org, subject)
	if err != nil {
		return StaffAccountState{}, err
	}
	var members json.RawMessage
	stage = "member_read"
	err = c.readIdentity(ctx, client, token, http.MethodPost, "/management/v1/orgs/me/members/_search", org,
		map[string]any{"query": map[string]any{"limit": 1}, "queries": []any{map[string]any{"userIdQuery": map[string]string{"userId": subject}}}}, &members)
	if err != nil || ctx.Err() != nil {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	stage = "member_proof"
	if err = ordinaryRecoveryOrgMember(members, subject); errors.Is(err, ErrRecoveryTargetIneligible) {
		// The state is still reported; only the unlock refuses an owner or manager.
		return state, err
	} else if err != nil {
		return StaffAccountState{}, err
	}
	return state, nil
}

func (c *Client) staffAccountState(ctx context.Context, client *http.Client, token, org, subject string) (StaffAccountState, error) {
	var body struct {
		User struct {
			UserID, State string
			Details       struct{ Sequence, ResourceOwner string }
			Human         json.RawMessage
		}
	}
	if err := c.readIdentity(ctx, client, token, http.MethodGet, "/v2/users/"+subject, org, nil, &body); err != nil {
		return StaffAccountState{}, err
	}
	u := body.User
	if u.UserID != subject || !validIdentityRevision(u.Details.Sequence) {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	// Another organisation's or a machine account is not this tenant's staff.
	if u.Details.ResourceOwner != org || len(u.Human) == 0 || u.State == "USER_STATE_DELETED" {
		return StaffAccountState{}, ErrIdentityMissing
	}
	states := map[string]string{"USER_STATE_ACTIVE": "active", "USER_STATE_INACTIVE": "inactive", "USER_STATE_INITIAL": "initial", "USER_STATE_LOCKED": "locked"}
	state, known := states[u.State]
	if !known {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	return StaffAccountState{State: state, Sequence: u.Details.Sequence}, nil
}

// UnlockStaffAccount clears Zitadel's lock (and with it the failed-attempt
// counter); password, authenticator and keys are untouched. Success needs the
// acknowledgement and a readback that is USER_STATE_ACTIVE at or after it.
// Anything less is unavailable: the unlock may have happened, so the caller
// retries the same command and never reports completion it did not read.
func (c *Client) UnlockStaffAccount(ctx context.Context, org, subject string) (_ StaffAccountState, result error) {
	stage := "configuration"
	defer func() {
		if c != nil && c.log != nil && errors.Is(result, ErrIdentityUnavailable) {
			c.log.Warn("Staff account unlock unconfirmed", "stage", stage)
		}
	}()
	if !identitySourceID.MatchString(org) || !identitySourceID.MatchString(subject) {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stage = "token"
	client, token, err := c.unlockClient(ctx)
	if err != nil {
		return StaffAccountState{}, err
	}
	stage = "unlock"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v2/users/"+subject+"/unlock", bytes.NewReader([]byte("{}")))
	if err != nil {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-zitadel-orgid", org)
	response, err := client.Do(req)
	if err != nil {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	raw, readErr := io.ReadAll(io.LimitReader(response.Body, identityReadLimit+1))
	_ = response.Body.Close()
	// 4xx is a definite refusal; 401/403/404/408/429 and 5xx leave the outcome unknown.
	switch response.StatusCode {
	case http.StatusBadRequest, http.StatusConflict, http.StatusPreconditionFailed:
		return StaffAccountState{}, ErrStaffUnlockRefused
	case http.StatusOK:
	default:
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	stage = "acknowledgement"
	var ack struct {
		Details struct{ Sequence, ResourceOwner string }
	}
	if readErr != nil || len(raw) > identityReadLimit || decodeIdentityJSON(raw, &ack) != nil ||
		!validIdentityRevision(ack.Details.Sequence) || ack.Details.ResourceOwner != org || ctx.Err() != nil {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	stage = "readback"
	state, err := c.staffAccountState(ctx, client, token, org, subject)
	if err != nil {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	acked, _ := strconv.ParseUint(ack.Details.Sequence, 10, 64)
	current, _ := strconv.ParseUint(state.Sequence, 10, 64)
	if state.State != "active" || current < acked {
		return StaffAccountState{}, ErrIdentityUnavailable
	}
	return StaffAccountState{State: "active", Sequence: ack.Details.Sequence}, nil
}
