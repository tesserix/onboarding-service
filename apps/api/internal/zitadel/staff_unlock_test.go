package zitadel

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

const unlockMembers = `{"details":{"totalResult":"0","processedSequence":"703"},"result":[]}`

func unlockUser(state, sequence, owner string) string {
	return `{"user":{"userId":"user","state":"` + state + `","details":{"sequence":"` + sequence + `","resourceOwner":"` + owner + `"},"human":{"email":{"email":"private@example.invalid","isVerified":true}}}}`
}

// unlockZitadel answers user reads from reads (in order, the last repeats),
// the member search with members and the unlock with status/ack. It counts writes.
func unlockZitadel(t *testing.T, reads []string, members string, status int, ack string) (*Client, *atomic.Int32, *bytes.Buffer) {
	t.Helper()
	var writes, served atomic.Int32
	logs := &bytes.Buffer{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer test-pat", r.Header.Get("Authorization"))
		require.Equal(t, "org", r.Header.Get("x-zitadel-orgid"))
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/users/user":
			i := min(int(served.Add(1))-1, len(reads)-1)
			_, _ = w.Write([]byte(reads[i]))
		case r.Method == http.MethodPost && r.URL.Path == "/management/v1/orgs/me/members/_search":
			_, _ = w.Write([]byte(members))
		case r.Method == http.MethodPost && r.URL.Path == "/v2/users/user/unlock":
			body, _ := io.ReadAll(r.Body)
			require.JSONEq(t, `{}`, string(body))
			writes.Add(1)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(ack))
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	return New(server.URL, StaticToken("test-pat"), "platform", slog.New(slog.NewTextHandler(logs, nil))), &writes, logs
}

const unlockAck = `{"details":{"sequence":"900","changeDate":"2026-11-29T01:00:00Z","resourceOwner":"org"}}`

func TestStaffAccountLockStateReadsOnlyThisOrganisationsOrdinaryAccount(t *testing.T) {
	for _, tc := range []struct {
		name, user, members string
		state               string
		err                 error
	}{
		{"locked", unlockUser("USER_STATE_LOCKED", "899", "org"), unlockMembers, "locked", nil},
		{"active", unlockUser("USER_STATE_ACTIVE", "899", "org"), unlockMembers, "active", nil},
		{"other_organisation", unlockUser("USER_STATE_LOCKED", "899", "other-org"), unlockMembers, "", ErrIdentityMissing},
		{"machine", `{"user":{"userId":"user","state":"USER_STATE_ACTIVE","details":{"sequence":"1","resourceOwner":"org"},"machine":{}}}`, unlockMembers, "", ErrIdentityMissing},
		{"owner", unlockUser("USER_STATE_LOCKED", "899", "org"), `{"details":{"totalResult":"1","processedSequence":"704"},"result":[{"userId":"user","roles":["ORG_OWNER"]}]}`, "locked", ErrRecoveryTargetIneligible},
		{"unknown_state", unlockUser("USER_STATE_SUSPEND", "899", "org"), unlockMembers, "", ErrIdentityUnavailable},
		{"no_revision", unlockUser("USER_STATE_LOCKED", "0", "org"), unlockMembers, "", ErrIdentityUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, writes, _ := unlockZitadel(t, []string{tc.user}, tc.members, http.StatusOK, unlockAck)
			got, err := client.StaffAccountLockState(t.Context(), "org", "user")
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.state, got.State)
			require.Zero(t, writes.Load(), "a state read never writes")
		})
	}
}

func TestUnlockStaffAccountRequiresAcknowledgementAndActiveReadback(t *testing.T) {
	client, writes, _ := unlockZitadel(t, []string{unlockUser("USER_STATE_ACTIVE", "900", "org")}, unlockMembers, http.StatusOK, unlockAck)
	got, err := client.UnlockStaffAccount(t.Context(), "org", "user")
	require.NoError(t, err)
	require.Equal(t, StaffAccountState{State: "active", Sequence: "900"}, got)
	require.Equal(t, int32(1), writes.Load())
}

func TestUnlockStaffAccountUnconfirmedIsUnavailableAndLogsOnlyTheStage(t *testing.T) {
	for _, tc := range []struct {
		name, readback string
		status         int
		ack, stage     string
	}{
		{"still_locked", unlockUser("USER_STATE_LOCKED", "900", "org"), http.StatusOK, unlockAck, "readback"},
		{"readback_behind_ack", unlockUser("USER_STATE_ACTIVE", "899", "org"), http.StatusOK, unlockAck, "readback"},
		{"readback_other_org", unlockUser("USER_STATE_ACTIVE", "900", "other-org"), http.StatusOK, unlockAck, "readback"},
		{"server_error", unlockUser("USER_STATE_ACTIVE", "900", "org"), http.StatusServiceUnavailable, `{}`, "unlock"},
		{"lost_ack", unlockUser("USER_STATE_ACTIVE", "900", "org"), http.StatusOK, `{"details":{}}`, "acknowledgement"},
		{"foreign_ack", unlockUser("USER_STATE_ACTIVE", "900", "org"), http.StatusOK, `{"details":{"sequence":"900","resourceOwner":"other"}}`, "acknowledgement"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, writes, logs := unlockZitadel(t, []string{tc.readback}, unlockMembers, tc.status, tc.ack)
			_, err := client.UnlockStaffAccount(t.Context(), "org", "user")
			require.ErrorIs(t, err, ErrIdentityUnavailable)
			require.Equal(t, int32(1), writes.Load())
			require.Contains(t, logs.String(), "stage="+tc.stage)
			require.NotContains(t, logs.String(), "private@example.invalid")
		})
	}
}

func TestUnlockStaffAccountClientRefusalIsFinal(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusConflict, http.StatusPreconditionFailed} {
		client, writes, _ := unlockZitadel(t, []string{unlockUser("USER_STATE_ACTIVE", "900", "org")}, unlockMembers, status, `{"code":9,"message":"Errors.User.NotLocked"}`)
		_, err := client.UnlockStaffAccount(t.Context(), "org", "user")
		require.ErrorIs(t, err, ErrStaffUnlockRefused)
		require.Equal(t, int32(1), writes.Load())
	}
}
