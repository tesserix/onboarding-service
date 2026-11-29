package onboarding

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/authz"
	"github.com/tesserix/onboarding-service/api/internal/store"
	"github.com/tesserix/onboarding-service/api/internal/zitadel"
)

// unlockSource is a fake Zitadel: states are returned by successive reads (the
// last repeats) and unlock answers with unlockErr; reads and writes are counted.
type unlockSource struct {
	states    []string
	readErr   error
	unlockErr error
	reads     atomic.Int32
	writes    atomic.Int32
}

func (u *unlockSource) StaffAccountLockState(_ context.Context, org, subject string) (zitadel.StaffAccountState, error) {
	i := min(int(u.reads.Add(1))-1, len(u.states)-1)
	if u.readErr != nil {
		return zitadel.StaffAccountState{}, u.readErr
	}
	return zitadel.StaffAccountState{State: u.states[i], Sequence: "41"}, nil
}

func (u *unlockSource) UnlockStaffAccount(context.Context, string, string) (zitadel.StaffAccountState, error) {
	u.writes.Add(1)
	if u.unlockErr != nil {
		return zitadel.StaffAccountState{}, u.unlockErr
	}
	return zitadel.StaffAccountState{State: "active", Sequence: "42"}, nil
}

const unlockReason = "Locked out at shift start, identity confirmed in person"

func unlockFixture(t *testing.T, source *unlockSource) (*Service, *pgxpool.Pool, uuid.UUID, customercontract.StaffAccountUnlockInput, *bytes.Buffer) {
	t.Helper()
	_, identity, st, pool := newServiceWithFixturePool(t)
	seedProduct(t, st, "helivanta")
	tenant := uuid.New()
	_, err := st.CreateOrganization(t.Context(), store.Organization{ID: tenant, ZitadelOrgID: "helivanta-" + tenant.String(), Name: "Synthetic employer", CreatedByProduct: "helivanta"})
	require.NoError(t, err)
	require.NoError(t, st.Grant(t.Context(), tenant, "helivanta", nil))
	logs := &bytes.Buffer{}
	svc := New(st, mfaServiceIdentity{identity}, authz.New(st), slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), WithStaffAccountUnlock("helivanta", source))
	in := customercontract.StaffAccountUnlockInput{ActorSubject: "synthetic-admin", Subject: "synthetic-staff", StaffID: uuid.NewString(), ExpectedStaffVersion: 7, Reason: unlockReason}
	return svc, pool, tenant, in, logs
}

func unlockRow(t *testing.T, pool *pgxpool.Pool, command uuid.UUID) (state, reason, sequence string) {
	t.Helper()
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT state,reason,coalesce(native_sequence,'') FROM staff_account_unlock_commands WHERE id=$1`, command).Scan(&state, &reason, &sequence))
	return
}

func unlockCtx(t *testing.T) context.Context { return WithRequestID(t.Context(), uuid.NewString()) }

func TestStaffAccountUnlockCompletesALockedAccountOnceAndReplaysTheReceipt(t *testing.T) {
	source := &unlockSource{states: []string{"locked"}}
	svc, pool, tenant, in, logs := unlockFixture(t, source)
	command := uuid.Must(uuid.NewV7())
	got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.NoError(t, err)
	require.Equal(t, customercontract.StaffAccountUnlockReceipt{CommandID: command.String(), Result: "completed"}, got)
	state, reason, sequence := unlockRow(t, pool, command)
	require.Equal(t, []string{"completed", unlockReason, "42"}, []string{state, reason, sequence})

	again, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.NoError(t, err)
	require.Equal(t, got, again)
	require.Equal(t, int32(1), source.writes.Load(), "a replay never writes again")
	require.Equal(t, int32(1), source.reads.Load(), "a final replay never reads Zitadel")

	read, err := svc.ReadStaffAccountUnlock(unlockCtx(t), product("helivanta"), tenant, command, in.ActorSubject)
	require.NoError(t, err)
	require.Equal(t, got, read)
	_, err = svc.ReadStaffAccountUnlock(unlockCtx(t), product("helivanta"), tenant, command, "other-admin")
	require.ErrorIs(t, err, ErrNotFound)

	var details []string
	rows, err := pool.Query(t.Context(), `SELECT action||' '||detail FROM audit_events WHERE target=$1 ORDER BY seq`, command.String())
	require.NoError(t, err)
	for rows.Next() {
		var d string
		require.NoError(t, rows.Scan(&d))
		details = append(details, d)
	}
	require.NoError(t, rows.Err())
	require.Contains(t, details, `staff.account.unlock.completed {"actor_subject":"synthetic-admin"}`)
	for _, d := range details {
		require.NotContains(t, d, "Locked out")
	}
	require.NotContains(t, logs.String(), "Locked out")
}

func TestStaffAccountUnlockOfAnUnlockedAccountWritesNothing(t *testing.T) {
	for _, state := range []string{"active", "inactive", "initial"} {
		t.Run(state, func(t *testing.T) {
			source := &unlockSource{states: []string{state}}
			svc, pool, tenant, in, _ := unlockFixture(t, source)
			command := uuid.Must(uuid.NewV7())
			got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
			require.NoError(t, err)
			require.Equal(t, "not_locked", got.Result)
			require.Zero(t, source.writes.Load())
			recorded, _, _ := unlockRow(t, pool, command)
			require.Equal(t, "not_locked", recorded)
		})
	}
}

func TestStaffAccountUnlockUnconfirmedIsRetryableUnderTheSameCommand(t *testing.T) {
	source := &unlockSource{states: []string{"locked"}, unlockErr: zitadel.ErrIdentityUnavailable}
	svc, pool, tenant, in, logs := unlockFixture(t, source)
	command := uuid.Must(uuid.NewV7())
	_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.ErrorIs(t, err, ErrUnavailable)
	state, _, _ := unlockRow(t, pool, command)
	require.Equal(t, "unavailable", state)
	require.Contains(t, logs.String(), "stage=unlock")
	read, err := svc.ReadStaffAccountUnlock(unlockCtx(t), product("helivanta"), tenant, command, in.ActorSubject)
	require.NoError(t, err)
	require.Equal(t, "unavailable", read.Result)

	// The lost acknowledgement had in fact unlocked: the retry confirms by readback, without a second write.
	source.unlockErr, source.states = nil, []string{"active"}
	got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.NoError(t, err)
	require.Equal(t, "completed", got.Result)
	require.Equal(t, int32(1), source.writes.Load())
	_, _, sequence := unlockRow(t, pool, command)
	require.Equal(t, "41", sequence)
}

func TestStaffAccountUnlockRetryOfStillLockedAccountUnlocksAgain(t *testing.T) {
	source := &unlockSource{states: []string{"locked"}, unlockErr: zitadel.ErrIdentityUnavailable}
	svc, _, tenant, in, _ := unlockFixture(t, source)
	command := uuid.Must(uuid.NewV7())
	_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.ErrorIs(t, err, ErrUnavailable)
	source.unlockErr = nil
	got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.NoError(t, err)
	require.Equal(t, "completed", got.Result)
	require.Equal(t, int32(2), source.writes.Load())
}

func TestStaffAccountUnlockRefusalsAndScope(t *testing.T) {
	t.Run("zitadel_refused", func(t *testing.T) {
		source := &unlockSource{states: []string{"locked"}, unlockErr: zitadel.ErrStaffUnlockRefused}
		svc, pool, tenant, in, _ := unlockFixture(t, source)
		command := uuid.Must(uuid.NewV7())
		got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
		require.NoError(t, err)
		require.Equal(t, "rejected", got.Result)
		state, _, _ := unlockRow(t, pool, command)
		require.Equal(t, "rejected", state)
		again, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
		require.NoError(t, err)
		require.Equal(t, "rejected", again.Result)
		require.Equal(t, int32(1), source.writes.Load())
	})
	t.Run("owner_or_manager", func(t *testing.T) {
		source := &unlockSource{readErr: zitadel.ErrRecoveryTargetIneligible, states: []string{"locked"}}
		svc, _, tenant, in, _ := unlockFixture(t, source)
		got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, uuid.Must(uuid.NewV7()), in)
		require.NoError(t, err)
		require.Equal(t, "rejected", got.Result)
		require.Zero(t, source.writes.Load())
	})
	t.Run("other_organisation", func(t *testing.T) {
		source := &unlockSource{readErr: zitadel.ErrIdentityMissing, states: []string{"locked"}}
		svc, pool, tenant, in, _ := unlockFixture(t, source)
		command := uuid.Must(uuid.NewV7())
		_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
		require.ErrorIs(t, err, ErrNotFound)
		require.Zero(t, source.writes.Load())
		var n int
		require.NoError(t, pool.QueryRow(t.Context(), `SELECT count(*) FROM staff_account_unlock_commands WHERE id=$1`, command).Scan(&n))
		require.Zero(t, n)
	})
	t.Run("state_read_unavailable", func(t *testing.T) {
		source := &unlockSource{readErr: zitadel.ErrIdentityUnavailable, states: []string{"locked"}}
		svc, _, tenant, in, _ := unlockFixture(t, source)
		_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, uuid.Must(uuid.NewV7()), in)
		require.ErrorIs(t, err, ErrUnavailable)
		require.Zero(t, source.writes.Load())
	})
	t.Run("changed_intent_same_command", func(t *testing.T) {
		source := &unlockSource{states: []string{"locked"}}
		svc, _, tenant, in, _ := unlockFixture(t, source)
		command := uuid.Must(uuid.NewV7())
		_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
		require.NoError(t, err)
		changed := in
		changed.Reason = "A different reason"
		_, err = svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, changed)
		require.ErrorIs(t, err, ErrConflict)
		require.Equal(t, int32(1), source.writes.Load())
	})
	t.Run("missing_or_oversized_reason", func(t *testing.T) {
		source := &unlockSource{states: []string{"locked"}}
		svc, _, tenant, in, _ := unlockFixture(t, source)
		for _, reason := range []string{"", string(bytes.Repeat([]byte("r"), 501))} {
			bad := in
			bad.Reason = reason
			_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, uuid.Must(uuid.NewV7()), bad)
			require.ErrorIs(t, err, ErrInvalid)
		}
		require.Zero(t, source.reads.Load())
	})
	t.Run("other_product_or_ungranted_tenant", func(t *testing.T) {
		source := &unlockSource{states: []string{"locked"}}
		svc, _, tenant, in, _ := unlockFixture(t, source)
		_, err := svc.UnlockStaffAccount(unlockCtx(t), product("mark8ly"), tenant, uuid.Must(uuid.NewV7()), in)
		require.ErrorIs(t, err, ErrNotFound)
		_, err = svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), uuid.New(), uuid.Must(uuid.NewV7()), in)
		require.Error(t, err)
		require.Zero(t, source.reads.Load())
	})
}

func TestStaffAccountUnlockConcurrentClaimNeverWritesTwice(t *testing.T) {
	source := &unlockSource{states: []string{"locked"}}
	svc, pool, tenant, in, _ := unlockFixture(t, source)
	command := uuid.Must(uuid.NewV7())
	scope, err := svc.staffUnlockScope(unlockCtx(t), product("helivanta"), tenant, command, in.ActorSubject, authz.ActionStaffAccountUnlock)
	require.NoError(t, err)
	// Another request holds a fresh claim on this command.
	_, _, err = svc.store.ClaimStaffAccountUnlock(t.Context(), store.StaffAccountUnlockCommand{Scope: scope, Input: in}, staffUnlockEvent(unlockCtx(t), scope, "claim"))
	require.NoError(t, err)
	_, err = svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.ErrorIs(t, err, ErrUnavailable)
	require.Zero(t, source.writes.Load())
	// An abandoned claim past the command budget is reclaimed.
	_, err = pool.Exec(t.Context(), `ALTER TABLE staff_account_unlock_commands DISABLE TRIGGER staff_account_unlock_command_guard`)
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), `UPDATE staff_account_unlock_commands SET updated_at=clock_timestamp()-interval '2 minutes', created_at=created_at WHERE id=$1`, command)
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), `ALTER TABLE staff_account_unlock_commands ENABLE TRIGGER staff_account_unlock_command_guard`)
	require.NoError(t, err)
	got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.NoError(t, err)
	require.Equal(t, "completed", got.Result)
	require.Equal(t, int32(1), source.writes.Load())
}

func TestStaffAccountLockStateReadsWithoutWriting(t *testing.T) {
	for _, tc := range []struct {
		name    string
		state   string
		readErr error
		locked  bool
		err     error
	}{
		{"locked", "locked", nil, true, nil},
		{"active", "active", nil, false, nil},
		{"initial", "initial", nil, false, nil},
		{"locked_owner", "locked", zitadel.ErrRecoveryTargetIneligible, true, nil},
		{"other_organisation", "", zitadel.ErrIdentityMissing, false, ErrNotFound},
		{"unavailable", "", zitadel.ErrIdentityUnavailable, false, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &lockStateSource{state: tc.state, err: tc.readErr}
			svc, pool, tenant, in, _ := unlockFixture(t, &unlockSource{states: []string{"locked"}})
			svc.staffUnlockSource = source
			got, err := svc.ReadStaffAccountLockState(unlockCtx(t), product("helivanta"), tenant, in.ActorSubject, in.Subject)
			require.ErrorIs(t, err, tc.err)
			if tc.err == nil {
				require.Equal(t, customercontract.StaffAccountLockState{Subject: in.Subject, Locked: tc.locked}, got)
				var n int
				require.NoError(t, pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE target=$1 AND action='staff.account.lock_state.read' AND outcome='success'`, in.Subject).Scan(&n))
				require.Positive(t, n)
			}
			require.Zero(t, source.writes.Load())
		})
	}
	svc, _, tenant, in, _ := unlockFixture(t, &unlockSource{states: []string{"locked"}})
	_, err := svc.ReadStaffAccountLockState(unlockCtx(t), product("mark8ly"), tenant, in.ActorSubject, in.Subject)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = svc.ReadStaffAccountLockState(unlockCtx(t), product("helivanta"), tenant, in.ActorSubject, "../other")
	require.ErrorIs(t, err, ErrInvalid)
}

// lockStateSource returns its state alongside err, as the Zitadel adapter does for an ineligible member.
type lockStateSource struct {
	state  string
	err    error
	writes atomic.Int32
}

func (l *lockStateSource) StaffAccountLockState(context.Context, string, string) (zitadel.StaffAccountState, error) {
	return zitadel.StaffAccountState{State: l.state, Sequence: "41"}, l.err
}
func (l *lockStateSource) UnlockStaffAccount(context.Context, string, string) (zitadel.StaffAccountState, error) {
	l.writes.Add(1)
	return zitadel.StaffAccountState{}, zitadel.ErrIdentityUnavailable
}

// failUnlockState makes any write of state in this tenant fail, as a lost
// record would; the returned func removes it.
func failUnlockState(t *testing.T, pool *pgxpool.Pool, tenant uuid.UUID, state string) func() {
	t.Helper()
	name := "fail_unlock_" + strings.ReplaceAll(tenant.String(), "-", "")
	_, err := pool.Exec(t.Context(), `CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.org_id='`+tenant.String()+`' AND NEW.state='`+state+`' THEN RAISE EXCEPTION 'injected record failure'; END IF; RETURN NEW; END $$`)
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), `CREATE TRIGGER `+name+` BEFORE INSERT OR UPDATE ON staff_account_unlock_commands FOR EACH ROW EXECUTE FUNCTION `+name+`()`)
	require.NoError(t, err)
	drop := func() {
		_, _ = pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS `+name+` ON staff_account_unlock_commands`)
		_, _ = pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS `+name+`()`)
	}
	t.Cleanup(drop)
	return drop
}

func TestStaffAccountUnlockLostNotLockedRecordNeverBecomesCompleted(t *testing.T) {
	for _, tc := range []struct{ name, first string }{{"active", "active"}, {"inactive_then_activated", "inactive"}} {
		t.Run(tc.name, func(t *testing.T) {
			source := &unlockSource{states: []string{tc.first}}
			svc, pool, tenant, in, _ := unlockFixture(t, source)
			command := uuid.Must(uuid.NewV7())
			restore := failUnlockState(t, pool, tenant, "not_locked")
			_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
			require.ErrorIs(t, err, ErrUnavailable)
			restore()
			source.states = []string{"active"}
			got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
			require.NoError(t, err)
			require.Equal(t, "not_locked", got.Result, "no native unlock was ever sent")
			require.Zero(t, source.writes.Load())
		})
	}
}

func TestStaffAccountUnlockNeverClaimedCommandIsNotFound(t *testing.T) {
	source := &unlockSource{readErr: zitadel.ErrIdentityUnavailable, states: []string{"locked"}}
	svc, _, tenant, in, _ := unlockFixture(t, source)
	command := uuid.Must(uuid.NewV7())
	_, err := svc.ReadStaffAccountUnlock(unlockCtx(t), product("helivanta"), tenant, command, in.ActorSubject)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
	require.ErrorIs(t, err, ErrUnavailable)
	_, err = svc.ReadStaffAccountUnlock(unlockCtx(t), product("helivanta"), tenant, command, in.ActorSubject)
	require.ErrorIs(t, err, ErrNotFound, "a native read failure claims nothing")
	require.Zero(t, source.writes.Load())
}

func TestStaffAccountUnlockStaleCommandNeverSendsAnotherUnlock(t *testing.T) {
	for _, prior := range []string{"unavailable", "processing"} {
		t.Run(prior, func(t *testing.T) {
			source := &unlockSource{states: []string{"locked"}, unlockErr: zitadel.ErrIdentityUnavailable}
			svc, pool, tenant, in, _ := unlockFixture(t, source)
			command := uuid.Must(uuid.NewV7())
			_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
			require.ErrorIs(t, err, ErrUnavailable)
			_, err = pool.Exec(t.Context(), `ALTER TABLE staff_account_unlock_commands DISABLE TRIGGER staff_account_unlock_command_guard`)
			require.NoError(t, err)
			_, err = pool.Exec(t.Context(), `UPDATE staff_account_unlock_commands SET state=$2, created_at=clock_timestamp()-interval '11 minutes', updated_at=clock_timestamp()-interval '11 minutes' WHERE id=$1`, command, prior)
			require.NoError(t, err)
			_, err = pool.Exec(t.Context(), `ALTER TABLE staff_account_unlock_commands ENABLE TRIGGER staff_account_unlock_command_guard`)
			require.NoError(t, err)
			source.unlockErr = nil
			got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
			require.NoError(t, err)
			require.Equal(t, "rejected", got.Result)
			require.Equal(t, int32(1), source.writes.Load(), "a stale command sends no second unlock")
			read, err := svc.ReadStaffAccountUnlock(unlockCtx(t), product("helivanta"), tenant, command, in.ActorSubject)
			require.NoError(t, err)
			require.Equal(t, "rejected", read.Result)
		})
	}
}

// failUnlockWrite makes writes matching cond (SQL over NEW) fail for this tenant.
func failUnlockWrite(t *testing.T, pool *pgxpool.Pool, tenant uuid.UUID, cond string) func() {
	t.Helper()
	name := "fail_write_" + strings.ReplaceAll(tenant.String(), "-", "")
	_, err := pool.Exec(t.Context(), `CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.org_id='`+tenant.String()+`' AND (`+cond+`) THEN RAISE EXCEPTION 'injected crash'; END IF; RETURN NEW; END $$`)
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), `CREATE TRIGGER `+name+` BEFORE INSERT OR UPDATE ON staff_account_unlock_commands FOR EACH ROW EXECUTE FUNCTION `+name+`()`)
	require.NoError(t, err)
	drop := func() {
		_, _ = pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS `+name+` ON staff_account_unlock_commands`)
		_, _ = pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS `+name+`()`)
	}
	t.Cleanup(drop)
	return drop
}

func ageUnlockClaim(t *testing.T, pool *pgxpool.Pool, command uuid.UUID) {
	t.Helper()
	for _, q := range []string{`ALTER TABLE staff_account_unlock_commands DISABLE TRIGGER staff_account_unlock_command_guard`,
		`UPDATE staff_account_unlock_commands SET updated_at=clock_timestamp()-interval '2 minutes' WHERE id='` + command.String() + `'`,
		`ALTER TABLE staff_account_unlock_commands ENABLE TRIGGER staff_account_unlock_command_guard`} {
		_, err := pool.Exec(t.Context(), q)
		require.NoError(t, err)
	}
}

func TestStaffAccountUnlockCompletedByReadbackNeedsTheSentMarker(t *testing.T) {
	t.Run("crash_after_claim_before_send", func(t *testing.T) {
		source := &unlockSource{states: []string{"locked"}}
		svc, pool, tenant, in, _ := unlockFixture(t, source)
		command := uuid.Must(uuid.NewV7())
		// The claim commits; the process dies before it can record sending the unlock.
		restore := failUnlockWrite(t, pool, tenant, `NEW.native_unlock_sent_at IS NOT NULL OR NEW.state<>'processing'`)
		_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
		require.ErrorIs(t, err, ErrUnavailable)
		restore()
		require.Zero(t, source.writes.Load(), "nothing was sent")
		ageUnlockClaim(t, pool, command)
		source.states = []string{"active"}
		got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
		require.NoError(t, err)
		require.Equal(t, "not_locked", got.Result)
		require.Zero(t, source.writes.Load())
	})
	t.Run("crash_after_send", func(t *testing.T) {
		source := &unlockSource{states: []string{"locked"}, unlockErr: zitadel.ErrIdentityUnavailable}
		svc, pool, tenant, in, _ := unlockFixture(t, source)
		command := uuid.Must(uuid.NewV7())
		// The unlock is sent; the process dies before recording any outcome.
		restore := failUnlockWrite(t, pool, tenant, `NEW.state<>'processing'`)
		_, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
		require.ErrorIs(t, err, ErrUnavailable)
		restore()
		require.Equal(t, int32(1), source.writes.Load())
		var sent bool
		require.NoError(t, pool.QueryRow(t.Context(), `SELECT native_unlock_sent_at IS NOT NULL FROM staff_account_unlock_commands WHERE id=$1`, command).Scan(&sent))
		require.True(t, sent)
		ageUnlockClaim(t, pool, command)
		source.states = []string{"active"}
		got, err := svc.UnlockStaffAccount(unlockCtx(t), product("helivanta"), tenant, command, in)
		require.NoError(t, err)
		require.Equal(t, "completed", got.Result)
		require.Equal(t, int32(1), source.writes.Load())
	})
}
