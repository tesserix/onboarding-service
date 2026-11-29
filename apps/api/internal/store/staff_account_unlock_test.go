package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/audit"
)

func unlockEvent(c StaffAccountUnlockCommand, action string) audit.Event {
	return audit.Event{ActorType: audit.ActorProduct, ActorID: c.Scope.MachineSubject, ProductKey: "helivanta", OrgID: c.Scope.OrgID.String(),
		Action: "staff.account.unlock." + action, Target: c.Scope.CommandID.String(), Outcome: audit.OutcomeSuccess, RequestID: uuid.NewString()}
}

func TestStaffAccountUnlockApplicationRoleRunsLifecycleButCannotRewriteHistory(t *testing.T) {
	s := newStore(t)
	p := seedProduct(t, s, "helivanta")
	tenant := uuid.New()
	org, err := s.CreateOrganization(t.Context(), Organization{ID: tenant, ZitadelOrgID: "helivanta-" + tenant.String(), Name: "Synthetic unlock tenant", CreatedByProduct: p.Key})
	require.NoError(t, err)
	require.NoError(t, s.Grant(t.Context(), org.ID, p.Key, nil))
	command := StaffAccountUnlockCommand{
		Scope: StaffIdentityScope{CommandID: uuid.Must(uuid.NewV7()), OrgID: tenant, ProductKey: "helivanta", MachineSubject: p.MachineUserID,
			ActorSubject: "synthetic-admin", ProviderOrgID: org.ZitadelOrgID, ProviderProjectID: p.ZitadelProjectID},
		Input: customercontract.StaffAccountUnlockInput{ActorSubject: "synthetic-admin", Subject: "synthetic-staff", StaffID: uuid.NewString(), ExpectedStaffVersion: 7, Reason: "Locked out at shift start"},
	}
	config := s.pool.Config()
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET ROLE onboarding`)
		return err
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	app := New(pool)

	claimed, prior, err := app.ClaimStaffAccountUnlock(t.Context(), command, unlockEvent(command, "claim"))
	require.NoError(t, err)
	require.Equal(t, "", prior)
	require.Equal(t, "processing", claimed.State)
	_, _, err = app.ClaimStaffAccountUnlock(t.Context(), command, unlockEvent(command, "claim"))
	require.ErrorIs(t, err, ErrConflict, "a fresh claim is exclusive")
	_, err = app.RecordStaffAccountUnlock(t.Context(), claimed, "unavailable", "", unlockEvent(command, "unavailable"))
	require.NoError(t, err)
	_, prior, err = app.ClaimStaffAccountUnlock(t.Context(), command, unlockEvent(command, "claim"))
	require.NoError(t, err)
	require.Equal(t, "unavailable", prior)
	_, err = app.RecordStaffAccountUnlock(t.Context(), claimed, "completed", "", unlockEvent(command, "completed"))
	require.ErrorIs(t, err, ErrConflict, "completion needs native evidence")
	_, err = app.RecordStaffAccountUnlock(t.Context(), claimed, "completed", "42", unlockEvent(command, "completed"))
	var unsent *pgconn.PgError
	require.ErrorAs(t, err, &unsent, "completed needs the sent marker")
	require.Equal(t, "23514", unsent.Code)
	require.NoError(t, app.MarkStaffAccountUnlockSent(t.Context(), claimed, unlockEvent(command, "sent")))
	require.NoError(t, app.MarkStaffAccountUnlockSent(t.Context(), claimed, unlockEvent(command, "sent")), "a resend keeps the marker")
	done, err := app.RecordStaffAccountUnlock(t.Context(), claimed, "completed", "42", unlockEvent(command, "completed"))
	require.NoError(t, err)
	require.Equal(t, "42", done.NativeSequence)
	replay, prior, err := app.ClaimStaffAccountUnlock(t.Context(), command, unlockEvent(command, "claim"))
	require.NoError(t, err)
	require.Equal(t, "completed", prior)
	require.Equal(t, "completed", replay.State)

	changed := command
	changed.Input.Reason = "Another reason"
	_, err = app.FindStaffAccountUnlock(t.Context(), changed)
	require.ErrorIs(t, err, ErrIdempotencyConflict)

	for _, query := range []string{
		`UPDATE staff_account_unlock_commands SET reason='rewritten' WHERE id=$1`,
		`DELETE FROM staff_account_unlock_commands WHERE id=$1`,
	} {
		_, err = pool.Exec(t.Context(), query, command.Scope.CommandID)
		var denied *pgconn.PgError
		require.ErrorAs(t, err, &denied)
		require.Equal(t, "42501", denied.Code)
	}
	_, err = pool.Exec(t.Context(), `UPDATE staff_account_unlock_commands SET native_unlock_sent_at=clock_timestamp() WHERE id=$1`, command.Scope.CommandID)
	var moved *pgconn.PgError
	require.ErrorAs(t, err, &moved)
	require.Equal(t, "23514", moved.Code, "the sent marker is set once")
	_, err = pool.Exec(t.Context(), `UPDATE staff_account_unlock_commands SET state='processing',native_sequence=NULL WHERE id=$1`, command.Scope.CommandID)
	var illegal *pgconn.PgError
	require.ErrorAs(t, err, &illegal)
	require.Equal(t, "23514", illegal.Code, "a decided unlock is final")
}

func TestStaffAccountUnlockDecidedWithoutWriteIsInsertedFinal(t *testing.T) {
	s := newStore(t)
	p := seedProduct(t, s, "helivanta")
	tenant := uuid.New()
	org, err := s.CreateOrganization(t.Context(), Organization{ID: tenant, ZitadelOrgID: "helivanta-" + tenant.String(), Name: "Synthetic unlock tenant", CreatedByProduct: p.Key})
	require.NoError(t, err)
	require.NoError(t, s.Grant(t.Context(), org.ID, p.Key, nil))
	config := s.pool.Config()
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET ROLE onboarding`)
		return err
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	app := New(pool)
	command := StaffAccountUnlockCommand{
		Scope: StaffIdentityScope{CommandID: uuid.Must(uuid.NewV7()), OrgID: tenant, ProductKey: "helivanta", MachineSubject: p.MachineUserID,
			ActorSubject: "synthetic-admin", ProviderOrgID: org.ZitadelOrgID, ProviderProjectID: p.ZitadelProjectID},
		Input: customercontract.StaffAccountUnlockInput{ActorSubject: "synthetic-admin", Subject: "synthetic-staff", StaffID: uuid.NewString(), ExpectedStaffVersion: 7, Reason: "Locked out at shift start"},
	}
	_, err = app.DecideStaffAccountUnlock(t.Context(), command, "completed", "42", unlockEvent(command, "completed"))
	require.ErrorIs(t, err, ErrConflict, "completed needs a retained claim")
	decided, err := app.DecideStaffAccountUnlock(t.Context(), command, "not_locked", "", unlockEvent(command, "not_locked"))
	require.NoError(t, err)
	require.Equal(t, "not_locked", decided.State)
	again, err := app.DecideStaffAccountUnlock(t.Context(), command, "rejected", "", unlockEvent(command, "rejected"))
	require.NoError(t, err)
	require.Equal(t, "not_locked", again.State, "a decided command is final")

	stale := command
	stale.Scope.CommandID = uuid.Must(uuid.NewV7())
	claimed, _, err := app.ClaimStaffAccountUnlock(t.Context(), stale, unlockEvent(stale, "claim"))
	require.NoError(t, err)
	_, err = app.RecordStaffAccountUnlock(t.Context(), claimed, "unavailable", "", unlockEvent(stale, "unavailable"))
	require.NoError(t, err)
	for _, q := range []string{`ALTER TABLE staff_account_unlock_commands DISABLE TRIGGER staff_account_unlock_command_guard`,
		`UPDATE staff_account_unlock_commands SET created_at=clock_timestamp()-interval '11 minutes' WHERE id='` + stale.Scope.CommandID.String() + `'`,
		`ALTER TABLE staff_account_unlock_commands ENABLE TRIGGER staff_account_unlock_command_guard`} {
		_, err = s.pool.Exec(t.Context(), q)
		require.NoError(t, err)
	}
	_, _, err = app.ClaimStaffAccountUnlock(t.Context(), stale, unlockEvent(stale, "claim"))
	require.ErrorIs(t, err, ErrConflict, "a stale command is never reclaimed for a native write")
	rejected, err := app.DecideStaffAccountUnlock(t.Context(), stale, "rejected", "", unlockEvent(stale, "rejected"))
	require.NoError(t, err)
	require.Equal(t, "rejected", rejected.State)
}
