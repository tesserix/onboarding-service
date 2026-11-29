package store

import (
	"context"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/audit"
)

// StaffAccountUnlockCommand is one administrator unlock (helivanta#855). The
// reason lives only here: never in audit detail, logs or a receipt.
type StaffAccountUnlockCommand struct {
	Scope          StaffIdentityScope
	Input          customercontract.StaffAccountUnlockInput
	State          string // processing, unavailable, completed, not_locked, rejected
	NativeSequence string
	// Stale is a command first claimed over 10 minutes ago: it must never send
	// another native unlock, so a late resend cannot become a standing unlock.
	Stale bool
	// NativeUnlockSent is committed immediately before the native unlock
	// request; without it nothing was sent.
	NativeUnlockSent bool
}

func (StaffAccountUnlockCommand) String() string   { return "[redacted staff account unlock command]" }
func (StaffAccountUnlockCommand) GoString() string { return "[redacted staff account unlock command]" }

// StaffAccountUnlockFinal reports whether state is a decided, replay-only outcome.
func StaffAccountUnlockFinal(state string) bool {
	return state == "completed" || state == "not_locked" || state == "rejected"
}

const staffUnlockColumns = `machine_subject,actor_subject,target_subject,provider_org_id,provider_project_id,staff_id,staff_version,reason,state,coalesce(native_sequence,''),native_unlock_sent_at IS NOT NULL,created_at < clock_timestamp() - interval '10 minutes'`

func scanStaffUnlock(row pgx.Row, scope StaffIdentityScope) (StaffAccountUnlockCommand, error) {
	out := StaffAccountUnlockCommand{Scope: scope}
	var staff uuid.UUID
	err := row.Scan(&out.Scope.MachineSubject, &out.Input.ActorSubject, &out.Input.Subject, &out.Scope.ProviderOrgID, &out.Scope.ProviderProjectID,
		&staff, &out.Input.ExpectedStaffVersion, &out.Input.Reason, &out.State, &out.NativeSequence, &out.NativeUnlockSent, &out.Stale)
	if errors.Is(err, pgx.ErrNoRows) {
		return StaffAccountUnlockCommand{}, ErrNotFound
	}
	if err != nil {
		return StaffAccountUnlockCommand{}, err
	}
	out.Input.StaffID = staff.String()
	out.Scope.ActorSubject = out.Input.ActorSubject
	return out, nil
}

func staffUnlockShape(c StaffAccountUnlockCommand, event audit.Event, action string) error {
	s := c.Scope
	if c.Input.Validate() != nil || s.OrgID == uuid.Nil || s.CommandID.Version() != 7 || s.ProductKey != "helivanta" || s.MachineSubject == "" ||
		s.ActorSubject != c.Input.ActorSubject || s.ProviderProjectID == "" || s.ProviderOrgID != "helivanta-"+s.OrgID.String() ||
		event.ActorType != audit.ActorProduct || event.ActorID != s.MachineSubject || event.ProductKey != "helivanta" ||
		event.OrgID != s.OrgID.String() || event.Target != s.CommandID.String() || event.RequestID == "" || len(event.RequestID) > 200 ||
		event.Outcome != audit.OutcomeSuccess || event.Action != "staff.account.unlock."+action {
		return ErrConflict
	}
	return nil
}

func sameStaffUnlock(a, b StaffAccountUnlockCommand) bool {
	return a.Input == b.Input && a.Scope == b.Scope
}

func readExactStaffUnlock(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, c StaffAccountUnlockCommand, lock string) (StaffAccountUnlockCommand, error) {
	out, err := scanStaffUnlock(q.QueryRow(ctx, `SELECT `+staffUnlockColumns+` FROM staff_account_unlock_commands WHERE id=$1 AND org_id=$2`+lock,
		c.Scope.CommandID, c.Scope.OrgID), c.Scope)
	if err == nil && !sameStaffUnlock(out, c) {
		return StaffAccountUnlockCommand{}, ErrIdempotencyConflict
	}
	return out, err
}

// FindStaffAccountUnlock returns the retained command with this id. A different
// request under the same id is ErrIdempotencyConflict.
func (s *Store) FindStaffAccountUnlock(ctx context.Context, c StaffAccountUnlockCommand) (StaffAccountUnlockCommand, error) {
	return readExactStaffUnlock(ctx, s.pool, c, "")
}

// ClaimStaffAccountUnlock moves the command to processing before any native
// write and returns its prior state ("" when new). A final command is returned
// unchanged; a fresh concurrent claim is ErrConflict, so two requests never
// both write. A processing claim older than the command budget is abandoned
// and may be reclaimed.
func (s *Store) ClaimStaffAccountUnlock(ctx context.Context, c StaffAccountUnlockCommand, event audit.Event) (StaffAccountUnlockCommand, string, error) {
	if err := staffUnlockShape(c, event, "claim"); err != nil {
		return StaffAccountUnlockCommand{}, "", err
	}
	var out StaffAccountUnlockCommand
	prior := ""
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockStaffIdentityScope(ctx, tx, StaffIdentityCommand{OrgID: c.Scope.OrgID, ProductKey: c.Scope.ProductKey, MachineSubject: c.Scope.MachineSubject,
			ProviderOrgID: c.Scope.ProviderOrgID, ProviderProjectID: c.Scope.ProviderProjectID}); err != nil {
			return err
		}
		existing, err := readExactStaffUnlock(ctx, tx, c, " FOR UPDATE")
		switch {
		case errors.Is(err, ErrNotFound):
			if out, err = insertStaffUnlock(ctx, tx, c, "processing"); err != nil {
				return err
			}
			return appendAudit(ctx, tx, event)
		case err != nil:
			return err
		case StaffAccountUnlockFinal(existing.State):
			out, prior = existing, existing.State
			return nil
		}
		// A stale command is never reclaimed for another native write.
		if existing.Stale {
			return ErrConflict
		}
		if err = reclaimStaffUnlock(ctx, tx, c); err != nil {
			return err
		}
		out, prior = existing, existing.State
		out.State = "processing"
		return appendAudit(ctx, tx, event)
	})
	if err != nil {
		return StaffAccountUnlockCommand{}, "", err
	}
	return out, prior, nil
}

// RecordStaffAccountUnlock decides a processing command. Its outcome is kept
// even if the caller disconnected, so it must be called with a detached context.
func (s *Store) RecordStaffAccountUnlock(ctx context.Context, c StaffAccountUnlockCommand, state, sequence string, event audit.Event) (StaffAccountUnlockCommand, error) {
	if err := staffUnlockShape(c, event, state); err != nil {
		return StaffAccountUnlockCommand{}, err
	}
	if !staffUnlockOutcome(state, sequence) {
		return StaffAccountUnlockCommand{}, ErrConflict
	}
	var out StaffAccountUnlockCommand
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE staff_account_unlock_commands SET state=$3,native_sequence=nullif($4,''),updated_at=clock_timestamp()
 WHERE id=$1 AND org_id=$2 AND state='processing'`, c.Scope.CommandID, c.Scope.OrgID, state, sequence)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if out, err = readExactStaffUnlock(ctx, tx, c, ""); err != nil {
			return err
		}
		return appendAudit(ctx, tx, event)
	})
	if err != nil {
		return StaffAccountUnlockCommand{}, err
	}
	return out, nil
}

func staffUnlockOutcome(state, sequence string) bool {
	n, err := strconv.ParseUint(sequence, 10, 64)
	return (state == "completed") == (err == nil && n > 0 && strconv.FormatUint(n, 10) == sequence) &&
		(state == "completed" || sequence == "") && (StaffAccountUnlockFinal(state) || state == "unavailable")
}

// insertStaffUnlock never carries native evidence: completed is never inserted.
func insertStaffUnlock(ctx context.Context, tx pgx.Tx, c StaffAccountUnlockCommand, state string) (StaffAccountUnlockCommand, error) {
	i := c.Input
	if _, err := tx.Exec(ctx, `INSERT INTO staff_account_unlock_commands(id,org_id,product_key,machine_subject,actor_subject,target_subject,provider_org_id,provider_project_id,staff_id,staff_version,reason,state)
 VALUES($1,$2,'helivanta',$3,$4,$5,$6,$7,$8,$9,$10,$11)`, c.Scope.CommandID, c.Scope.OrgID, c.Scope.MachineSubject, i.ActorSubject, i.Subject,
		c.Scope.ProviderOrgID, c.Scope.ProviderProjectID, i.StaffID, i.ExpectedStaffVersion, i.Reason, state); err != nil {
		return StaffAccountUnlockCommand{}, err
	}
	out := c
	out.State = state
	return out, nil
}

// reclaimStaffUnlock takes an unavailable or abandoned processing command; a
// fresh concurrent claim is ErrConflict.
func reclaimStaffUnlock(ctx context.Context, tx pgx.Tx, c StaffAccountUnlockCommand) error {
	tag, err := tx.Exec(ctx, `UPDATE staff_account_unlock_commands SET state='processing',updated_at=clock_timestamp()
 WHERE id=$1 AND org_id=$2 AND (state='unavailable' OR (state='processing' AND updated_at < clock_timestamp() - interval '1 minute'))`, c.Scope.CommandID, c.Scope.OrgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// DecideStaffAccountUnlock records an outcome known without sending a native
// unlock (not_locked, rejected, or completed confirmed by readback). A new
// command is inserted already final, so a processing row always means a native
// unlock may have been sent. completed is only accepted for a retained claim.
func (s *Store) DecideStaffAccountUnlock(ctx context.Context, c StaffAccountUnlockCommand, state, sequence string, event audit.Event) (StaffAccountUnlockCommand, error) {
	if err := staffUnlockShape(c, event, state); err != nil {
		return StaffAccountUnlockCommand{}, err
	}
	if !StaffAccountUnlockFinal(state) || !staffUnlockOutcome(state, sequence) {
		return StaffAccountUnlockCommand{}, ErrConflict
	}
	var out StaffAccountUnlockCommand
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockStaffIdentityScope(ctx, tx, StaffIdentityCommand{OrgID: c.Scope.OrgID, ProductKey: c.Scope.ProductKey, MachineSubject: c.Scope.MachineSubject,
			ProviderOrgID: c.Scope.ProviderOrgID, ProviderProjectID: c.Scope.ProviderProjectID}); err != nil {
			return err
		}
		existing, err := readExactStaffUnlock(ctx, tx, c, " FOR UPDATE")
		switch {
		case errors.Is(err, ErrNotFound):
			if state == "completed" {
				return ErrConflict
			}
			if out, err = insertStaffUnlock(ctx, tx, c, state); err != nil {
				return err
			}
			return appendAudit(ctx, tx, event)
		case err != nil:
			return err
		case StaffAccountUnlockFinal(existing.State):
			out = existing
			return nil
		case state == "completed" && !existing.NativeUnlockSent:
			// An active readback is this command's unlock only if one was sent.
			return ErrConflict
		}
		if err = reclaimStaffUnlock(ctx, tx, c); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE staff_account_unlock_commands SET state=$3,native_sequence=nullif($4,''),updated_at=clock_timestamp()
 WHERE id=$1 AND org_id=$2 AND state='processing'`, c.Scope.CommandID, c.Scope.OrgID, state, sequence); err != nil {
			return err
		}
		if out, err = readExactStaffUnlock(ctx, tx, c, ""); err != nil {
			return err
		}
		return appendAudit(ctx, tx, event)
	})
	if err != nil {
		return StaffAccountUnlockCommand{}, err
	}
	return out, nil
}

// MarkStaffAccountUnlockSent commits, before the native request, that this
// claimed command is about to send an unlock. It is set once and kept on resend.
func (s *Store) MarkStaffAccountUnlockSent(ctx context.Context, c StaffAccountUnlockCommand, event audit.Event) error {
	if err := staffUnlockShape(c, event, "sent"); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE staff_account_unlock_commands SET native_unlock_sent_at=coalesce(native_unlock_sent_at,clock_timestamp()),updated_at=clock_timestamp()
 WHERE id=$1 AND org_id=$2 AND state='processing'`, c.Scope.CommandID, c.Scope.OrgID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return appendAudit(ctx, tx, event)
	})
}

// ReadStaffAccountUnlock is the initiating actor's exact receipt read.
func (s *Store) ReadStaffAccountUnlock(ctx context.Context, scope StaffIdentityScope, event audit.Event) (StaffAccountUnlockCommand, error) {
	if scope.OrgID == uuid.Nil || scope.CommandID.Version() != 7 || scope.ProductKey != "helivanta" {
		return StaffAccountUnlockCommand{}, ErrNotFound
	}
	var out StaffAccountUnlockCommand
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = scanStaffUnlock(tx.QueryRow(ctx, `SELECT `+staffUnlockColumns+` FROM staff_account_unlock_commands
 WHERE id=$1 AND org_id=$2 AND machine_subject=$3 AND actor_subject=$4 AND provider_org_id=$5 AND provider_project_id=$6`,
			scope.CommandID, scope.OrgID, scope.MachineSubject, scope.ActorSubject, scope.ProviderOrgID, scope.ProviderProjectID), scope)
		if err != nil {
			return err
		}
		if err = staffUnlockShape(out, event, "read"); err != nil {
			return err
		}
		return appendAudit(ctx, tx, event)
	})
	if err != nil {
		return StaffAccountUnlockCommand{}, err
	}
	return out, nil
}
