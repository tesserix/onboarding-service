package onboarding

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/audit"
	"github.com/tesserix/onboarding-service/api/internal/authz"
	"github.com/tesserix/onboarding-service/api/internal/store"
	"github.com/tesserix/onboarding-service/api/internal/zitadel"
)

// StaffAccountUnlockSource is the native account owner. Helivanta IAM decides
// who may unlock whom (helivanta#855); this service owns the native write.
type StaffAccountUnlockSource interface {
	StaffAccountLockState(context.Context, string, string) (zitadel.StaffAccountState, error)
	UnlockStaffAccount(context.Context, string, string) (zitadel.StaffAccountState, error)
}

func WithStaffAccountUnlock(product string, source StaffAccountUnlockSource) Option {
	return func(s *Service) {
		if product == "helivanta" {
			s.staffUnlockSource = source
		}
	}
}

func (s *Service) staffUnlockScope(ctx context.Context, p authz.Principal, tenant, command uuid.UUID, actor string, action authz.Action) (store.StaffIdentityScope, error) {
	return s.helivantaStaffScope(ctx, p, tenant, command, actor, action, s.staffUnlockSource != nil, true)
}

// staffUnlockEvent never carries the reason, the target or any native detail.
func staffUnlockEvent(ctx context.Context, scope store.StaffIdentityScope, action string) audit.Event {
	return audit.Event{ActorType: audit.ActorProduct, ActorID: scope.MachineSubject, ProductKey: scope.ProductKey, OrgID: scope.OrgID.String(),
		Target: scope.CommandID.String(), Action: "staff.account.unlock." + action, Outcome: audit.OutcomeSuccess, RequestID: RequestIDFrom(ctx),
		Detail: encodeDetail(struct {
			ActorSubject string `json:"actor_subject"`
		}{scope.ActorSubject})}
}

func staffUnlockReceipt(c store.StaffAccountUnlockCommand) customercontract.StaffAccountUnlockReceipt {
	result := c.State
	if result == "processing" {
		result = "unavailable"
	}
	return customercontract.StaffAccountUnlockReceipt{CommandID: c.Scope.CommandID.String(), Result: result}
}

// UnlockStaffAccount performs and confirms one unlock synchronously. A final
// command is replayed from its record without touching Zitadel. Unavailable is
// the only retryable answer; a not-locked account is never written.
func (s *Service) UnlockStaffAccount(ctx context.Context, p authz.Principal, tenant, command uuid.UUID, in customercontract.StaffAccountUnlockInput) (_ customercontract.StaffAccountUnlockReceipt, resultErr error) {
	var empty customercontract.StaffAccountUnlockReceipt
	stage := "scope"
	defer func() {
		if s != nil && s.log != nil && errors.Is(resultErr, ErrUnavailable) {
			s.log.Warn("Staff account unlock unavailable", "stage", stage)
		}
	}()
	if in.Validate() != nil {
		return empty, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	scope, err := s.staffUnlockScope(ctx, p, tenant, command, in.ActorSubject, authz.ActionStaffAccountUnlock)
	if err != nil {
		return empty, err
	}
	c := store.StaffAccountUnlockCommand{Scope: scope, Input: in}
	stage = "replay"
	existing, err := s.store.FindStaffAccountUnlock(ctx, c)
	retained := err == nil
	if retained && store.StaffAccountUnlockFinal(existing.State) {
		return staffUnlockReceipt(existing), nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return empty, staffMFAStoreError(err)
	}
	stage = "native_read"
	account, err := s.staffUnlockSource.StaffAccountLockState(ctx, scope.ProviderOrgID, in.Subject)
	outcome, sequence := "", ""
	switch {
	case errors.Is(err, zitadel.ErrIdentityMissing):
		s.auditTarget(ctx, p, "staff.account.unlock.target", tenant.String(), command.String(), audit.OutcomeDenied, nil)
		return empty, ErrNotFound
	case errors.Is(err, zitadel.ErrRecoveryTargetIneligible):
		outcome = "rejected"
	case err != nil:
		return empty, ErrUnavailable
	case account.State == "locked" && retained && existing.Stale:
		// A command first claimed over 10 minutes ago never sends another unlock.
		outcome = "rejected"
	case account.State == "locked":
	case retained && existing.NativeUnlockSent && account.State == "active":
		// An earlier attempt sent the unlock and lost its acknowledgement;
		// this readback is the confirmation. Without the marker nothing was sent.
		outcome, sequence = "completed", account.Sequence
	default:
		outcome = "not_locked"
	}
	stage = "scope_recheck"
	current, err := s.staffUnlockScope(ctx, p, tenant, command, in.ActorSubject, authz.ActionStaffAccountUnlock)
	if err != nil {
		return empty, err
	}
	if current != scope {
		return empty, ErrUnavailable
	}
	if outcome != "" {
		// Known without a native write: recorded final in one transaction, never via processing.
		stage = "decide"
		decided, err := s.store.DecideStaffAccountUnlock(ctx, c, outcome, sequence, staffUnlockEvent(ctx, scope, outcome))
		if err != nil {
			return empty, staffUnlockClaimError(err)
		}
		return staffUnlockReceipt(decided), nil
	}
	stage = "claim"
	claimed, _, err := s.store.ClaimStaffAccountUnlock(ctx, c, staffUnlockEvent(ctx, scope, "claim"))
	if err != nil {
		return empty, staffUnlockClaimError(err)
	}
	if store.StaffAccountUnlockFinal(claimed.State) {
		return staffUnlockReceipt(claimed), nil
	}
	stage = "mark_sent"
	if err = s.store.MarkStaffAccountUnlockSent(ctx, claimed, staffUnlockEvent(ctx, scope, "sent")); err != nil {
		return empty, ErrUnavailable
	}
	stage = "unlock"
	proof, unlockErr := s.staffUnlockSource.UnlockStaffAccount(ctx, scope.ProviderOrgID, in.Subject)
	switch {
	case unlockErr == nil:
		outcome, sequence = "completed", proof.Sequence
	case errors.Is(unlockErr, zitadel.ErrStaffUnlockRefused):
		outcome = "rejected"
	default:
		outcome = "unavailable"
	}
	// The outcome must be retained even if the caller has gone.
	recordCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	recorded, err := s.store.RecordStaffAccountUnlock(recordCtx, claimed, outcome, sequence, staffUnlockEvent(recordCtx, scope, outcome))
	done()
	if err != nil {
		stage = "record"
		return empty, ErrUnavailable
	}
	if outcome == "unavailable" {
		return empty, ErrUnavailable
	}
	return staffUnlockReceipt(recorded), nil
}

func staffUnlockClaimError(err error) error {
	if errors.Is(err, store.ErrIdempotencyConflict) {
		return ErrConflict
	}
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotFound
	}
	// A concurrent claim is in flight: retry the same command later.
	return ErrUnavailable
}

// ReadStaffAccountUnlock returns the initiating actor's receipt for one command.
func (s *Service) ReadStaffAccountUnlock(ctx context.Context, p authz.Principal, tenant, command uuid.UUID, actor string) (customercontract.StaffAccountUnlockReceipt, error) {
	var empty customercontract.StaffAccountUnlockReceipt
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scope, err := s.staffUnlockScope(ctx, p, tenant, command, actor, authz.ActionStaffAccountUnlockRead)
	if err != nil {
		return empty, err
	}
	stored, err := s.store.ReadStaffAccountUnlock(ctx, scope, staffUnlockEvent(ctx, scope, "read"))
	if err != nil {
		return empty, staffMFAStoreError(err)
	}
	out := staffUnlockReceipt(stored)
	if out.Validate() != nil {
		return empty, ErrUnavailable
	}
	return out, nil
}

// ReadStaffAccountLockState reports whether the tenant's native account is
// locked now, keyed by the account rather than a command. It never writes
// Zitadel and discloses nothing beyond the subject and the flag.
func (s *Service) ReadStaffAccountLockState(ctx context.Context, p authz.Principal, tenant uuid.UUID, actor, subject string) (customercontract.StaffAccountLockState, error) {
	var empty customercontract.StaffAccountLockState
	if (customercontract.StaffAccountLockState{Subject: subject}).Validate() != nil {
		return empty, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scope, err := s.helivantaStaffScope(ctx, p, tenant, uuid.Nil, actor, authz.ActionStaffAccountLockRead, s.staffUnlockSource != nil, false)
	if err != nil {
		return empty, err
	}
	account, err := s.staffUnlockSource.StaffAccountLockState(ctx, scope.ProviderOrgID, subject)
	switch {
	case errors.Is(err, zitadel.ErrIdentityMissing):
		s.auditTarget(ctx, p, "staff.account.lock_state.read", tenant.String(), subject, audit.OutcomeDenied, nil)
		return empty, ErrNotFound
	// An owner or manager is still an account of this tenant; only the unlock refuses it.
	case errors.Is(err, zitadel.ErrRecoveryTargetIneligible):
	case err != nil:
		return empty, ErrUnavailable
	}
	// Disclosure is audited first and fails closed, like the other staff reads.
	event := audit.Event{ActorType: audit.ActorProduct, ActorID: scope.MachineSubject, ProductKey: scope.ProductKey, OrgID: tenant.String(),
		Target: subject, Action: "staff.account.lock_state.read", Outcome: audit.OutcomeSuccess, RequestID: RequestIDFrom(ctx),
		Detail: encodeDetail(struct {
			ActorSubject string `json:"actor_subject"`
		}{actor})}
	if s.store.AppendAudit(ctx, event) != nil {
		return empty, ErrUnavailable
	}
	return customercontract.StaffAccountLockState{Subject: subject, Locked: account.State == "locked"}, nil
}
