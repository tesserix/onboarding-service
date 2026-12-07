package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/audit"
	"time"
)

// CustomerSignup is an immutable submitted command and its mutable delivery state.
type CustomerSignup struct {
	ID                    uuid.UUID
	TenantID              uuid.UUID
	ResourceID            uuid.UUID
	OwnerSubject          string
	ExistingOwnerSubject  string
	ExistingOwnerAuthTime *time.Time
	EmailAcceptedAt       *time.Time
	EmailProviderID       string
	ReceiptHash           []byte
	ReceiptExpiresAt      time.Time
	ReceiptVerified       bool
	PasswordConfigured    bool
	ReceiptActive         bool
	LeaseID               *uuid.UUID
	IntentHash            []byte
	OwnerEmailHash        []byte
	Input                 customercontract.Signup
	State                 string
	Attempts              int
	RetryAt               time.Time
	LeaseUntil            *time.Time
	ErrorCode             string
}

// ReserveCustomerSignup persists intent and its audit before remote provisioning.
func (s *Store) ReserveCustomerSignup(ctx context.Context, in CustomerSignup, event audit.Event) (CustomerSignup, error) {
	var result CustomerSignup
	if in.ExistingOwnerSubject != "" || in.ExistingOwnerAuthTime != nil || in.ID == uuid.Nil || in.TenantID == uuid.Nil || in.ResourceID.Version() != 7 || in.OwnerSubject != "owner-"+in.TenantID.String() || len(in.ReceiptHash) != 32 || len(in.IntentHash) != 32 || len(in.OwnerEmailHash) != 32 || in.Input.Validate(in.ID) != nil {
		return result, ErrConflict
	}
	raw, err := json.Marshal(in.Input)
	if err != nil {
		return result, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "customer-signup:"+in.ID.String()); err != nil {
			return err
		}
		prior, err := scanCustomerSignup(tx.QueryRow(ctx, `SELECT `+customerSignupColumns+` FROM customer_signups WHERE id=$1 FOR UPDATE`, in.ID))
		if err == nil {
			if !prior.ReceiptActive || subtle.ConstantTimeCompare(prior.ReceiptHash, in.ReceiptHash) != 1 {
				return ErrNotFound
			}
			if subtle.ConstantTimeCompare(prior.IntentHash, in.IntentHash) != 1 || prior.TenantID != in.TenantID || prior.OwnerSubject != in.OwnerSubject {
				return ErrConflict
			}
			result = prior
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('customer-intake:helivanta',0))`); err != nil {
			return err
		}
		var recent int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT id FROM customer_signups WHERE created_at >= now()-interval '1 hour' LIMIT 20) recent`).Scan(&recent); err != nil {
			return err
		}
		if recent >= 20 {
			return ErrConflict
		}
		product, err := scanProduct(tx.QueryRow(ctx, `SELECT `+productColumns+` FROM products WHERE key='helivanta' FOR SHARE`))
		if err != nil {
			return err
		}
		if product.State != "active" || product.Identity != IdentityZitadel {
			return ErrConflict
		}
		state := "recorded"
		result, err = scanCustomerSignup(tx.QueryRow(ctx, `INSERT INTO customer_signups(id,product_key,tenant_id,resource_id,owner_subject,receipt_hash,intent_hash,owner_email_hash,input,state,retry_at) VALUES($1,'helivanta',$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+customerSignupColumns, in.ID, in.TenantID, in.ResourceID, in.OwnerSubject, in.ReceiptHash, in.IntentHash, in.OwnerEmailHash, raw, state, in.RetryAt))
		if err != nil {
			return err
		}
		event.ProductKey = "helivanta"
		event.OrgID = in.TenantID.String()
		event.RequestID = in.ID.String()
		event.Action = "customer.signup.requested"
		event.Detail = "{}"
		return appendAudit(ctx, tx, event)
	})
	return result, err
}

const customerSignupColumns = `id,tenant_id,resource_id,owner_subject,receipt_hash,intent_hash,owner_email_hash,input,state,attempts,retry_at,lease_until,error_code,receipt_expires_at,receipt_verified,receipt_expires_at>now(),lease_id,primary_credential_configured,existing_owner_subject,existing_owner_auth_time,email_accepted_at,email_provider_id`

func scanCustomerSignup(row pgx.Row) (CustomerSignup, error) {
	var result CustomerSignup
	var raw []byte
	err := row.Scan(&result.ID, &result.TenantID, &result.ResourceID, &result.OwnerSubject, &result.ReceiptHash, &result.IntentHash, &result.OwnerEmailHash, &raw, &result.State, &result.Attempts, &result.RetryAt, &result.LeaseUntil, &result.ErrorCode, &result.ReceiptExpiresAt, &result.ReceiptVerified, &result.ReceiptActive, &result.LeaseID, &result.PasswordConfigured, &result.ExistingOwnerSubject, &result.ExistingOwnerAuthTime, &result.EmailAcceptedAt, &result.EmailProviderID)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(raw, &result.Input); err != nil {
		return CustomerSignup{}, err
	}
	return result, nil
}

// CustomerSignup resolves only the caller's opaque receipt.
func (s *Store) CustomerSignup(ctx context.Context, id uuid.UUID, receiptHash []byte) (CustomerSignup, error) {
	if len(receiptHash) != 32 {
		return CustomerSignup{}, ErrNotFound
	}
	row, err := scanCustomerSignup(s.pool.QueryRow(ctx, `SELECT `+customerSignupColumns+` FROM customer_signups WHERE id=$1`, id))
	if err != nil {
		return CustomerSignup{}, err
	}
	if !row.ReceiptActive || subtle.ConstantTimeCompare(row.ReceiptHash, receiptHash) != 1 {
		return CustomerSignup{}, ErrNotFound
	}
	return row, nil
}

// CustomerSignupByTenant is for the authenticated provisioning callback only.
func (s *Store) CustomerSignupByTenant(ctx context.Context, tenant uuid.UUID) (CustomerSignup, error) {
	return scanCustomerSignup(s.pool.QueryRow(ctx, `SELECT `+customerSignupColumns+` FROM customer_signups WHERE tenant_id=$1`, tenant))
}

// CustomerSignupBySubject resolves the expected native subject before native proof checking.
func (s *Store) CustomerSignupBySubject(ctx context.Context, subject string) (CustomerSignup, error) {
	return scanCustomerSignup(s.pool.QueryRow(ctx, `SELECT `+customerSignupColumns+` FROM customer_signups WHERE owner_subject=$1`, subject))
}

// LeaseCustomerSignups claims a bounded batch without holding locks across native calls.
func (s *Store) LeaseCustomerSignups(ctx context.Context, limit int, now time.Time) ([]CustomerSignup, error) {
	if limit < 1 || limit > 25 {
		return nil, ErrConflict
	}
	rows, err := s.pool.Query(ctx, `WITH due AS (
        SELECT id FROM customer_signups
        WHERE (state IN ('recorded','identity_requested') OR (state='existing_account' AND existing_owner_subject='' AND receipt_expires_at>$1)) AND retry_at <= $1
          AND (lease_until IS NULL OR lease_until <= $1)
        ORDER BY retry_at,id LIMIT $2 FOR UPDATE SKIP LOCKED
    ) UPDATE customer_signups SET lease_until=$1+interval '1 minute',
        lease_id=gen_random_uuid(),updated_at=now()
      WHERE id IN (SELECT id FROM due) RETURNING `+customerSignupColumns, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (CustomerSignup, error) {
		return scanCustomerSignup(row)
	})
}

// FinishCustomerSignup fences delivery results to the current lease and intent state.
func (s *Store) FinishCustomerSignup(ctx context.Context, row CustomerSignup, state, errorCode string, retryAt time.Time) error {
	if row.LeaseID == nil || (row.State != "recorded" && row.State != "identity_requested" && row.State != "existing_account") {
		return ErrConflict
	}
	switch state {
	case "recorded":
		if row.State != "recorded" {
			return ErrConflict
		}
	case "existing_account":
		if row.State != "recorded" && row.State != "existing_account" {
			return ErrConflict
		}
	case "identity_requested", "needs_support":
	case "ready":
		if row.State != "identity_requested" {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	attempts := row.Attempts
	if errorCode != "" {
		if errorCode != "identity_unavailable" && errorCode != "provisioning_unavailable" && errorCode != "email_unavailable" {
			return ErrConflict
		}
		attempts++
		if attempts >= 20 {
			attempts, state = 20, "needs_support"
		}
	}
	result, err := s.pool.Exec(ctx, `UPDATE customer_signups SET state=$4,error_code=$5,
        retry_at=CASE WHEN receipt_verified IS DISTINCT FROM $8 OR primary_credential_configured IS DISTINCT FROM $9
          THEN LEAST($6::timestamptz,clock_timestamp()) ELSE $6 END,
        attempts=$7,lease_until=NULL,lease_id=NULL,updated_at=now()
        WHERE id=$1 AND lease_id=$2 AND state=$3`,
		row.ID, row.LeaseID, row.State, state, errorCode, retryAt, attempts, row.ReceiptVerified, row.PasswordConfigured)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// ConsumeSignupProof reserves a native proof attempt before contacting identity.
func (s *Store) ConsumeSignupProof(ctx context.Context, id uuid.UUID, now time.Time) error {
	return s.consumeSignupProof(ctx, id, now, false)
}

// ConsumeSignupSignin reserves the same bounded proof budget for existing-account authentication.
func (s *Store) ConsumeSignupSignin(ctx context.Context, id uuid.UUID, now time.Time) error {
	return s.consumeSignupProof(ctx, id, now, true)
}

func (s *Store) consumeSignupProof(ctx context.Context, id uuid.UUID, now time.Time, existing bool) error {
	result, err := s.pool.Exec(ctx, `UPDATE customer_signups SET
      proof_attempts=CASE WHEN proof_attempts=0 OR proof_window_at IS NULL OR proof_window_at <= $2::timestamptz-interval '15 minutes' THEN 1 ELSE proof_attempts+1 END,
      proof_window_at=CASE WHEN proof_attempts=0 OR proof_window_at IS NULL OR proof_window_at <= $2::timestamptz-interval '15 minutes' THEN $2 ELSE proof_window_at END,
      updated_at=now()
      WHERE id=$1 AND state<>'needs_support' AND (state<>'existing_account' OR $3)
        AND (proof_attempts=0 OR proof_window_at IS NULL OR proof_window_at <= $2::timestamptz-interval '15 minutes' OR proof_attempts<5)`, id, now, existing)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 1 {
		return nil
	}
	_, err = s.customerSignupByID(ctx, id)
	if err != nil {
		return err
	}
	return ErrConflict
}

func (s *Store) customerSignupByID(ctx context.Context, id uuid.UUID) (CustomerSignup, error) {
	return scanCustomerSignup(s.pool.QueryRow(ctx, `SELECT `+customerSignupColumns+` FROM customer_signups WHERE id=$1`, id))
}

// MarkSignupPasswordConfigured records a native password set before the email
// proof completed (one-shot signup, helivanta#1763), so the receipt never asks
// for a password link the account does not need.
func (s *Store) MarkSignupPasswordConfigured(ctx context.Context, id uuid.UUID) error {
	result, err := s.pool.Exec(ctx, `UPDATE customer_signups SET primary_credential_configured=true,
   retry_at=CASE WHEN NOT primary_credential_configured THEN LEAST(retry_at,clock_timestamp()) ELSE retry_at END, updated_at=now()
   WHERE id=$1 AND state NOT IN ('existing_account','needs_support')`, id)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

// RotateSignupReceipt binds a fresh capability only after native proof succeeds.
func (s *Store) RotateSignupReceipt(ctx context.Context, id uuid.UUID, hash []byte, passwordConfigured bool) error {
	if len(hash) != 32 {
		return ErrConflict
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		row, err := scanCustomerSignup(tx.QueryRow(ctx, `UPDATE customer_signups SET receipt_hash=$2,
   retry_at=CASE WHEN NOT receipt_verified OR ($3 AND NOT primary_credential_configured) THEN LEAST(retry_at,clock_timestamp()) ELSE retry_at END,
   receipt_verified=true,primary_credential_configured=primary_credential_configured OR $3,receipt_expires_at=now()+interval '7 days',updated_at=now()
   WHERE id=$1 AND state NOT IN ('existing_account','needs_support') RETURNING `+customerSignupColumns, id, hash, passwordConfigured))
		if err != nil {
			return err
		}
		return appendAudit(ctx, tx, audit.Event{ActorType: audit.ActorSystem, ActorID: row.OwnerSubject,
			ProductKey: "helivanta", OrgID: row.TenantID.String(), Action: "customer.signup.proven",
			Outcome: audit.OutcomeSuccess, RequestID: row.ID.String(), Detail: "{}"})
	})
}

const signupMailBudgetQuery = `SELECT count(*),
          count(*) FILTER (WHERE occurred_at > $2::timestamptz-interval '1 hour'),
          count(*) FILTER (WHERE org_id=$3)
         FROM (
          SELECT a.org_id,a.occurred_at FROM audit_events a
          JOIN customer_signups s ON s.tenant_id=a.org_id
          WHERE s.owner_email_hash=$1 AND a.product_key='helivanta'
           AND a.action='customer.signup.mail_reserved'
           AND a.occurred_at > $2::timestamptz-interval '24 hours'
          ORDER BY a.occurred_at DESC LIMIT 30
         ) deliveries`

// ConsumeSignupMail reserves per-workspace and cross-tenant recipient delivery budgets.
func (s *Store) ConsumeSignupMail(ctx context.Context, id uuid.UUID, now time.Time) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		row, err := scanCustomerSignup(tx.QueryRow(ctx, `SELECT `+customerSignupColumns+` FROM customer_signups WHERE id=$1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if row.State == "existing_account" || row.State == "needs_support" {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('customer-mail:' || encode($1::bytea,'hex'),0))`, row.OwnerEmailHash); err != nil {
			return err
		}
		var daily, hourly, workspaceDaily int
		if err = tx.QueryRow(ctx, signupMailBudgetQuery, row.OwnerEmailHash, now, row.TenantID).Scan(&daily, &hourly, &workspaceDaily); err != nil {
			return err
		}
		if daily >= 30 || hourly >= 10 || workspaceDaily >= 10 {
			return ErrConflict
		}
		result, err := tx.Exec(ctx, `UPDATE customer_signups SET
   mail_attempts=CASE WHEN mail_attempts=0 OR mail_window_at <= $2::timestamptz-interval '1 hour' THEN 1 ELSE mail_attempts+1 END,
   mail_window_at=CASE WHEN mail_attempts=0 OR mail_window_at <= $2::timestamptz-interval '1 hour' THEN $2 ELSE mail_window_at END,
   updated_at=now()
   WHERE id=$1 AND (mail_attempts=0 OR mail_window_at <= $2::timestamptz-interval '1 hour' OR mail_attempts<3)`, id, now)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return ErrConflict
		}
		return appendAudit(ctx, tx, audit.Event{OccurredAt: now, ActorType: audit.ActorSystem, ActorID: row.OwnerSubject, ProductKey: "helivanta", OrgID: row.TenantID.String(), Action: "customer.signup.mail_reserved", Outcome: audit.OutcomeSuccess, RequestID: row.ID.String(), Detail: "{}"})
	})
}
