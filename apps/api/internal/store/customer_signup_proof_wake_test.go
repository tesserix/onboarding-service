package store

import (
	"errors"
	"testing"
	"time"

	"github.com/tesserix/onboarding-service/api/internal/audit"
)

func TestNewNativeSignupProofWakesPendingProvisioning(t *testing.T) {
	for _, progress := range []string{"email proof", "password proof", "password configured"} {
		t.Run(progress, func(t *testing.T) {
			s := newStore(t)
			seedProduct(t, s, "helivanta")
			in := signupCommand(t)
			if _, err := s.ReserveCustomerSignup(t.Context(), in, audit.Event{ActorType: audit.ActorSystem, ActorID: "signup-test", Outcome: audit.OutcomeSuccess}); err != nil {
				t.Fatal(err)
			}
			var now time.Time
			if err := s.pool.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			leased, err := s.LeaseCustomerSignups(t.Context(), 1, now)
			if err != nil || len(leased) != 1 {
				t.Fatal("initial signup was not leased", err, len(leased))
			}
			if err = s.FinishCustomerSignup(t.Context(), leased[0], "identity_requested", "", now.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if progress == "password configured" {
				err = s.MarkSignupPasswordConfigured(t.Context(), in.ID)
			} else {
				err = s.RotateSignupReceipt(t.Context(), in.ID, digest("fresh native proof"), progress == "password proof")
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = s.pool.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			ready, err := s.LeaseCustomerSignups(t.Context(), 1, now)
			if err != nil || len(ready) != 1 {
				t.Fatal("verified native progress stayed behind the earlier provisioning delay", err, len(ready))
			}
			if progress != "password configured" && !ready[0].ReceiptVerified {
				t.Fatal("email proof was not retained")
			}
			if progress != "email proof" && !ready[0].PasswordConfigured {
				t.Fatal("native password progress was not retained")
			}
		})
	}
}

func TestInFlightSignupDeliveryCannotPostponeNewNativeProof(t *testing.T) {
	s := newStore(t)
	seedProduct(t, s, "helivanta")
	in := signupCommand(t)
	if _, err := s.ReserveCustomerSignup(t.Context(), in, audit.Event{ActorType: audit.ActorSystem, ActorID: "signup-test", Outcome: audit.OutcomeSuccess}); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err := s.pool.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	leased, err := s.LeaseCustomerSignups(t.Context(), 1, now)
	if err != nil || len(leased) != 1 {
		t.Fatal("initial signup was not leased", err, len(leased))
	}
	if err = s.RotateSignupReceipt(t.Context(), in.ID, digest("proof during delivery"), true); err != nil {
		t.Fatal(err)
	}
	if err = s.pool.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	busy, err := s.LeaseCustomerSignups(t.Context(), 1, now)
	if err != nil || len(busy) != 0 {
		t.Fatal("proof stole the active delivery lease", err, len(busy))
	}
	if err = s.FinishCustomerSignup(t.Context(), leased[0], "identity_requested", "", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.pool.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	ready, err := s.LeaseCustomerSignups(t.Context(), 1, now)
	if err != nil || len(ready) != 1 {
		t.Fatal("older delivery postponed proof progress", err, len(ready))
	}
	if !ready[0].ReceiptVerified || !ready[0].PasswordConfigured {
		t.Fatal("older delivery lost native proof")
	}
	if err = s.FinishCustomerSignup(t.Context(), leased[0], "needs_support", "", now); !errors.Is(err, ErrConflict) {
		t.Fatal("old lease survived reassignment", err)
	}
}

func TestUnchangedNativeProofDoesNotBypassProvisioningBackoff(t *testing.T) {
	s := newStore(t)
	seedProduct(t, s, "helivanta")
	in := signupCommand(t)
	if _, err := s.ReserveCustomerSignup(t.Context(), in, audit.Event{ActorType: audit.ActorSystem, ActorID: "signup-test", Outcome: audit.OutcomeSuccess}); err != nil {
		t.Fatal(err)
	}
	if err := s.RotateSignupReceipt(t.Context(), in.ID, digest("original proof"), true); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err := s.pool.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	leased, err := s.LeaseCustomerSignups(t.Context(), 1, now)
	if err != nil || len(leased) != 1 {
		t.Fatal("proven signup was not leased", err, len(leased))
	}
	if err = s.FinishCustomerSignup(t.Context(), leased[0], "identity_requested", "identity_unavailable", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.RotateSignupReceipt(t.Context(), in.ID, digest("same proven state"), true); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkSignupPasswordConfigured(t.Context(), in.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.pool.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	ready, err := s.LeaseCustomerSignups(t.Context(), 1, now)
	if err != nil || len(ready) != 0 {
		t.Fatal("unchanged proof bypassed provisioning backoff", err, len(ready))
	}
}
