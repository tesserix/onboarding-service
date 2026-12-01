package store

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// verifiedDiscovery reserves and verifies one discovery proof with a purpose.
func verifiedDiscovery(t *testing.T, s *Store, purpose, email string) (uuid.UUID, []byte, time.Time) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	id := uuid.Must(uuid.NewV7())
	browser := recoveryHash("discovery-browser-" + id.String())
	if err := s.ReserveDiscovery(t.Context(), id, browser, recoveryHash(uuid.NewString()), email, recoveryHash("code"), purpose, now); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyDiscovery(t.Context(), id, browser, recoveryHash("code"), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	return id, browser, now
}

func adoption(discovery uuid.UUID, discoveryBrowser []byte) PasswordRecoveryAdoption {
	return PasswordRecoveryAdoption{ID: uuid.Must(uuid.NewV7()), TenantID: uuid.New(), BrowserHash: recoveryHash("recovery-browser"), SourceHash: recoveryHash(uuid.NewString()), DiscoveryID: discovery, DiscoveryBrowserHash: discoveryBrowser}
}

func TestAdoptedRecoveryCopiesTheProofOnceAndNeverExtendsIt(t *testing.T) {
	s := newStore(t)
	discovery, browser, created := verifiedDiscovery(t, s, "password_recovery", "adopt@example.test")
	in := adoption(discovery, browser)
	now := created.Add(2 * time.Second)
	if err := s.AdoptPasswordRecovery(t.Context(), in, now); err != nil {
		t.Fatal(err)
	}
	// A retry of the same command is idempotent.
	if err := s.AdoptPasswordRecovery(t.Context(), in, now); err != nil {
		t.Fatal("same adoption retry refused", err)
	}
	proof, err := s.VerifiedPasswordRecovery(t.Context(), in.ID, in.BrowserHash, now)
	if err != nil || proof.TenantID != in.TenantID || proof.Email != "adopt@example.test" || !proof.VerifiedAt.Equal(created.Add(time.Second)) {
		t.Fatalf("adopted proof scope wrong: %+v %v", proof, err)
	}
	var createdAt, expires time.Time
	var origin, outcome string
	if err = s.pool.QueryRow(t.Context(), `SELECT created_at,expires_at,origin,delivery_outcome FROM password_recovery_challenges WHERE id=$1`, in.ID).Scan(&createdAt, &expires, &origin, &outcome); err != nil {
		t.Fatal(err)
	}
	if !createdAt.Equal(created) || !expires.Equal(created.Add(10*time.Minute)) || origin != "discovery" || outcome != "accepted" {
		t.Fatalf("lifetime or origin changed: %v %v %s %s", createdAt, expires, origin, outcome)
	}
	if _, err = s.VerifiedPasswordRecovery(t.Context(), in.ID, in.BrowserHash, created.Add(10*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatal("adoption extended the proof", err)
	}
	// The adopted proof cannot be verified again or used for a second account.
	if err = s.VerifyPasswordRecovery(t.Context(), in.ID, in.BrowserHash, recoveryHash("code"), now); !errors.Is(err, ErrNotFound) {
		t.Fatal("adopted proof re-armed", err)
	}
	second := adoption(discovery, browser)
	if err = s.AdoptPasswordRecovery(t.Context(), second, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("one proof adopted twice", err)
	}
	changed := in
	changed.TenantID = uuid.New()
	if err = s.AdoptPasswordRecovery(t.Context(), changed, now); !errors.Is(err, ErrConflict) {
		t.Fatal("same command rebound to another tenant", err)
	}
}

func TestAdoptionRefusesAccountsProofsForeignBrowsersAndStaleProofs(t *testing.T) {
	s := newStore(t)
	accounts, accountsBrowser, created := verifiedDiscovery(t, s, "accounts", "finder@example.test")
	if err := s.AdoptPasswordRecovery(t.Context(), adoption(accounts, accountsBrowser), created.Add(2*time.Second)); !errors.Is(err, ErrNotFound) {
		t.Fatal("a Find my accounts proof authorized a reset", err)
	}
	discovery, browser, created := verifiedDiscovery(t, s, "password_recovery", "stale@example.test")
	if err := s.AdoptPasswordRecovery(t.Context(), adoption(discovery, recoveryHash("foreign")), created.Add(2*time.Second)); !errors.Is(err, ErrNotFound) {
		t.Fatal("foreign browser adopted the proof", err)
	}
	if err := s.AdoptPasswordRecovery(t.Context(), adoption(discovery, browser), created.Add(10*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired proof adopted", err)
	}
	unverified := uuid.Must(uuid.NewV7())
	if err := s.ReserveDiscovery(t.Context(), unverified, browser, recoveryHash(uuid.NewString()), "stale@example.test", recoveryHash("code"), "password_recovery", created); err != nil {
		t.Fatal(err)
	}
	if err := s.AdoptPasswordRecovery(t.Context(), adoption(unverified, browser), created.Add(time.Second)); !errors.Is(err, ErrNotFound) {
		t.Fatal("unverified proof adopted", err)
	}
	var tombstones int
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM password_recovery_challenges WHERE origin='discovery'`).Scan(&tombstones); err != nil || tombstones != 0 {
		t.Fatal("refused adoption left a challenge", tombstones, err)
	}
}

func TestConcurrentAdoptionsOfOneProofAdmitOne(t *testing.T) {
	s := newStore(t)
	discovery, browser, created := verifiedDiscovery(t, s, "password_recovery", "race@example.test")
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			err := s.AdoptPasswordRecovery(t.Context(), adoption(discovery, browser), created.Add(2*time.Second))
			if err == nil {
				admitted.Add(1)
			} else if !errors.Is(err, ErrNotFound) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if admitted.Load() != 1 {
		t.Fatal("adoptions admitted:", admitted.Load())
	}
}

func TestAdoptionsDoNotSpendTheRecoveryMailBudget(t *testing.T) {
	s := newStore(t)
	for range 3 {
		discovery, browser, created := verifiedDiscovery(t, s, "password_recovery", "budget-adopt@example.test")
		if err := s.AdoptPasswordRecovery(t.Context(), adoption(discovery, browser), created.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	in := recoveryReservation()
	in.Email = "budget-adopt@example.test"
	in.BrowserHash = recoveryHash("fresh browser")
	if send, err := s.ReservePasswordRecovery(t.Context(), in); err != nil || !send {
		t.Fatal("adoptions spent the mail budget", send, err)
	}
}

func TestApplicationCannotRewriteAdoptionOrigin(t *testing.T) {
	s := newStore(t)
	discovery, browser, created := verifiedDiscovery(t, s, "password_recovery", "guard@example.test")
	in := adoption(discovery, browser)
	if err := s.AdoptPasswordRecovery(t.Context(), in, created.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`UPDATE password_recovery_challenges SET origin='mail',discovery_id=NULL WHERE id=$1`,
		`UPDATE password_recovery_challenges SET discovery_id=gen_random_uuid() WHERE id=$1`,
	} {
		err := pgx.BeginFunc(t.Context(), s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `SET LOCAL ROLE onboarding`); err != nil {
				return err
			}
			_, err := tx.Exec(t.Context(), query, in.ID)
			return err
		})
		if err == nil {
			t.Fatalf("application rewrote adoption: %s", query)
		}
	}
}
