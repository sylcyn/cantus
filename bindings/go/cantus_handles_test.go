package cantus

import (
	"errors"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestCloseIsIdempotentAndSafeUnderConcurrency(t *testing.T) {
	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- mk.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("racing Close must free the handle exactly once, got %v", err)
		}
	}
	if err := mk.Close(); err != nil {
		t.Fatalf("Close after Close must be a no-op, got %v", err)
	}
}

func TestFinalizerReleasesAnUnclosedHandle(t *testing.T) {
	raw := func() uint64 {
		mk, err := GenerateMasterKey()
		if err != nil {
			t.Fatal(err)
		}
		return mk.handle
	}()

	// The owner is unreachable now; its finalizer must free the native handle. Probe with an
	// untracked alias so the probe itself neither keeps the owner alive nor frees anything (a
	// key derived by a probe that ran before the finalizer is reclaimed by its own finalizer).
	probe := &MasterKey{handle: raw}
	deadline := time.Now().Add(10 * time.Second)
	for {
		runtime.GC()
		_, err := probe.DeriveAppKey(DefaultID, DefaultID, "finalizer-probe")
		var ce *Error
		if errors.As(err, &ce) && ce.Status == StatusInvalidHandle {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("handle was not released by the finalizer (last err=%v)", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSealedClefRequiresPassphrase(t *testing.T) {
	db := filepath.Join(t.TempDir(), "clef.db")
	first, err := OpenClefSqliteSealed(db, "correct horse battery", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := OpenClefSqliteSealed(db, "correct horse battery", false)
	if err != nil {
		t.Fatalf("reopen with the same passphrase failed: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenClefSqliteSealed(db, "wrong passphrase", false); err == nil {
		t.Fatal("a wrong passphrase must not open the sealed key file")
	}
	var ce *Error
	if _, err := OpenClefSqliteSealed(db, "", false); !errors.As(err, &ce) || ce.Status != StatusInvalidArgument {
		t.Fatalf("expected StatusInvalidArgument for an empty passphrase, got %v", err)
	}
}

func TestLoginPasswordWithTotpNilMatchesLoginPassword(t *testing.T) {
	clef, err := NewClefMemory(false)
	if err != nil {
		t.Fatal(err)
	}
	defer clef.Close()
	const t0 = uint64(1_766_000_000_000)
	uid, regMk, _, err := clef.RegisterUser(DefaultID, DefaultID, "go_totp_alice", "Strong!Pass99#GoTotp", t0)
	if err != nil {
		t.Fatal(err)
	}
	defer regMk.Close()
	tok, mk, err := clef.LoginPasswordWithTotp(DefaultID, "go_totp_alice", "Strong!Pass99#GoTotp", t0+50, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()
	if got, err := clef.VerifyToken(tok, t0+80); err != nil || got != uid {
		t.Fatalf("token verify failed: %v", err)
	}
}
