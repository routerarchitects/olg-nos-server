package pki2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestOpCertAndKey(t *testing.T, f *lifecycleFixture, notBefore, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	opKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	opCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        f.serial,
		NotBefore: notBefore,
		NotAfter:  notAfter,
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: opKey,
		Parent:    f.intCA,
	})
	opKeyDER, _ := x509.MarshalPKCS8PrivateKey(opKey)
	return opCert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKeyDER})
}

func installGenCert(t *testing.T, f *lifecycleFixture, notBefore, notAfter time.Time) string {
	t.Helper()
	opCert, opKeyPEM := newTestOpCertAndKey(t, f, notBefore, notAfter)
	if _, _, _, err := installOperationalCredentials(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, opKeyPEM); err != nil {
		t.Fatalf("installOperationalCredentials: %v", err)
	}
	return currentGenerationName(f.deviceDir)
}

func TestCheckOperationalExpiryThresholds(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	// 5-year certificate (production threshold is absolute 1 year = 365 days; QA is 3 days).
	installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(5*365*24*time.Hour))

	// 400 days remaining -> renewal NOT needed in production (> 1 year).
	farCheckAt := f.now.Add((5*365 - 400) * 24 * time.Hour)
	farProdRes, err := CheckOperationalExpiry(f.deviceDir, EnvProduction, farCheckAt)
	if err != nil {
		t.Fatalf("CheckOperationalExpiry prod far: %v", err)
	}
	if farProdRes.NeedsRenewal || farProdRes.Threshold != DefaultProdRenewWindow {
		t.Fatalf("expected production renewal NOT needed at 400d remaining with 365d threshold, got %+v", farProdRes)
	}

	// 364 days remaining -> renewal needed in production (<= 1 year), NOT in QA (3d).
	checkAt := f.now.Add((5*365 - 364) * 24 * time.Hour)
	prodRes, err := CheckOperationalExpiry(f.deviceDir, EnvProduction, checkAt)
	if err != nil {
		t.Fatalf("CheckOperationalExpiry prod: %v", err)
	}
	if !prodRes.NeedsRenewal {
		t.Fatalf("expected production renewal needed at 364d remaining, got %+v", prodRes)
	}
	qaRes, err := CheckOperationalExpiry(f.deviceDir, EnvQA, checkAt)
	if err != nil {
		t.Fatalf("CheckOperationalExpiry qa: %v", err)
	}
	if qaRes.NeedsRenewal {
		t.Fatalf("expected QA renewal NOT needed at 364d remaining (3d threshold), got %+v", qaRes)
	}

	// 2 days remaining -> renewal needed in QA (<= 3d).
	qaDueAt := f.now.Add((5*365 - 2) * 24 * time.Hour)
	qaDueRes, err := CheckOperationalExpiry(f.deviceDir, EnvQA, qaDueAt)
	if err != nil {
		t.Fatalf("CheckOperationalExpiry qa due: %v", err)
	}
	if !qaDueRes.NeedsRenewal {
		t.Fatalf("expected QA renewal needed at 2d remaining, got %+v", qaDueRes)
	}
}

func TestRotateOperationalCredentialsCommitRollbackAndTransientOutage(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	// 1. Both Probe 1 and Probe 2 succeed -> COMMITTED on gen2.
	var gen2 string
	j1, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			gen2 = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err != nil || j1.State != JournalStateCommitted || currentGenerationName(f.deviceDir) != gen2 {
		t.Fatalf("expected COMMITTED on %s, got state=%v cur=%s err=%v", gen2, j1, currentGenerationName(f.deviceDir), err)
	}
	if _, statErr := os.Stat(filepath.Join(f.deviceDir, "generations", gen1)); !os.IsNotExist(statErr) {
		t.Fatalf("expected superseded generation %s to be pruned after COMMITTED on %s (err=%v)", gen1, gen2, statErr)
	}

	// 2. Transient WAN outage during Probe 1 -> keeps FILES_INSTALLED on gen3, does NOT roll back.
	var gen3 string
	j2, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			gen3 = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral: func(context.Context, string) error {
			return ErrTransientProbeOutage
		},
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if !errors.Is(err, ErrTransientProbeOutage) || j2.State != JournalStateFilesInstalled || currentGenerationName(f.deviceDir) != gen3 {
		t.Fatalf("expected FILES_INSTALLED preserved on transient outage, got state=%v cur=%s err=%v", j2, currentGenerationName(f.deviceDir), err)
	}

	// 3. Handshake rejection during Probe 1 -> rolls back to previous generation (gen3), marks ROLLBACK_COMPLETED,
	// and requests lifecycle reconciliation so ucentral-client moves back onto gen3.
	reconcileCalls := 0
	j3, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral: func(context.Context, string) error {
			return errors.New("mTLS handshake rejected: certificate revoked")
		},
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
		RequestLifecycle:    func(context.Context) error { reconcileCalls++; return nil },
	})
	if err == nil || j3.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen3 {
		t.Fatalf("expected ROLLBACK_COMPLETED back to %s, got state=%v cur=%s err=%v", gen3, j3, currentGenerationName(f.deviceDir), err)
	}
	if reconcileCalls != 1 {
		t.Fatalf("expected 1 lifecycle reconcile request after successful rollback, got %d", reconcileCalls)
	}

	// 4. Cold-boot crash recovery: interrupted FILES_INSTALLED rolls back to gen2 (gen1 was pruned after step 1 COMMITTED).
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         gen3,
		PreviousGeneration: gen2,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:          f.now.Format(time.RFC3339),
	})
	recov, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now)
	if err != nil || recov.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen2 {
		t.Fatalf("expected crash recovery rollback to %s, got state=%v cur=%s err=%v", gen2, recov, currentGenerationName(f.deviceDir), err)
	}
}

func TestInstallOperationalCredentialsPersistsPreparedBeforeActivation(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	// Prepare a second valid operational cert to stage.
	opCert, opKeyPEM := newTestOpCertAndKey(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))

	// 1. Hook failure must abort activation so `current` stays on gen1.
	if _, _, _, err := installOperationalCredentialsWithHook(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, opKeyPEM, func(newGen string) error {
		if currentGenerationName(f.deviceDir) != gen1 {
			t.Fatalf("expected current to remain %s inside beforeActivate hook, got %s", gen1, currentGenerationName(f.deviceDir))
		}
		if newGen == "" || newGen == gen1 {
			t.Fatalf("expected distinct staged generation name, got %q", newGen)
		}
		return errors.New("simulated journal fsync failure")
	}); err == nil {
		t.Fatal("expected error when beforeActivate hook fails")
	}
	if got := currentGenerationName(f.deviceDir); got != gen1 {
		t.Fatalf("expected current to stay on %s after hook failure, got %s", gen1, got)
	}

	// 2. When hook persists PREPARED journal and succeeds, journal exists before activation
	// and `current` switches to the new generation.
	var stagedGen string
	if _, _, _, err := installOperationalCredentialsWithHook(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, opKeyPEM, func(newGen string) error {
		stagedGen = newGen
		if currentGenerationName(f.deviceDir) != gen1 {
			t.Fatalf("expected current to still be %s before activation, got %s", gen1, currentGenerationName(f.deviceDir))
		}
		return saveRotationJournal(journalPath, RotationJournal{
			State:              JournalStatePrepared,
			Generation:         newGen,
			PreviousGeneration: gen1,
			Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
			UpdatedAt:          f.now.Format(time.RFC3339),
		})
	}); err != nil {
		t.Fatalf("installOperationalCredentialsWithHook failed: %v", err)
	}
	if got := currentGenerationName(f.deviceDir); got != stagedGen {
		t.Fatalf("expected current to switch to %s after PREPARED persisted, got %s", stagedGen, got)
	}
	// Simulated crash after activation while journal is still PREPARED -> rolls back to gen1.
	recov, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now)
	if err != nil || recov.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("expected rollback to %s from PREPARED journal, got state=%v cur=%s err=%v", gen1, recov, currentGenerationName(f.deviceDir), err)
	}
}

func TestRotateOperationalCredentialsRollbackFailurePreservesRecoverableState(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	// Remove previous generation directory inside ReenrollFn so rollback MUST fail.
	reconcileCalls := 0
	j, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			_ = os.RemoveAll(filepath.Join(f.deviceDir, "generations", gen1))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral: func(context.Context, string) error {
			return errors.New("mTLS handshake rejected")
		},
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
		RequestLifecycle:    func(context.Context) error { reconcileCalls++; return nil },
	})
	if err == nil {
		t.Fatal("expected error when both probe and rollback fail")
	}
	if !strings.Contains(err.Error(), "mTLS handshake rejected") {
		t.Fatalf("expected probe error to be preserved, got %v", err)
	}
	if j.State != JournalStateFilesInstalled {
		t.Fatalf("expected recoverable FILES_INSTALLED state when rollback fails, got %q", j.State)
	}
	if reconcileCalls != 0 {
		t.Fatalf("expected 0 lifecycle reconcile requests when rollback failed, got %d", reconcileCalls)
	}
	raw, readErr := os.ReadFile(journalPath)
	if readErr != nil {
		t.Fatalf("read persisted journal: %v", readErr)
	}
	var diskJournal RotationJournal
	if uErr := json.Unmarshal(raw, &diskJournal); uErr != nil {
		t.Fatalf("unmarshal persisted journal: %v", uErr)
	}
	if diskJournal.State != JournalStateFilesInstalled || !strings.Contains(diskJournal.LastError, "rollback failed") {
		t.Fatalf("expected persisted journal to stay FILES_INSTALLED with rollback error, got %+v", diskJournal)
	}
}

func TestRotateOperationalCredentialsMissingProbesRejectsBeforeActivation(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	reenrollCalls := 0
	j, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:     f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
		Now:            func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			reenrollCalls++
			_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
	})
	if err == nil {
		t.Fatal("expected error when mandatory consumer probes are missing")
	}
	if !strings.Contains(err.Error(), "ProbeUCentral") || !strings.Contains(err.Error(), "ProbeGuestReadiness") {
		t.Fatalf("expected missing probe names in error, got %v", err)
	}
	if j != nil || reenrollCalls != 0 {
		t.Fatalf("expected rotation aborted before ReenrollFn; journal=%v reenrollCalls=%d", j, reenrollCalls)
	}
	if got := currentGenerationName(f.deviceDir); got != gen1 {
		t.Fatalf("expected current symlink unchanged on %s, got %s", gen1, got)
	}
	if _, statErr := os.Stat(journalPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected no rotation journal written when probes are missing, statErr=%v", statErr)
	}
}

func TestRecoverPendingRotationStrictAndIdempotent(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	gen2 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	// 1. Empty PreviousGeneration must fail and must NOT mark ROLLBACK_COMPLETED.
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:        JournalStatePrepared,
		Generation:   gen2,
		Participants: []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:    f.now.Format(time.RFC3339),
	})
	if j, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now); err == nil || j.State == JournalStateRollbackCompleted {
		t.Fatalf("expected error and non-ROLLBACK_COMPLETED for empty previous_generation, got j=%+v err=%v", j, err)
	}

	// 2. Valid interrupted PREPARED rolls back to gen1 and second boot is idempotent.
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStatePrepared,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:          f.now.Format(time.RFC3339),
	})
	rec1, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now)
	if err != nil || rec1.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("first recovery failed: rec=%+v cur=%s err=%v", rec1, currentGenerationName(f.deviceDir), err)
	}
	rec2, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now.Add(time.Minute))
	if err != nil || rec2.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("second recovery not idempotent: rec=%+v cur=%s err=%v", rec2, currentGenerationName(f.deviceDir), err)
	}

	// 3. Already COMMITTED transaction is left untouched.
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateCommitted,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:          f.now.Format(time.RFC3339),
	})
	committed, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now)
	if err != nil || committed.State != JournalStateCommitted {
		t.Fatalf("expected COMMITTED journal untouched, got %+v err=%v", committed, err)
	}

	// 4. Missing required file in PreviousGeneration fails rollback.
	_ = os.Remove(filepath.Join(f.deviceDir, "generations", gen1, "key.pem"))
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:          f.now.Format(time.RFC3339),
	})
	if j, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now); err == nil || j.State == JournalStateRollbackCompleted {
		t.Fatalf("expected rollback failure when previous generation missing key.pem, got j=%+v err=%v", j, err)
	}
}

func TestRotateOperationalCredentialsAbortsOnResetOrNewerGeneration(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")

	// 1. Reset marker appearing before EST aborts before ReenrollFn.
	_ = os.WriteFile(rebootMarker, []byte("reset\n"), 0o600)
	reenrollOnReset := 0
	_, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(_ context.Context, estOpts ESTClientOptions) (*ESTEnrollmentResult, error) {
			reenrollOnReset++
			if estOpts.BeforeActivate != nil {
				if err := estOpts.BeforeActivate(f.serial, "002"); err != nil {
					return nil, err
				}
			}
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "reset in progress") || reenrollOnReset != 0 {
		t.Fatalf("expected pre-EST abort when reboot-required marker present (calls=%d), got %v", reenrollOnReset, err)
	}
	_ = os.Remove(rebootMarker)

	// 1b. Reset marker appearing mid-EST aborts BeforeActivate.
	_, err = RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(_ context.Context, estOpts ESTClientOptions) (*ESTEnrollmentResult, error) {
			_ = os.WriteFile(rebootMarker, []byte("reset\n"), 0o600)
			if estOpts.BeforeActivate != nil {
				if err := estOpts.BeforeActivate(f.serial, "002"); err != nil {
					return nil, err
				}
			}
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "reset in progress") {
		t.Fatalf("expected BeforeActivate abort when reboot-required marker appears mid-EST, got %v", err)
	}
	_ = os.Remove(rebootMarker)

	// 2. Concurrent generation change before activation aborts BeforeActivate.
	var gen2 string
	_, err = RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(_ context.Context, estOpts ESTClientOptions) (*ESTEnrollmentResult, error) {
			gen2 = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			if estOpts.BeforeActivate != nil {
				if err := estOpts.BeforeActivate(f.serial, "003"); err != nil {
					return nil, err
				}
			}
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "active generation changed") {
		t.Fatalf("expected abort when active generation changed concurrently, got %v", err)
	}

	// 3. Rollback must refuse to overwrite a newer generation.
	reconcileCalls := 0
	opts := RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		Now:                func() time.Time { return f.now },
		RequestLifecycle:   func(context.Context) error { reconcileCalls++; return nil },
	}
	j := RotationJournal{State: JournalStateFilesInstalled, Generation: gen1, PreviousGeneration: "000"}
	rbErr := rollbackAndPersist(context.Background(), opts, &j, "000", "probe 1", errors.New("revoked"))
	if rbErr == nil || !strings.Contains(rbErr.Error(), "refusing rollback") || currentGenerationName(f.deviceDir) != gen2 {
		t.Fatalf("expected rollback refused leaving newer generation %s intact, got cur=%s err=%v", gen2, currentGenerationName(f.deviceDir), rbErr)
	}
	if reconcileCalls != 0 {
		t.Fatalf("expected 0 lifecycle reconcile requests when rollback refused, got %d", reconcileCalls)
	}
}

func TestRecoverPendingRotationAcceptsNumericJournalFromStartupNode(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")
	deviceDir := t.TempDir()
	numeric := `{"generation":1,"previous_generation":0,"state":"COMMITTED","participants":[],"updated_at":"2026-12-24T06:47:01Z"}`
	if err := os.WriteFile(journalPath, []byte(numeric), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rec, err := RecoverPendingRotation(journalPath, deviceDir, time.Now().UTC())
	if err != nil {
		t.Fatalf("expected numeric COMMITTED journal accepted, got %v", err)
	}
	if rec.State != JournalStateCommitted || rec.Generation != "001" || rec.PreviousGeneration != "" {
		t.Fatalf("unexpected parsed journal: %+v", rec)
	}
}

func TestResumePendingRotationProbes(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(5*365*24*time.Hour))
	gen2 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")

	seedPending := func(bootID string) {
		if err := saveRotationJournal(journalPath, RotationJournal{
			State:              JournalStateFilesInstalled,
			Generation:         gen2,
			PreviousGeneration: gen1,
			Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
			Serial:             f.serial,
			ProbeBootID:        bootID,
			LastError:          "previous transient outage",
			UpdatedAt:          f.now.Format(time.RFC3339),
		}); err != nil {
			t.Fatalf("seedPending: %v", err)
		}
	}

	// 1. Different boot_id must refuse to resume (cold-boot rollback stays with lifecycle).
	seedPending("boot-old")
	if _, err := ResumePendingRotationProbes(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		JournalPath:         journalPath,
		LifecycleLockPath:   f.lockPath,
		RebootRequiredPath:  rebootMarker,
		LiveBootID:          "boot-now",
		Now:                 func() time.Time { return f.now },
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
		RequestLifecycle:    func(context.Context) error { return nil },
	}); err == nil || !strings.Contains(err.Error(), "probe_boot_id") {
		t.Fatalf("expected boot_id mismatch refusal, got %v", err)
	}

	// 2. Same boot + controller still down -> stays FILES_INSTALLED with ProbeBootID preserved.
	seedPending("boot-now")
	reconcileCalls := 0
	j, err := ResumePendingRotationProbes(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		JournalPath:         journalPath,
		LifecycleLockPath:   f.lockPath,
		RebootRequiredPath:  rebootMarker,
		LiveBootID:          "boot-now",
		Now:                 func() time.Time { return f.now },
		ProbeUCentral:       func(context.Context, string) error { return ErrTransientProbeOutage },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
		RequestLifecycle:    func(context.Context) error { reconcileCalls++; return nil },
	})
	if !errors.Is(err, ErrTransientProbeOutage) || j.State != JournalStateFilesInstalled || j.ProbeBootID != "boot-now" || reconcileCalls != 0 {
		t.Fatalf("expected FILES_INSTALLED preserved on transient outage, got j=%+v calls=%d err=%v", j, reconcileCalls, err)
	}

	// 3. Same boot + controller back and Probe 2 passes -> COMMITTED (clears ProbeBootID/LastError and prunes gen1).
	j, err = ResumePendingRotationProbes(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		JournalPath:         journalPath,
		LifecycleLockPath:   f.lockPath,
		RebootRequiredPath:  rebootMarker,
		LiveBootID:          "boot-now",
		Now:                 func() time.Time { return f.now },
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
		RequestLifecycle:    func(context.Context) error { reconcileCalls++; return nil },
	})
	if err != nil || j.State != JournalStateCommitted || j.ProbeBootID != "" || j.LastError != "" || currentGenerationName(f.deviceDir) != gen2 || reconcileCalls != 0 {
		t.Fatalf("expected COMMITTED on %s, got j=%+v cur=%s calls=%d err=%v", gen2, j, currentGenerationName(f.deviceDir), reconcileCalls, err)
	}
	if _, statErr := os.Stat(filepath.Join(f.deviceDir, "generations", gen1)); !os.IsNotExist(statErr) {
		t.Fatalf("expected old generation %s to be pruned after resume COMMITTED (err=%v)", gen1, statErr)
	}

	// 4. Same boot + handshake rejection -> rolls back to newly staged gen1 and requests lifecycle reconciliation.
	gen1 = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(5*365*24*time.Hour))
	gen2 = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	seedPending("boot-now")
	j, err = ResumePendingRotationProbes(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		JournalPath:         journalPath,
		LifecycleLockPath:   f.lockPath,
		RebootRequiredPath:  rebootMarker,
		LiveBootID:          "boot-now",
		Now:                 func() time.Time { return f.now },
		ProbeUCentral:       func(context.Context, string) error { return errors.New("certificate revoked") },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
		RequestLifecycle:    func(context.Context) error { reconcileCalls++; return nil },
	})
	if err == nil || j.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 || reconcileCalls != 1 {
		t.Fatalf("expected ROLLBACK_COMPLETED back to %s with 1 reconcile, got j=%+v cur=%s calls=%d err=%v", gen1, j, currentGenerationName(f.deviceDir), reconcileCalls, err)
	}
}

func TestRotateOperationalCredentialsResumesHTTP202SameCSR(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")
	pendingPath := filepath.Join(f.deviceDir, PendingReenrollFileName)
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")

	var mu sync.Mutex
	var receivedCSRs []string
	var reenrollCalls int
	now := f.now

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
	})
	mux.HandleFunc("/.well-known/est/simplereenroll", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reenrollCalls++
		callNum := reenrollCalls
		receivedCSRs = append(receivedCSRs, string(body))
		mu.Unlock()

		// First call returns HTTP 202 with Retry-After: 600s (> 3m rotation timeout).
		if callNum == 1 {
			w.Header().Set("Retry-After", "600")
			w.WriteHeader(http.StatusAccepted)
			return
		}

		csrDER, err := DecodeBase64Body(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, "invalid CSR", http.StatusBadRequest)
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(100),
			Subject:      csr.Subject,
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(2 * 365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		certDER, err := x509.CreateCertificate(rand.Reader, tmpl, f.intCA.Cert, csr.PublicKey, f.intCA.Key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		leaf, _ := x509.ParseCertificate(certDER)
		p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{leaf, f.intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
	})

	srv := httptest.NewUnstartedServer(mux)
	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(f.rootCA.PEM)
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientPool,
	}
	srv.StartTLS()
	defer srv.Close()

	serverPool := x509.NewCertPool()
	serverPool.AddCert(srv.Certificate())

	makeOpts := func() RenewalOptions {
		return RenewalOptions{
			ESTURL:              srv.URL + "/.well-known/est",
			FactoryDir:          f.factoryDir,
			DeviceCertsDir:      f.deviceDir,
			JournalPath:         journalPath,
			PendingReenrollPath: pendingPath,
			BootContextPath:     f.bootCtxPath,
			LocalStatePath:      f.localPath,
			LifecycleLockPath:   f.lockPath,
			RebootRequiredPath:  rebootMarker,
			HostEnvironment:     EnvProduction,
			SkipEgressCheck:     true,
			ExtraRootCAs:        serverPool,
			LiveBootID:          "boot-123",
			Now:                 func() time.Time { return now },
			ProbeUCentral:       func(context.Context, string) error { return nil },
			ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
			RequestLifecycle:    func(context.Context) error { return nil },
		}
	}

	// 1. Run 1 under 3m timeout receives HTTP 202 Retry-After: 600s and returns immediately without losing CSR.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel1()
	start := time.Now()
	_, err := RotateOperationalCredentials(ctx1, makeOpts())
	elapsed := time.Since(start)
	var pendingErr *ESTPendingError
	if !errors.As(err, &pendingErr) {
		t.Fatalf("expected *ESTPendingError, got %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("expected immediate return on HTTP 202, blocked for %s", elapsed)
	}
	if currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("expected active generation to stay %s during HTTP 202, got %s", gen1, currentGenerationName(f.deviceDir))
	}
	if info, statErr := os.Stat(pendingPath); statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 pending-reenroll.json persisted, got info=%v err=%v", info, statErr)
	}

	// 2. Run 2 before Retry-After deadline (t+300s) returns pending without hitting EST again.
	now = now.Add(300 * time.Second)
	_, err = RotateOperationalCredentials(context.Background(), makeOpts())
	if !errors.As(err, &pendingErr) {
		t.Fatalf("expected *ESTPendingError before deadline, got %v", err)
	}
	if reenrollCalls != 1 {
		t.Fatalf("expected EST not polled before Retry-After deadline, got %d calls", reenrollCalls)
	}

	// 3. Run 3 after Retry-After deadline (t+601s) submits the EXACT same CSR, commits, and removes pending file.
	now = now.Add(301 * time.Second)
	j, err := RotateOperationalCredentials(context.Background(), makeOpts())
	if err != nil {
		t.Fatalf("expected resumed reenrollment to succeed, got %v", err)
	}
	if j.State != JournalStateCommitted || currentGenerationName(f.deviceDir) == gen1 {
		t.Fatalf("expected COMMITTED on new generation, got j=%+v cur=%s", j, currentGenerationName(f.deviceDir))
	}
	if reenrollCalls != 2 || len(receivedCSRs) != 2 || receivedCSRs[0] != receivedCSRs[1] {
		t.Fatalf("expected identical CSR resumed on retry (calls=%d, csrs=%d)", reenrollCalls, len(receivedCSRs))
	}
	if _, statErr := os.Stat(pendingPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected pending-reenroll.json removed after completion, got err=%v", statErr)
	}
	if DefaultJournalPath != "/etc/olg/operational-rotation.json" {
		t.Fatalf("DefaultJournalPath = %q, want /etc/olg/operational-rotation.json", DefaultJournalPath)
	}
}

func TestRequestBirthReenrollmentOnExpiry(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	// Active cert expired 2 hours ago, with a stale pending-reenroll.json from before expiry.
	installGenCert(t, f, f.now.Add(-200*24*time.Hour), f.now.Add(-2*time.Hour))
	pendingReenroll := filepath.Join(f.deviceDir, PendingReenrollFileName)
	if err := os.WriteFile(pendingReenroll, []byte(`{"serial":"`+f.serial+`","next_poll_at":"2099-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatalf("write stale pending-reenroll: %v", err)
	}

	// 1. Reboot/reset marker blocks handoff and keeps pending file untouched.
	_ = os.WriteFile(f.rebootPath, []byte("factory-reset\n"), 0o600)
	calls := 0
	if err := RequestBirthReenrollmentOnExpiry(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		PendingReenrollPath: pendingReenroll,
		RebootRequiredPath:  f.rebootPath,
		RequestLifecycle:    func(context.Context) error { calls++; return nil },
	}); err == nil || calls != 0 {
		t.Fatalf("expected reboot-required to block expired-cert handoff (calls=%d err=%v)", calls, err)
	}
	if _, err := os.Stat(pendingReenroll); err != nil {
		t.Fatalf("expected pending-reenroll.json preserved when blocked by reboot-required: %v", err)
	}
	_ = os.Remove(f.rebootPath)

	// 2. Without reset marker: clears stale pending-reenroll.json and requests lifecycle once.
	if err := RequestBirthReenrollmentOnExpiry(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		PendingReenrollPath: pendingReenroll,
		RebootRequiredPath:  f.rebootPath,
		RequestLifecycle:    func(context.Context) error { calls++; return nil },
	}); err != nil || calls != 1 {
		t.Fatalf("expected handoff to succeed with 1 lifecycle call, got calls=%d err=%v", calls, err)
	}
	if _, err := os.Stat(pendingReenroll); !os.IsNotExist(err) {
		t.Fatalf("expected stale pending-reenroll.json removed on handoff, got err=%v", err)
	}

	// 3. Invalid factory identity keeps cloud blocked (ENROLLMENT_BLOCKED) with zero EST calls.
	fBad := newLifecycleFixture(t, false, true)
	installGenCert(t, fBad, fBad.now.Add(-200*24*time.Hour), fBad.now.Add(-2*time.Hour))
	estCalls := 0
	done, _, _, _ := runLifecycleStep(context.Background(), LifecycleOptions{
		BootContextPath:    fBad.bootCtxPath,
		CloudStatePath:     fBad.cloudPath,
		LocalStatePath:     fBad.localPath,
		RebootRequiredPath: fBad.rebootPath,
		LifecycleLockPath:  fBad.lockPath,
		AuthLockPath:       fBad.authLockPath,
		UCentralAuthPath:   filepath.Join(filepath.Dir(fBad.lockPath), "ucentral-auth.json"),
		JournalPath:        filepath.Join(filepath.Dir(fBad.lockPath), "operational-rotation.json"),
		ReadBootID:         func() (string, error) { return "boot-123", nil },
		Now:                func() time.Time { return fBad.now },
		VerifyIsolation:    func(context.Context, string) error { return nil },
		EnsureUCentralImg:  func(context.Context, string, string) error { return nil },
		ExpectedImageID:    func(context.Context, string) (string, error) { return "sha256:img", nil },
		InspectUCentral:    func(context.Context, string) (*UCentralContainerState, error) { return &UCentralContainerState{Running: false}, nil },
		StartUCentral:      func(context.Context, string) error { t.Fatal("must not start uCentral on invalid factory"); return nil },
		EnrollStep: func(context.Context, ESTClientOptions, *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
			estCalls++
			return nil, nil, errors.New("unexpected EST call")
		},
	}.withDefaults(), 0, nil)
	if !done || estCalls != 0 {
		t.Fatalf("expected permanent ENROLLMENT_BLOCKED with 0 EST calls, got done=%v estCalls=%d", done, estCalls)
	}
	raw, _ := os.ReadFile(fBad.cloudPath)
	if !strings.Contains(string(raw), CloudStateEnrollmentBlocked) {
		t.Fatalf("expected ENROLLMENT_BLOCKED in cloud state, got %s", string(raw))
	}

	// 4. Valid factory identity + expired operational cert -> lifecycle runs Birth EnrollStep once and starts uCentral.
	fOk := newLifecycleFixture(t, true, true)
	installGenCert(t, fOk, fOk.now.Add(-200*24*time.Hour), fOk.now.Add(-2*time.Hour))
	enrollCalls := 0
	startCalls := 0
	clientCfgPath := filepath.Join(filepath.Dir(fOk.lockPath), "client-config.json")
	_ = os.WriteFile(clientCfgPath, []byte(`{"cloud":{"url":"wss://ctrl.example.com:15002"}}`), 0o600)
	cleanMarker := filepath.Join(filepath.Dir(fOk.lockPath), "client-config-clean.json")
	done, _, _, stepErr := runLifecycleStep(context.Background(), LifecycleOptions{
		BootContextPath:         fOk.bootCtxPath,
		CloudStatePath:          fOk.cloudPath,
		LocalStatePath:          fOk.localPath,
		RebootRequiredPath:      fOk.rebootPath,
		LifecycleLockPath:       fOk.lockPath,
		AuthLockPath:            fOk.authLockPath,
		UCentralAuthPath:        filepath.Join(filepath.Dir(fOk.lockPath), "ucentral-auth.json"),
		ClientConfigPath:        clientCfgPath,
		ClientConfigCleanMarker: cleanMarker,
		JournalPath:             filepath.Join(filepath.Dir(fOk.lockPath), "operational-rotation.json"),
		FactoryDir:              fOk.factoryDir,
		DeviceCertsDir:          fOk.deviceDir,
		HostConfigPath:          fOk.cfgPath,
		HostEnvironment:         EnvProduction,
		ReadBootID:              func() (string, error) { return "boot-123", nil },
		Now:                     func() time.Time { return fOk.now },
		VerifyIsolation:         func(context.Context, string) error { return nil },
		EnsureUCentralImg:       func(context.Context, string, string) error { return nil },
		ExpectedImageID:         func(context.Context, string) (string, error) { return "sha256:img", nil },
		InspectUCentral: func(context.Context, string) (*UCentralContainerState, error) {
			if startCalls == 0 {
				return &UCentralContainerState{Running: false}, nil
			}
			return &UCentralContainerState{Running: true, ContainerID: "cid-new", Image: DefaultUCentralImage, ImageID: "sha256:img"}, nil
		},
		StartUCentral: func(context.Context, string) error { startCalls++; return nil },
		EnrollStep: func(context.Context, ESTClientOptions, *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
			enrollCalls++
			installGenCert(t, fOk, fOk.now.Add(-time.Hour), fOk.now.Add(2*365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "enroll", Serial: fOk.serial}, nil, nil
		},
	}.withDefaults(), 0, nil)
	if !done || stepErr != nil || enrollCalls != 1 || startCalls != 1 {
		t.Fatalf("expected lifecycle Birth enrollment to recover expired cert (done=%v enroll=%d start=%d err=%v)", done, enrollCalls, startCalls, stepErr)
	}
}

func TestRotationRespectsResetMidProbeAndMidResume(t *testing.T) {
	// 1. Mid-probe transient outage, rejection, or pass after reset starts and deletes journal
	//    must NOT recreate operational-rotation.json or emit a late lifecycle request.
	for _, tc := range []struct {
		name     string
		probeErr error
	}{
		{name: "transient outage", probeErr: ErrTransientProbeOutage},
		{name: "handshake rejection", probeErr: errors.New("certificate revoked")},
		{name: "probe pass", probeErr: nil},
	} {
		t.Run("mid_rotate_"+tc.name, func(t *testing.T) {
			f := newLifecycleFixture(t, true, true)
			installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
			journalPath := filepath.Join(t.TempDir(), "operational-rotation.json")
			rebootMarker := filepath.Join(t.TempDir(), "reboot-required")
			reconcileCalls := 0
			_, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
				FactoryDir:         f.factoryDir,
				DeviceCertsDir:     f.deviceDir,
				JournalPath:        journalPath,
				BootContextPath:    f.bootCtxPath,
				LocalStatePath:     f.localPath,
				LifecycleLockPath:  f.lockPath,
				RebootRequiredPath: rebootMarker,
				LiveBootID:         "boot-123",
				Now:                func() time.Time { return f.now },
				ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
					installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
					return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
				},
				ProbeUCentral: func(context.Context, string) error {
					_ = os.WriteFile(rebootMarker, []byte("factory-reset\n"), 0o600)
					_ = os.Remove(journalPath)
					return tc.probeErr
				},
				ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
				RequestLifecycle:    func(context.Context) error { reconcileCalls++; return nil },
			})
			if err == nil {
				t.Fatal("expected error when reset started mid-probe")
			}
			if _, statErr := os.Stat(journalPath); !os.IsNotExist(statErr) {
				t.Fatalf("expected operational-rotation.json NOT recreated after reset, got err=%v", statErr)
			}
			if reconcileCalls != 0 {
				t.Fatalf("expected 0 late lifecycle calls after reset, got %d", reconcileCalls)
			}
		})
	}

	// 2. Resumed probe encountering reset mid-probe must NOT recreate operational-rotation.json.
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	gen2 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "operational-rotation.json")
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		ProbeBootID:        "boot-rst",
	})
	reconcileCalls := 0
	_, err := ResumePendingRotationProbes(context.Background(), RenewalOptions{
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		LiveBootID:         "boot-rst",
		Now:                func() time.Time { return f.now },
		ProbeUCentral: func(context.Context, string) error {
			_ = os.WriteFile(rebootMarker, []byte("factory-reset\n"), 0o600)
			_ = os.Remove(journalPath)
			return nil
		},
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
		RequestLifecycle:    func(context.Context) error { reconcileCalls++; return nil },
	})
	if err == nil || reconcileCalls != 0 {
		t.Fatalf("expected resume aborted on reset with 0 lifecycle calls, got calls=%d err=%v", reconcileCalls, err)
	}
	if _, statErr := os.Stat(journalPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected operational-rotation.json NOT recreated after resumed probe reset, got err=%v", statErr)
	}
}

func TestReenrollPost202DeadlinePersistFailureDistinctFromPending(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping chmod read-only test as root")
	}
	f := newLifecycleFixture(t, true, true)
	installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	pendingDir := filepath.Join(t.TempDir(), "pending")
	if err := os.MkdirAll(pendingDir, 0o700); err != nil {
		t.Fatalf("mkdir pendingDir: %v", err)
	}
	defer func() { _ = os.Chmod(pendingDir, 0o700) }()
	pendingPath := filepath.Join(pendingDir, PendingReenrollFileName)
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")

	var firstCSR string
	var callNum int
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
	})
	mux.HandleFunc("/.well-known/est/simplereenroll", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		callNum++
		if callNum == 1 {
			firstCSR = string(body)
			// Initial pre-submit key/CSR save succeeded; fail the post-202 deadline write.
			_ = os.Chmod(pendingDir, 0o500)
			w.Header().Set("Retry-After", "600")
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if string(body) != firstCSR {
			http.Error(w, "CSR changed across recovery", http.StatusBadRequest)
			return
		}
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(http.StatusAccepted)
	})
	srv := httptest.NewUnstartedServer(mux)
	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(f.rootCA.PEM)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientPool}
	srv.StartTLS()
	defer srv.Close()

	serverPool := x509.NewCertPool()
	serverPool.AddCert(srv.Certificate())

	estOpts := ESTClientOptions{
		ESTURL:          srv.URL + "/.well-known/est",
		FactoryDir:      f.factoryDir,
		DeviceCertsDir:  f.deviceDir,
		HostEnvironment: EnvProduction,
		SkipEgressCheck: true,
		ExtraRootCAs:    serverPool,
		Now:             func() time.Time { return f.now },
	}
	_, err := reenrollOperationalDurable(context.Background(), estOpts, pendingPath, f.lockPath, rebootMarker)
	var persistErr *PendingReenrollPersistError
	var pendingErr *ESTPendingError
	if !errors.As(err, &persistErr) {
		t.Fatalf("expected *PendingReenrollPersistError, got %T: %v", err, err)
	}
	if errors.As(err, &pendingErr) {
		t.Fatalf("post-202 persist failure must NOT match *ESTPendingError: %v", err)
	}
	if strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Fatalf("error must not expose private key material: %v", err)
	}

	// Restore directory permissions; original key/CSR must still be intact and reused on next run.
	_ = os.Chmod(pendingDir, 0o700)
	saved, loadErr := loadPendingEnrollState(pendingPath)
	if loadErr != nil || len(saved.PrivateKeyPEM) == 0 || string(saved.CSRB64) != firstCSR {
		t.Fatalf("expected original key/CSR preserved after failed deadline write, got err=%v saved=%+v", loadErr, saved)
	}
	_, err = reenrollOperationalDurable(context.Background(), estOpts, pendingPath, f.lockPath, rebootMarker)
	if !errors.As(err, &pendingErr) {
		t.Fatalf("expected normal *ESTPendingError once persistence succeeds, got %v", err)
	}
	if callNum != 2 {
		t.Fatalf("expected 2 EST calls with identical CSR, got %d", callNum)
	}
}

func TestResumePendingRotationHandlesExpiredAndObsoleteGeneration(t *testing.T) {
	// 1. Pending FILES_INSTALLED whose active cert expired during outage reconciles journal,
	//    clears stale pending-reenroll.json, skips probes, and requests lifecycle Birth enrollment.
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-200*24*time.Hour), f.now.Add(180*24*time.Hour))
	gen2 := installGenCert(t, f, f.now.Add(-10*24*time.Hour), f.now.Add(-time.Hour))
	journalPath := filepath.Join(t.TempDir(), "operational-rotation.json")
	pendingPath := filepath.Join(f.deviceDir, PendingReenrollFileName)
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")
	_ = os.WriteFile(pendingPath, []byte(`{"serial":"`+f.serial+`"}`), 0o600)
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		ProbeBootID:        "boot-exp",
	})
	lifecycleCalls := 0
	probeCalls := 0
	j, err := ResumePendingRotationProbes(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		JournalPath:         journalPath,
		PendingReenrollPath: pendingPath,
		LifecycleLockPath:   f.lockPath,
		RebootRequiredPath:  rebootMarker,
		HostEnvironment:     EnvQA,
		LiveBootID:          "boot-exp",
		Now:                 func() time.Time { return f.now },
		ProbeUCentral:       func(context.Context, string) error { probeCalls++; return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { probeCalls++; return nil },
		RequestLifecycle:    func(context.Context) error { lifecycleCalls++; return nil },
	})
	if !errors.Is(err, ErrPendingRotationExpiredToLifecycle) {
		t.Fatalf("expected ErrPendingRotationExpiredToLifecycle, got j=%+v err=%v", j, err)
	}
	if j.State != JournalStateRollbackCompleted || j.ProbeBootID != "" || lifecycleCalls != 1 || probeCalls != 0 {
		t.Fatalf("expected reconciled journal + 1 lifecycle call + 0 probe calls, got j=%+v lc=%d probes=%d", j, lifecycleCalls, probeCalls)
	}
	if _, statErr := os.Stat(pendingPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale pending-reenroll.json removed, got err=%v", statErr)
	}

	// 2. Obsolete pending journal (referencing gen2) while valid gen3 is active reconciles without calling lifecycle.
	gen3 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(60*24*time.Hour))
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		ProbeBootID:        "boot-exp",
	})
	lifecycleCalls = 0
	j, err = ResumePendingRotationProbes(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		JournalPath:         journalPath,
		PendingReenrollPath: pendingPath,
		LifecycleLockPath:   f.lockPath,
		RebootRequiredPath:  rebootMarker,
		HostEnvironment:     EnvQA,
		LiveBootID:          "boot-exp",
		Now:                 func() time.Time { return f.now },
		ProbeUCentral:       func(context.Context, string) error { probeCalls++; return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { probeCalls++; return nil },
		RequestLifecycle:    func(context.Context) error { lifecycleCalls++; return nil },
	})
	if !errors.Is(err, ErrPendingRotationSuperseded) || j.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen3 || lifecycleCalls != 0 || probeCalls != 0 {
		t.Fatalf("expected superseded reconcile keeping %s with 0 calls, got j=%+v cur=%s lc=%d probes=%d err=%v", gen3, j, currentGenerationName(f.deviceDir), lifecycleCalls, probeCalls, err)
	}

	// 3. Obsolete pending journal (referencing gen2) while active gen4 is EXPIRED reconciles and requests lifecycle Birth enrollment.
	gen4 := installGenCert(t, f, f.now.Add(-10*24*time.Hour), f.now.Add(-time.Hour))
	_ = os.WriteFile(pendingPath, []byte(`{"serial":"`+f.serial+`"}`), 0o600)
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		ProbeBootID:        "boot-exp",
	})
	lifecycleCalls = 0
	j, err = ResumePendingRotationProbes(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		JournalPath:         journalPath,
		PendingReenrollPath: pendingPath,
		LifecycleLockPath:   f.lockPath,
		RebootRequiredPath:  rebootMarker,
		HostEnvironment:     EnvQA,
		LiveBootID:          "boot-exp",
		Now:                 func() time.Time { return f.now },
		ProbeUCentral:       func(context.Context, string) error { probeCalls++; return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { probeCalls++; return nil },
		RequestLifecycle:    func(context.Context) error { lifecycleCalls++; return nil },
	})
	if !errors.Is(err, ErrPendingRotationExpiredToLifecycle) || j.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen4 || lifecycleCalls != 1 || probeCalls != 0 {
		t.Fatalf("expected obsolete+expired handoff keeping %s with 1 lifecycle call, got j=%+v cur=%s lc=%d probes=%d err=%v", gen4, j, currentGenerationName(f.deviceDir), lifecycleCalls, probeCalls, err)
	}
	if _, statErr := os.Stat(pendingPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale pending-reenroll.json removed on obsolete+expired handoff, got err=%v", statErr)
	}
}

func TestSingleActivationLockCoversPreparedThroughFilesInstalled(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "operational-rotation.json")
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")

	enteredInstall := make(chan struct{})
	releaseInstall := make(chan struct{})
	rotateDone := make(chan struct{})
	recoveryDone := make(chan struct{})
	var recJournal *RotationJournal
	var recFlag bool
	var recErr error
	var lockFreeDuringProbe bool

	go func() {
		defer close(recoveryDone)
		select {
		case <-enteredInstall:
		case <-rotateDone:
			return
		}
		// Confirm PREPARED is on disk while current already switched, yet recovery blocks on the lock
		// and sees COMMITTED (NOT PREPARED) once released — so it CANNOT roll back the live rotation.
		recJournal, recFlag, recErr = RecoverAbandonedPreparedRotation(RenewalOptions{
			DeviceCertsDir:     f.deviceDir,
			JournalPath:        journalPath,
			LifecycleLockPath:  f.lockPath,
			RebootRequiredPath: rebootMarker,
			Now:                func() time.Time { return f.now },
		})
	}()

	go func() {
		select {
		case <-enteredInstall:
		case <-rotateDone:
			return
		}
		time.Sleep(100 * time.Millisecond)
		// Prove lock is still held while paused between symlink switch and FILES_INSTALLED.
		if lErr := withAuthLock(f.lockPath, 50*time.Millisecond, func() error { return nil }); lErr == nil {
			t.Errorf("expected LifecycleLockPath to remain held between symlink switch and FILES_INSTALLED")
		}
		close(releaseInstall)
	}()

	j, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(_ context.Context, estOpts ESTClientOptions) (*ESTEnrollmentResult, error) {
			opCert, opKeyPEM := newTestOpCertAndKey(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
			activateFn := func(newGen string, installFn func() error) error {
				return estOpts.ActivateFn(f.serial, newGen, func() error {
					if err := installFn(); err != nil {
						return err
					}
					close(enteredInstall)
					<-releaseInstall
					return nil
				})
			}
			opPEM, opCA, keyPEM, err := installOperationalCredentialsWithActivate(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, opKeyPEM, nil, activateFn)
			if err != nil {
				return nil, err
			}
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial, OperationalPEM: opPEM, OperationalCA: opCA, PrivateKeyPath: keyPEM}, nil
		},
		ProbeUCentral: func(context.Context, string) error {
			if lErr := withAuthLock(f.lockPath, 200*time.Millisecond, func() error { return nil }); lErr == nil {
				lockFreeDuringProbe = true
			}
			return nil
		},
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
		RequestLifecycle:    func(context.Context) error { return nil },
	})
	close(rotateDone)
	<-recoveryDone
	if err != nil || j.State != JournalStateCommitted {
		t.Fatalf("expected live rotation to COMMIT, got j=%+v err=%v", j, err)
	}
	if recErr != nil || recFlag {
		t.Fatalf("concurrent recovery must NOT roll back live rotation (recFlag=%v recJournal=%+v recErr=%v)", recFlag, recJournal, recErr)
	}
	if !lockFreeDuringProbe {
		t.Fatal("expected LifecycleLockPath to be free during ProbeUCentral")
	}
	if cur := currentGenerationName(f.deviceDir); cur == gen1 {
		t.Fatalf("expected new active generation after live commit, got %s", cur)
	}
}

func TestRecoverAbandonedPreparedRotation(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	gen2 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "operational-rotation.json")
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")
	opts := RenewalOptions{
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		Now:                func() time.Time { return f.now },
	}
	seedPrepared := func(curGen, candGen, prevGen string) {
		_ = rollbackToGeneration(f.deviceDir, curGen)
		_ = saveRotationJournal(journalPath, RotationJournal{
			State:              JournalStatePrepared,
			Generation:         candGen,
			PreviousGeneration: prevGen,
			Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		})
	}

	// 1. Crash BEFORE symlink switch (current == gen1, PREPARED for gen2) -> keeps gen1, ROLLBACK_COMPLETED.
	seedPrepared(gen1, gen2, gen1)
	j, rec, err := RecoverAbandonedPreparedRotation(opts)
	if err != nil || !rec || j.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("before-switch recovery failed: rec=%v j=%+v cur=%s err=%v", rec, j, currentGenerationName(f.deviceDir), err)
	}

	// 2. Repeated run is safe/idempotent.
	j, rec, err = RecoverAbandonedPreparedRotation(opts)
	if err != nil || rec || j.State != JournalStateRollbackCompleted {
		t.Fatalf("expected idempotent no-op, got rec=%v j=%+v err=%v", rec, j, err)
	}

	// 3. Crash AFTER symlink switch (current == gen2, PREPARED for gen2) -> rolls back to gen1.
	seedPrepared(gen2, gen2, gen1)
	j, rec, err = RecoverAbandonedPreparedRotation(opts)
	if err != nil || !rec || j.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("after-switch recovery failed: rec=%v j=%+v cur=%s err=%v", rec, j, currentGenerationName(f.deviceDir), err)
	}

	// 4. Reset marker takes precedence and leaves PREPARED untouched.
	seedPrepared(gen2, gen2, gen1)
	_ = os.WriteFile(rebootMarker, []byte("factory-reset\n"), 0o600)
	if _, rec, err = RecoverAbandonedPreparedRotation(opts); err == nil || rec || currentGenerationName(f.deviceDir) != gen2 {
		t.Fatalf("expected reset to block recovery keeping %s, got rec=%v cur=%s err=%v", gen2, rec, currentGenerationName(f.deviceDir), err)
	}
	_ = os.Remove(rebootMarker)

	// 5. Superseding generation (gen3) is preserved while stale PREPARED journal is reconciled.
	gen3 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	seedPrepared(gen3, gen2, gen1)
	j, rec, err = RecoverAbandonedPreparedRotation(opts)
	if err != nil || !rec || j.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen3 {
		t.Fatalf("expected superseding %s preserved, got rec=%v j=%+v cur=%s err=%v", gen3, rec, j, currentGenerationName(f.deviceDir), err)
	}

	// 6. Failed recovery (missing prevGen) returns error and keeps PREPARED (retryable).
	seedPrepared(gen2, gen2, "999")
	if j, rec, err = RecoverAbandonedPreparedRotation(opts); err == nil || rec || j.State != JournalStatePrepared {
		t.Fatalf("expected failed recovery to keep PREPARED, got rec=%v j=%+v err=%v", rec, j, err)
	}
}

func TestRequestLifecycleReconcileFailurePropagates(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	gen2 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "operational-rotation.json")
	pendingReenroll := filepath.Join(f.deviceDir, PendingReenrollFileName)
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")

	// 1. Fake systemctl returning exit 1 surfaces error from RequestBirthReenrollmentOnExpiry.
	binDir := filepath.Join(t.TempDir(), "bin")
	_ = os.MkdirAll(binDir, 0o755)
	fakeSystemctl := filepath.Join(binDir, "systemctl")
	_ = os.WriteFile(fakeSystemctl, []byte("#!/bin/sh\necho 'unit masked' >&2\nexit 1\n"), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	err := RequestBirthReenrollmentOnExpiry(context.Background(), RenewalOptions{
		DeviceCertsDir:      f.deviceDir,
		PendingReenrollPath: pendingReenroll,
		RebootRequiredPath:  rebootMarker,
	})
	if err == nil || !strings.Contains(err.Error(), "olg-pki2.service") || !strings.Contains(err.Error(), "unit masked") {
		t.Fatalf("expected systemctl scheduling error with stderr, got %v", err)
	}

	// 2. rollbackAndPersist also includes the scheduling error when post-rollback handoff fails.
	j := RotationJournal{State: JournalStateFilesInstalled, Generation: gen2, PreviousGeneration: gen1}
	rbErr := rollbackAndPersist(context.Background(), RenewalOptions{
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		Now:                func() time.Time { return f.now },
	}.withDefaults(), &j, gen1, "probe 1", errors.New("remote error: tls: bad certificate"))
	if rbErr == nil || !strings.Contains(rbErr.Error(), "olg-pki2.service") || !strings.Contains(rbErr.Error(), "bad certificate") {
		t.Fatalf("expected rollback error to include both probe and systemctl failure, got %v", rbErr)
	}
	if j.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("expected rollback to still complete to %s, got j=%+v cur=%s", gen1, j, currentGenerationName(f.deviceDir))
	}
}

func TestRotateOperationalCredentialsRequiresFactoryVerified(t *testing.T) {
	// 1. Valid existing operational credentials + factory_verified=false ->
	//    zero EST calls, unchanged `current`, and no rotation journal created.
	f := newLifecycleFixture(t, false, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(180*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "operational-rotation.json")
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")

	estCalls := 0
	j, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		LiveBootID:         "boot-123",
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			estCalls++
			_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(2*365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "factory identity not verified") {
		t.Fatalf("expected factory verification error, got err=%v", err)
	}
	if j != nil || estCalls != 0 {
		t.Fatalf("expected 0 EST calls and nil journal, got estCalls=%d journal=%+v", estCalls, j)
	}
	if got := currentGenerationName(f.deviceDir); got != gen1 {
		t.Fatalf("expected current unchanged on %s, got %s", gen1, got)
	}
	if _, statErr := os.Stat(journalPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected no rotation journal created, got statErr=%v", statErr)
	}

	// 2. factory_verified flips to false mid-EST -> ActivateFn aborts before writing PREPARED or switching current.
	for _, tc := range []struct {
		name      string
		mutateCtx func(bc *BootPKI2Context)
		wantErr   string
	}{
		{
			name: "factory_verified_flipped_false",
			mutateCtx: func(bc *BootPKI2Context) {
				bc.FactoryVerified = false
			},
			wantErr: "factory identity not verified",
		},
		{
			name: "execution_id_superseded",
			mutateCtx: func(bc *BootPKI2Context) {
				bc.ExecutionID = "exec-2"
			},
			wantErr: "execution_id superseded",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fOk := newLifecycleFixture(t, true, true)
			prev := installGenCert(t, fOk, fOk.now.Add(-time.Hour), fOk.now.Add(180*24*time.Hour))
			jPath := filepath.Join(t.TempDir(), "operational-rotation.json")
			rMarker := filepath.Join(t.TempDir(), "reboot-required")

			_, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
				FactoryDir:         fOk.factoryDir,
				DeviceCertsDir:     fOk.deviceDir,
				JournalPath:        jPath,
				BootContextPath:    fOk.bootCtxPath,
				LocalStatePath:     fOk.localPath,
				LifecycleLockPath:  fOk.lockPath,
				RebootRequiredPath: rMarker,
				LiveBootID:         "boot-123",
				Now:                func() time.Time { return fOk.now },
				ReenrollFn: func(_ context.Context, estOpts ESTClientOptions) (*ESTEnrollmentResult, error) {
					raw, readErr := os.ReadFile(fOk.bootCtxPath)
					if readErr != nil {
						return nil, readErr
					}
					var bc BootPKI2Context
					if uErr := json.Unmarshal(raw, &bc); uErr != nil {
						return nil, uErr
					}
					tc.mutateCtx(&bc)
					updated, _ := json.Marshal(bc)
					if wErr := os.WriteFile(fOk.bootCtxPath, updated, 0o600); wErr != nil {
						return nil, wErr
					}
					opCert, opKeyPEM := newTestOpCertAndKey(t, fOk, fOk.now.Add(-time.Hour), fOk.now.Add(2*365*24*time.Hour))
					activateFn := func(newGen string, installFn func() error) error {
						return estOpts.ActivateFn(fOk.serial, newGen, installFn)
					}
					opPEM, opCA, keyPEM, iErr := installOperationalCredentialsWithActivate(fOk.deviceDir, opCert, []*x509.Certificate{fOk.intCA.Cert}, opKeyPEM, nil, activateFn)
					if iErr != nil {
						return nil, iErr
					}
					return &ESTEnrollmentResult{Mode: "reenroll", Serial: fOk.serial, OperationalPEM: opPEM, OperationalCA: opCA, PrivateKeyPath: keyPEM}, nil
				},
				ProbeUCentral:       func(context.Context, string) error { return nil },
				ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if got := currentGenerationName(fOk.deviceDir); got != prev {
				t.Fatalf("expected current unchanged on %s, got %s", prev, got)
			}
			if _, statErr := os.Stat(jPath); !os.IsNotExist(statErr) {
				t.Fatalf("expected no rotation journal written when activation auth failed, got statErr=%v", statErr)
			}
		})
	}
}
