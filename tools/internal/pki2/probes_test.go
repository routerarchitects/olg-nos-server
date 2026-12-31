package pki2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProbeUCentralActivation(t *testing.T) {
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	_ = os.MkdirAll(filepath.Join(deviceDir, "generations", "002"), 0o755)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "002", "operational.pem"), []byte("cert-v2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "002", "operational.ca"), []byte("ca-v2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "002", "key.pem"), []byte("key-v2\n"), 0o600)
	_ = os.Symlink("generations/002", filepath.Join(deviceDir, "current"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "operational.pem"))
	_ = os.Symlink("current/operational.ca", filepath.Join(deviceDir, "operational.ca"))
	_ = os.Symlink("current/key.pem", filepath.Join(deviceDir, "key.pem"))

	fp, gen := computeOperationalFingerprint(deviceDir)
	now := time.Unix(1800000000, 0).UTC()
	baseDeps := func(auth *UCentralAuthRecord) UCentralProbeDeps {
		return UCentralProbeDeps{
			Timeout:             2 * time.Second,
			PollInterval:        10 * time.Millisecond,
			StabilizationWindow: 200 * time.Millisecond,
			DeviceCertsDir:      deviceDir,
			Now:                 func() time.Time { now = now.Add(300 * time.Millisecond); return now },
			Sleep:               func(context.Context, time.Duration) error { return nil },
			RequestLifecycle:    func(context.Context) {},
			ReadAuthRecord:      func(string) (*UCentralAuthRecord, error) { return auth, nil },
			IsContainerRunning:  func(context.Context, string) (bool, error) { return true, nil },
		}
	}

	// 1. Delegates to lifecycle (no direct Docker restart) and succeeds once auth matches & connected.
	lifecycleCalls := 0
	d := baseDeps(&UCentralAuthRecord{CredentialFingerprint: fp, CredentialGeneration: gen, ContainerID: "cid-2"})
	d.RequestLifecycle = func(context.Context) { lifecycleCalls++ }
	d.ReadLogs = func(_ context.Context, cid, _ string) (string, error) {
		if cid != "cid-2" {
			t.Fatalf("expected logs read for lifecycle-authorized cid-2, got %q", cid)
		}
		return "Initializing WSClient for wss://ctrl:15002...\n[WS STATE] Changed to: connected\n", nil
	}
	if err := ProbeUCentralActivation(context.Background(), "002", d); err != nil {
		t.Fatalf("expected connected probe to succeed, got %v", err)
	}
	if lifecycleCalls != 1 {
		t.Fatalf("expected exactly 1 lifecycle request, got %d", lifecycleCalls)
	}

	// 2. Explicit TLS handshake rejection on WS dial line is NOT transient (must trigger rollback).
	d = baseDeps(&UCentralAuthRecord{CredentialFingerprint: fp, CredentialGeneration: gen, ContainerID: "cid-2"})
	d.ReadLogs = func(context.Context, string, string) (string, error) {
		return "ws: dial failed: remote error: tls: bad certificate\n", nil
	}
	err := ProbeUCentralActivation(context.Background(), "002", d)
	if err == nil || errors.Is(err, ErrTransientProbeOutage) || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected non-transient rejection error, got %v", err)
	}

	// 3. Stale ucentral-auth.json (lifecycle still authorizing old generation) times out as ErrTransientProbeOutage.
	d = baseDeps(&UCentralAuthRecord{CredentialFingerprint: "old-fp", CredentialGeneration: "generations/001", ContainerID: "cid-1"})
	d.ReadLogs = func(context.Context, string, string) (string, error) {
		return "ws: dial failed: remote error: tls: bad certificate\n", nil
	}
	err = ProbeUCentralActivation(context.Background(), "002", d)
	if !errors.Is(err, ErrTransientProbeOutage) {
		t.Fatalf("expected ErrTransientProbeOutage while auth is still old generation, got %v", err)
	}

	// 4. Timeout with no handshake rejection returns ErrTransientProbeOutage (must NOT rollback).
	d = baseDeps(&UCentralAuthRecord{CredentialFingerprint: fp, CredentialGeneration: gen, ContainerID: "cid-2"})
	d.ReadLogs = func(context.Context, string, string) (string, error) {
		return "ws: dial failed: dial tcp: i/o timeout\n", nil
	}
	err = ProbeUCentralActivation(context.Background(), "002", d)
	if !errors.Is(err, ErrTransientProbeOutage) {
		t.Fatalf("expected ErrTransientProbeOutage on timeout, got %v", err)
	}

	// 5. Connect write followed by immediate session close with explicit TLS/cert rejection MUST NOT commit.
	d = baseDeps(&UCentralAuthRecord{CredentialFingerprint: fp, CredentialGeneration: gen, ContainerID: "cid-2"})
	d.ReadLogs = func(context.Context, string, string) (string, error) {
		return "[WS STATE] Changed to: connected\nws: session sess-1 ended: remote error: tls: revoked certificate\n", nil
	}
	err = ProbeUCentralActivation(context.Background(), "002", d)
	if err == nil || errors.Is(err, ErrTransientProbeOutage) || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected non-transient rejection after immediate post-connect TLS close, got %v", err)
	}

	// 6. Connect write followed by non-auth immediate session close stays transient (never commits).
	d = baseDeps(&UCentralAuthRecord{CredentialFingerprint: fp, CredentialGeneration: gen, ContainerID: "cid-2"})
	d.ReadLogs = func(context.Context, string, string) (string, error) {
		return "[WS STATE] Changed to: connected\nws: session sess-1 ended: unexpected EOF\n", nil
	}
	err = ProbeUCentralActivation(context.Background(), "002", d)
	if !errors.Is(err, ErrTransientProbeOutage) {
		t.Fatalf("expected ErrTransientProbeOutage when session ends immediately after connected, got %v", err)
	}

	// 7. Identical log histories must yield identical outcomes in both initial and resumed probe modes:
	//    (a) old rejection followed by healthy connected session -> PASS
	//    (b) unrelated auth error from another operation -> ignored (PASS)
	//    (c) connected followed by explicit TLS rejection -> REJECT
	//    (d) ambiguous bad handshake / HTTP text -> transient outage
	parityCases := []struct {
		name      string
		logs      string
		wantNil   bool
		wantTrans bool
	}{
		{
			name:    "old rejection followed by healthy connected",
			logs:    "ws: dial failed: remote error: tls: bad certificate\n[WS STATE] Changed to: connected\n",
			wantNil: true,
		},
		{
			name:    "unrelated authorization error ignored",
			logs:    "api-helper: request returned status 401 unauthorized\n[WS STATE] Changed to: connected\n",
			wantNil: true,
		},
		{
			name:      "connected followed by explicit remote expired certificate alert",
			logs:      "[WS STATE] Changed to: connected\nws: session sess-2 ended: remote error: tls: expired certificate\n",
			wantTrans: false,
		},
		{
			name:      "unsupported certificate alert triggers rejection",
			logs:      "ws: dial failed: remote error: tls: unsupported certificate\n",
			wantTrans: false,
		},
		{
			name:      "unknown certificate alert triggers rejection",
			logs:      "ws: dial failed: remote error: tls: unknown certificate\n",
			wantTrans: false,
		},
		{
			name:      "unknown certificate authority alert triggers rejection",
			logs:      "ws: dial failed: remote error: tls: unknown certificate authority\n",
			wantTrans: false,
		},
		{
			name:      "expired controller certificate stays transient",
			logs:      "ws: dial failed: tls: failed to verify certificate: x509: certificate has expired or is not yet valid\n",
			wantTrans: true,
		},
		{
			name:      "local x509 certificate expired stays transient",
			logs:      "[WS STATE] Changed to: connected\nws: session sess-2 ended: x509: certificate expired\n",
			wantTrans: true,
		},
		{
			name:      "ambiguous tls handshake failure stays transient",
			logs:      "ws: dial failed: remote error: tls: handshake failure\n",
			wantTrans: true,
		},
		{
			name:      "unrelated remote tls alert stays transient",
			logs:      "ws: dial failed: remote error: tls: internal error\n",
			wantTrans: true,
		},
		{
			name:      "ambiguous bad handshake stays transient",
			logs:      "ws: dial failed: websocket: bad handshake\n",
			wantTrans: true,
		},
	}
	for _, tc := range parityCases {
		for _, resumeMode := range []bool{false, true} {
			d = baseDeps(&UCentralAuthRecord{CredentialFingerprint: fp, CredentialGeneration: gen, ContainerID: "cid-2", UpdatedAt: "2026-12-30T09:00:00Z"})
			d.ResumeFromExistingAuth = resumeMode
			d.ReadLogs = func(context.Context, string, string) (string, error) { return tc.logs, nil }
			err = ProbeUCentralActivation(context.Background(), "002", d)
			if tc.wantNil && err != nil {
				t.Fatalf("%s (resume=%v): expected nil, got %v", tc.name, resumeMode, err)
			}
			if !tc.wantNil && err == nil {
				t.Fatalf("%s (resume=%v): expected error, got nil", tc.name, resumeMode)
			}
			if !tc.wantNil && errors.Is(err, ErrTransientProbeOutage) != tc.wantTrans {
				t.Fatalf("%s (resume=%v): transient=%v, want %v (err=%v)", tc.name, resumeMode, errors.Is(err, ErrTransientProbeOutage), tc.wantTrans, err)
			}
		}
	}
}

func TestRecoverPendingRotationSameBootProbeGuard(t *testing.T) {
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	_ = os.MkdirAll(filepath.Join(deviceDir, "generations", "001"), 0o755)
	_ = os.MkdirAll(filepath.Join(deviceDir, "generations", "002"), 0o755)
	for _, g := range []string{"001", "002"} {
		_ = os.WriteFile(filepath.Join(deviceDir, "generations", g, "operational.pem"), []byte("cert-"+g), 0o644)
		_ = os.WriteFile(filepath.Join(deviceDir, "generations", g, "operational.ca"), []byte("ca-"+g), 0o644)
		_ = os.WriteFile(filepath.Join(deviceDir, "generations", g, "key.pem"), []byte("key-"+g), 0o600)
	}
	_ = os.Symlink("generations/002", filepath.Join(deviceDir, "current"))
	journalPath := filepath.Join(dir, "journal.json")
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         "002",
		PreviousGeneration: "001",
		ProbeBootID:        "boot-same",
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
	})

	// Same boot: must NOT roll back active probe.
	j, err := recoverPendingRotationForBoot(journalPath, deviceDir, "boot-same", time.Now().UTC())
	if err != nil || j.State != JournalStateFilesInstalled || currentGenerationName(deviceDir) != "002" {
		t.Fatalf("same-boot probe must stay on 002 FILES_INSTALLED, got state=%s gen=%s err=%v", j.State, currentGenerationName(deviceDir), err)
	}

	// Next boot (different boot_id): MUST roll back to 001!
	j, err = recoverPendingRotationForBoot(journalPath, deviceDir, "boot-next", time.Now().UTC())
	if err != nil || j.State != JournalStateRollbackCompleted || currentGenerationName(deviceDir) != "001" {
		t.Fatalf("different boot must roll back to 001, got state=%s gen=%s err=%v", j.State, currentGenerationName(deviceDir), err)
	}
}

func TestProbeGuestCredentialReadiness(t *testing.T) {
	dir := t.TempDir()
	key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "089798eeb450"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key1.PublicKey, key1)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	key1DER, _ := x509.MarshalPKCS8PrivateKey(key1)
	key2DER, _ := x509.MarshalPKCS8PrivateKey(key2)
	certPath := filepath.Join(dir, "operational.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, certPEM, 0o644)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key1DER}), 0o600)

	sum := sha256.Sum256(certPEM)
	goodSHA := hex.EncodeToString(sum[:])

	// 1. Matching SHA-256 and keypair succeeds.
	if err := ProbeGuestCredentialReadiness(context.Background(), "vyos-router", dir, "002", certPath, GuestProbeDeps{
		ExecGuest: func(context.Context, string, string) (string, error) { return goodSHA + "\n", nil },
	}); err != nil {
		t.Fatalf("expected guest probe to succeed, got %v", err)
	}

	// 2. Mismatched guest SHA-256 fails.
	if err := ProbeGuestCredentialReadiness(context.Background(), "vyos-router", dir, "002", certPath, GuestProbeDeps{
		ExecGuest: func(context.Context, string, string) (string, error) { return "deadbeef\n", nil },
	}); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}

	// 3. QGA failure fails.
	if err := ProbeGuestCredentialReadiness(context.Background(), "vyos-router", dir, "002", certPath, GuestProbeDeps{
		ExecGuest: func(context.Context, string, string) (string, error) { return "", errors.New("qga unreachable") },
	}); err == nil {
		t.Fatal("expected QGA error to propagate")
	}

	// 4. Keypair mismatch fails before calling guest.
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key2DER}), 0o600)
	called := false
	if err := ProbeGuestCredentialReadiness(context.Background(), "vyos-router", dir, "002", certPath, GuestProbeDeps{
		ExecGuest: func(context.Context, string, string) (string, error) { called = true; return goodSHA, nil },
	}); err == nil || called {
		t.Fatalf("expected keypair mismatch before guest exec (called=%v err=%v)", called, err)
	}
}

func TestProbeHostCredentialReadiness(t *testing.T) {
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	genDir := filepath.Join(deviceDir, "generations", "002")
	_ = os.MkdirAll(genDir, 0o755)

	key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "089798eeb450"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 6, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key1.PublicKey, key1)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	key1DER, _ := x509.MarshalPKCS8PrivateKey(key1)
	key2DER, _ := x509.MarshalPKCS8PrivateKey(key2)
	key1PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key1DER})
	key2PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key2DER})

	_ = os.WriteFile(filepath.Join(genDir, "operational.pem"), certPEM, 0o644)
	_ = os.WriteFile(filepath.Join(genDir, "operational.ca"), []byte("ca-pem\n"), 0o644)
	_ = os.WriteFile(filepath.Join(genDir, "key.pem"), key1PEM, 0o600)
	_ = os.Symlink("generations/002", filepath.Join(deviceDir, "current"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "operational.pem"))
	_ = os.Symlink("current/operational.ca", filepath.Join(deviceDir, "operational.ca"))
	_ = os.Symlink("current/key.pem", filepath.Join(deviceDir, "key.pem"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "cert.pem"))
	_ = os.Symlink("current/operational.ca", filepath.Join(deviceDir, "ca.pem"))

	// 1. Valid active generation, readable files, matching keypair and rtty symlinks pass.
	if err := DefaultProbeGuestReadiness(context.Background(), "vyos-router", deviceDir, "002", ""); err != nil {
		t.Fatalf("expected host readiness probe to succeed, got %v", err)
	}

	// 2. Wrong active generation fails.
	if err := ProbeHostCredentialReadiness(deviceDir, "003", ""); err == nil || !strings.Contains(err.Error(), "does not match expected") {
		t.Fatalf("expected generation mismatch error, got %v", err)
	}

	// 3. Mismatched cert.pem fails.
	_ = os.Remove(filepath.Join(deviceDir, "cert.pem"))
	_ = os.WriteFile(filepath.Join(deviceDir, "cert.pem"), []byte("stale-cert\n"), 0o644)
	if err := ProbeHostCredentialReadiness(deviceDir, "002", ""); err == nil || !strings.Contains(err.Error(), "active generation file") {
		t.Fatalf("expected stale cert.pem alias error, got %v", err)
	}
	_ = os.Remove(filepath.Join(deviceDir, "cert.pem"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "cert.pem"))

	// 3b. Missing cert.pem alias fails.
	_ = os.Remove(filepath.Join(deviceDir, "cert.pem"))
	if err := ProbeHostCredentialReadiness(deviceDir, "002", ""); err == nil || !strings.Contains(err.Error(), "missing or dangling") {
		t.Fatalf("expected missing cert.pem alias error, got %v", err)
	}
	// 3c. Dangling cert.pem symlink fails.
	_ = os.Symlink("generations/999/operational.pem", filepath.Join(deviceDir, "cert.pem"))
	if err := ProbeHostCredentialReadiness(deviceDir, "002", ""); err == nil || !strings.Contains(err.Error(), "missing or dangling") {
		t.Fatalf("expected dangling cert.pem symlink error, got %v", err)
	}
	_ = os.Remove(filepath.Join(deviceDir, "cert.pem"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "cert.pem"))

	// 3d. Missing ca.pem alias fails.
	_ = os.Remove(filepath.Join(deviceDir, "ca.pem"))
	if err := ProbeHostCredentialReadiness(deviceDir, "002", ""); err == nil || !strings.Contains(err.Error(), "missing or dangling") {
		t.Fatalf("expected missing ca.pem alias error, got %v", err)
	}
	// 3e. Stale readable ca.pem pointing to a previous generation fails.
	prevGenDir := filepath.Join(deviceDir, "generations", "001")
	_ = os.MkdirAll(prevGenDir, 0o755)
	_ = os.WriteFile(filepath.Join(prevGenDir, "operational.ca"), []byte("old-ca-pem\n"), 0o644)
	_ = os.WriteFile(filepath.Join(prevGenDir, "operational.pem"), certPEM, 0o644)
	_ = os.WriteFile(filepath.Join(prevGenDir, "key.pem"), key1PEM, 0o600)
	_ = os.Symlink("generations/001/operational.ca", filepath.Join(deviceDir, "ca.pem"))
	if err := ProbeHostCredentialReadiness(deviceDir, "002", ""); err == nil || !strings.Contains(err.Error(), "active generation file") {
		t.Fatalf("expected stale ca.pem pointing to gen 001 to fail, got %v", err)
	}
	_ = os.Remove(filepath.Join(deviceDir, "ca.pem"))
	_ = os.Symlink("current/operational.ca", filepath.Join(deviceDir, "ca.pem"))

	// 3f. Rollback to gen 001 exposes gen 001 cert, key, and CA cleanly.
	if err := rollbackToGeneration(deviceDir, "001"); err != nil {
		t.Fatalf("rollbackToGeneration(001): %v", err)
	}
	if err := ProbeHostCredentialReadiness(deviceDir, "001", ""); err != nil {
		t.Fatalf("expected host readiness probe to pass after rollback to 001, got %v", err)
	}
	_ = rollbackToGeneration(deviceDir, "002")

	// 4. Keypair mismatch fails.
	_ = os.WriteFile(filepath.Join(genDir, "key.pem"), key2PEM, 0o600)
	if err := ProbeHostCredentialReadiness(deviceDir, "002", ""); err == nil || !strings.Contains(err.Error(), "keypair mismatch") {
		t.Fatalf("expected keypair mismatch error, got %v", err)
	}
	_ = os.WriteFile(filepath.Join(genDir, "key.pem"), key1PEM, 0o600)

	// 5. Missing operational.ca fails.
	_ = os.Remove(filepath.Join(genDir, "operational.ca"))
	if err := ProbeHostCredentialReadiness(deviceDir, "002", ""); err == nil || !strings.Contains(err.Error(), "operational.ca") {
		t.Fatalf("expected missing operational.ca error, got %v", err)
	}
}

func TestProbeUCentralActivationResumeFromExistingAuth(t *testing.T) {
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	_ = os.MkdirAll(filepath.Join(deviceDir, "generations", "002"), 0o755)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "002", "operational.pem"), []byte("cert-v2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "002", "operational.ca"), []byte("ca-v2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "002", "key.pem"), []byte("key-v2\n"), 0o600)
	_ = os.Symlink("generations/002", filepath.Join(deviceDir, "current"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "operational.pem"))
	_ = os.Symlink("current/operational.ca", filepath.Join(deviceDir, "operational.ca"))
	_ = os.Symlink("current/key.pem", filepath.Join(deviceDir, "key.pem"))

	fp, gen := computeOperationalFingerprint(deviceDir)
	now := time.Unix(1800000000, 0).UTC()
	authTime := "2026-12-30T09:00:00Z"

	// 1. Matching auth + running container avoids unnecessary lifecycle trigger and reads logs since authRec.UpdatedAt.
	lifecycleCalls := 0
	var gotSince string
	err := ProbeUCentralActivation(context.Background(), "002", UCentralProbeDeps{
		Timeout:                2 * time.Second,
		PollInterval:           10 * time.Millisecond,
		StabilizationWindow:    200 * time.Millisecond,
		DeviceCertsDir:         deviceDir,
		ResumeFromExistingAuth: true,
		Now:                    func() time.Time { now = now.Add(200 * time.Millisecond); return now },
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		RequestLifecycle:       func(context.Context) { lifecycleCalls++ },
		ReadAuthRecord: func(string) (*UCentralAuthRecord, error) {
			return &UCentralAuthRecord{CredentialFingerprint: fp, CredentialGeneration: gen, ContainerID: "cid-2", UpdatedAt: authTime}, nil
		},
		IsContainerRunning: func(context.Context, string) (bool, error) { return true, nil },
		ReadLogs: func(_ context.Context, _, since string) (string, error) {
			gotSince = since
			return "dial tcp: i/o timeout\n[WS STATE] Changed to: connected\n", nil
		},
	})
	if err != nil {
		t.Fatalf("expected resumed probe to succeed, got %v", err)
	}
	if lifecycleCalls != 0 || gotSince != authTime {
		t.Fatalf("expected 0 lifecycle calls and since=%q, got calls=%d since=%q", authTime, lifecycleCalls, gotSince)
	}

	// 2. Stopped container with historical connected logs MUST NOT pass and MUST trigger lifecycle.
	lifecycleCalls = 0
	err = ProbeUCentralActivation(context.Background(), "002", UCentralProbeDeps{
		Timeout:                500 * time.Millisecond,
		PollInterval:           100 * time.Millisecond,
		StabilizationWindow:    100 * time.Millisecond,
		DeviceCertsDir:         deviceDir,
		ResumeFromExistingAuth: true,
		Now:                    func() time.Time { now = now.Add(200 * time.Millisecond); return now },
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		RequestLifecycle:       func(context.Context) { lifecycleCalls++ },
		ReadAuthRecord: func(string) (*UCentralAuthRecord, error) {
			return &UCentralAuthRecord{CredentialFingerprint: fp, CredentialGeneration: gen, ContainerID: "cid-2", UpdatedAt: authTime}, nil
		},
		IsContainerRunning: func(context.Context, string) (bool, error) { return false, nil },
		ReadLogs: func(context.Context, string, string) (string, error) {
			return "[WS STATE] Changed to: connected\n", nil
		},
	})
	if !errors.Is(err, ErrTransientProbeOutage) || lifecycleCalls != 1 {
		t.Fatalf("expected stopped container to trigger lifecycle and return ErrTransientProbeOutage, got calls=%d err=%v", lifecycleCalls, err)
	}

	// 3. Stale auth triggers lifecycle reconciliation.
	lifecycleCalls = 0
	_ = ProbeUCentralActivation(context.Background(), "002", UCentralProbeDeps{
		Timeout:                300 * time.Millisecond,
		PollInterval:           100 * time.Millisecond,
		StabilizationWindow:    100 * time.Millisecond,
		DeviceCertsDir:         deviceDir,
		ResumeFromExistingAuth: true,
		Now:                    func() time.Time { now = now.Add(200 * time.Millisecond); return now },
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		RequestLifecycle:       func(context.Context) { lifecycleCalls++ },
		ReadAuthRecord: func(string) (*UCentralAuthRecord, error) {
			return &UCentralAuthRecord{CredentialFingerprint: "old", CredentialGeneration: "generations/001", ContainerID: "cid-1"}, nil
		},
		IsContainerRunning: func(context.Context, string) (bool, error) { return true, nil },
		ReadLogs:           func(context.Context, string, string) (string, error) { return "", nil },
	})
	if lifecycleCalls != 1 {
		t.Fatalf("expected 1 lifecycle call for stale auth on resume, got %d", lifecycleCalls)
	}
}
