package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routerarchitects/olg-ubuntu-orchestrator/tools/internal/pki2"
)

type stubInspector struct {
	hw pki2.HardwareIdentity
}

func (s stubInspector) Inspect(string) (pki2.HardwareIdentity, error) {
	return s.hw, nil
}

func setupCLITestEnv(t *testing.T, env string) (factoryDir, pubKeyPath, bootRecordPath, ifaceMapPath, hostCfgPath string) {
	t.Helper()
	now := time.Now().UTC()
	root := t.TempDir()
	factoryDir = filepath.Join(root, "factory")
	caDir := filepath.Join(root, "ca-bundle")
	_ = os.MkdirAll(factoryDir, 0o755)
	_ = os.MkdirAll(caDir, 0o755)

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OpenLAN Root CA", Organization: []string{"OpenLAN"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(25, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "089798eeb450", Organization: []string{"OpenLAN"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(15, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	leafCert, _ := x509.ParseCertificate(leafDER)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyDER, _ := x509.MarshalECPrivateKey(leafKey)
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})

	pubFP, _ := pki2.PublicKeyFingerprint(leafCert)

	mfgPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mfgPubDER, _ := x509.MarshalPKIXPublicKey(&mfgPriv.PublicKey)
	mfgPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mfgPubDER})

	manifest := pki2.FactoryManifest{
		Version:     1,
		Serial:      "089798eeb450",
		Environment: env,
		Hardware: pki2.ManifestHardware{
			WANMAC:      "08:97:98:ee:b4:50",
			ChassisUUID: "11111111-2222-3333-4444-555555555555",
		},
		BirthPublicKeyFingerprint: pubFP,
	}
	rawManifest, _ := json.MarshalIndent(manifest, "", "  ")
	sum := sha256.Sum256(rawManifest)
	sig, _ := ecdsa.SignASN1(rand.Reader, mfgPriv, sum[:])

	writeFile := func(p string, b []byte, mode os.FileMode) {
		_ = os.WriteFile(p, b, mode)
		_ = os.Chmod(p, mode)
	}
	writeFile(filepath.Join(factoryDir, "birth.crt"), leafPEM, 0o444)
	writeFile(filepath.Join(factoryDir, "birth.key"), leafKeyPEM, 0o400)
	writeFile(filepath.Join(factoryDir, "birth.ca"), caPEM, 0o444)
	writeFile(filepath.Join(factoryDir, "serial.txt"), []byte("089798eeb450\n"), 0o444)
	writeFile(filepath.Join(factoryDir, "manifest.json"), rawManifest, 0o444)
	writeFile(filepath.Join(factoryDir, "manifest.sig"), sig, 0o444)

	pubKeyPath = filepath.Join(caDir, "manufacturing_root.pub")
	writeFile(pubKeyPath, mfgPubPEM, 0o444)

	bootRecordPath = filepath.Join(root, "run/olg/factory-verification.json")
	ifaceMapPath = filepath.Join(root, "etc/ucentral/interface_map.json")
	hostCfgPath = filepath.Join(root, "usr/share/olg/pki2/config.json")
	_ = os.MkdirAll(filepath.Dir(hostCfgPath), 0o755)
	_ = os.WriteFile(hostCfgPath, []byte(`{"est_url":"https://est.example.com/.well-known/est","environment":"`+env+`"}`), 0o444)
	_ = hex.EncodeToString(sum[:])

	return factoryDir, pubKeyPath, bootRecordPath, ifaceMapPath, hostCfgPath
}

func TestPKI2ClientVerifyFactoryCLI(t *testing.T) {
	factoryDir, pubKeyPath, bootRecordPath, ifaceMapPath, hostCfgPath := setupCLITestEnv(t, "production")
	insp := stubInspector{hw: pki2.HardwareIdentity{
		WANMAC:      "08:97:98:ee:b4:50",
		WANPCI:      "0000:02:00.0",
		WANDriver:   "igc",
		ChassisUUID: "11111111-2222-3333-4444-555555555555",
		BootID:      "boot-1",
	}}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--mode", "verify-factory",
		"--factory-dir", factoryDir,
		"--manufacturing-pubkey", pubKeyPath,
		"--boot-record", bootRecordPath,
		"--interface-map", ifaceMapPath,
		"--host-config", hostCfgPath,
		"--wan-pci", "0000:02:00.0",
		"--skip-ownership-check",
		"--output", "json",
	}, &stdout, &stderr, insp)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
	}

	var res pki2.FactoryVerificationResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode json stdout: %v", err)
	}
	if res.Serial != "089798eeb450" || !res.HardwareVerified {
		t.Fatalf("unexpected CLI result: %+v", res)
	}

	// Production host config cannot be bypassed via --env development.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--mode", "verify-factory",
		"--factory-dir", factoryDir,
		"--manufacturing-pubkey", pubKeyPath,
		"--boot-record", bootRecordPath,
		"--interface-map", ifaceMapPath,
		"--host-config", hostCfgPath,
		"--env", "development",
		"--wan-pci", "0000:02:00.0",
		"--skip-ownership-check",
	}, &stdout, &stderr, insp)
	if code == 0 || !strings.Contains(stderr.String(), pki2.ErrCodeEnvironmentMismatch) {
		t.Fatalf("expected environment mismatch rejection, got code=%d stderr=%s", code, stderr.String())
	}

	// Missing mode fails with exit code 2.
	stdout.Reset()
	stderr.Reset()
	if code := run(nil, &stdout, &stderr, insp); code != 2 {
		t.Fatalf("expected exit 2 for missing --mode, got %d", code)
	}
}

func TestPKI2ClientValidateConfigCLI(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "config.json")
	_ = os.WriteFile(validPath, []byte(`{"est_url":"https://est.qa.example/.well-known/est","environment":"qa"}`), 0o444)

	var stdout, stderr bytes.Buffer
	code := run([]string{"--mode", "validate-config", "--host-config", validPath, "--output", "json"}, &stdout, &stderr, stubInspector{})
	if code != 0 {
		t.Fatalf("validate-config valid failed: code=%d stderr=%s", code, stderr.String())
	}
	var cfg pki2.PKI2Config
	if err := json.Unmarshal(stdout.Bytes(), &cfg); err != nil {
		t.Fatalf("decode validate-config JSON: %v", err)
	}
	if cfg.ESTURL != "https://est.qa.example/.well-known/est" || cfg.Environment != pki2.EnvQA {
		t.Fatalf("unexpected validate-config result: %+v", cfg)
	}

	// Absent config -> fails closed (non-zero exit)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--mode", "validate-config", "--host-config", filepath.Join(dir, "missing.json"), "--output", "json"}, &stdout, &stderr, stubInspector{})
	if code == 0 {
		t.Fatal("expected validate-config to fail closed on missing config")
	}

	// Legacy enabled:false config -> rejected (non-zero exit)
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, []byte(`{"enabled":false,"est_url":"https://est.example.com"}`), 0o444)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--mode", "validate-config", "--host-config", badPath, "--output", "json"}, &stdout, &stderr, stubInspector{})
	if code == 0 {
		t.Fatal("expected validate-config to reject enabled field")
	}

	// Build-asset validation: valid ECDSA P-256 key passes, RSA & P-384 fail.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256: %v", err)
	}
	p256DER, _ := x509.MarshalPKIXPublicKey(&p256Key.PublicKey)
	p256Path := filepath.Join(dir, "mfg_p256.pub")
	_ = os.WriteFile(p256Path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p256DER}), 0o444)

	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--mode", "validate-config",
		"--host-config", validPath,
		"--manufacturing-pubkey", p256Path,
		"--validate-manufacturing-pubkey",
	}, &stdout, &stderr, stubInspector{})
	if code != 0 {
		t.Fatalf("expected valid P-256 manufacturing key to pass, got code=%d stderr=%s", code, stderr.String())
	}

	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKIXPublicKey(&p384Key.PublicKey)
	p384Path := filepath.Join(dir, "mfg_p384.pub")
	_ = os.WriteFile(p384Path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p384DER}), 0o444)

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	rsaPath := filepath.Join(dir, "mfg_rsa.pub")
	_ = os.WriteFile(rsaPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER}), 0o444)

	for _, badKeyPath := range []string{p384Path, rsaPath, filepath.Join(dir, "missing.pub")} {
		stdout.Reset()
		stderr.Reset()
		code = run([]string{
			"--mode", "validate-config",
			"--host-config", validPath,
			"--manufacturing-pubkey", badKeyPath,
			"--validate-manufacturing-pubkey",
		}, &stdout, &stderr, stubInspector{})
		if code == 0 {
			t.Fatalf("expected invalid/non-P256 manufacturing key %s to be rejected", badKeyPath)
		}
	}
}

func TestPKI2ClientVerifyOperationalCLI(t *testing.T) {
	factoryDir, _, _, _, hostCfgPath := setupCLITestEnv(t, "production")
	deviceDir := filepath.Join(t.TempDir(), "device-certs")
	_ = os.MkdirAll(deviceDir, 0o755)

	// Invalid dummy files must fail with non-zero exit code.
	_ = os.WriteFile(filepath.Join(deviceDir, "operational.pem"), []byte("cert"), 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "key.pem"), []byte("key"), 0o600)
	_ = os.WriteFile(filepath.Join(deviceDir, "operational.ca"), []byte("ca"), 0o644)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--mode", "verify-operational",
		"--factory-dir", factoryDir,
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--output", "json",
	}, &stdout, &stderr, stubInspector{})
	if code == 0 {
		t.Fatalf("expected verify-operational to reject dummy files, stdout=%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "OPERATIONAL_VERIFICATION_FAILED") {
		t.Fatalf("expected OPERATIONAL_VERIFICATION_FAILED on stderr, got: %s", stderr.String())
	}

	// Sign a valid operational certificate chaining to factory birth.ca.
	now := time.Now().UTC()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "OpenLAN Root CA", Organization: []string{"OpenLAN"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(25, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	_ = os.Chmod(filepath.Join(factoryDir, "birth.ca"), 0o644)
	if err := os.WriteFile(filepath.Join(factoryDir, "birth.ca"), caPEM, 0o644); err != nil {
		t.Fatalf("write birth.ca: %v", err)
	}

	opKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "089798eeb450", Organization: []string{"OpenLAN"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	opDER, _ := x509.CreateCertificate(rand.Reader, opTmpl, caCert, &opKey.PublicKey, caKey)
	opPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: opDER})
	opKeyDER, _ := x509.MarshalECPrivateKey(opKey)
	opKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: opKeyDER})

	_ = os.WriteFile(filepath.Join(deviceDir, "operational.pem"), opPEM, 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "key.pem"), opKeyPEM, 0o600)
	_ = os.WriteFile(filepath.Join(deviceDir, "operational.ca"), caPEM, 0o644)

	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--mode", "verify-operational",
		"--factory-dir", factoryDir,
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--output", "json",
	}, &stdout, &stderr, stubInspector{})
	if code != 0 {
		t.Fatalf("expected valid operational credentials to pass verify-operational, got code=%d stderr=%s", code, stderr.String())
	}
	var res pki2.OperationalVerificationResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal verify-operational JSON: %v", err)
	}
	if res.Serial != "089798eeb450" {
		t.Fatalf("unexpected serial in result: %+v", res)
	}
}

func TestPKI2ClientStatusCLI(t *testing.T) {
	dir := t.TempDir()
	localPath := filepath.Join(dir, "local-state.json")
	cloudPath := filepath.Join(dir, "cloud-state.json")
	_ = os.WriteFile(localPath, []byte(`{"state":"READY","vyos":"reachable","nats":"ready"}`), 0o644)
	_ = os.WriteFile(cloudPath, []byte(`{"state":"ENROLLMENT_PENDING","last_error":"EST unavailable","next_retry":"2026-12-22T12:05:00Z"}`), 0o644)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--mode", "status",
		"--local-state", localPath,
		"--cloud-state", cloudPath,
		"--output", "text",
	}, &stdout, &stderr, stubInspector{})
	if code != 0 {
		t.Fatalf("expected status text mode exit 0, got %d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "Local state: READY") || !strings.Contains(out, "Cloud state: ENROLLMENT_PENDING") || !strings.Contains(out, "last_error: EST unavailable") {
		t.Fatalf("unexpected status text output:\n%s", out)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--mode", "status",
		"--local-state", localPath,
		"--cloud-state", cloudPath,
		"--output", "json",
	}, &stdout, &stderr, stubInspector{})
	if code != 0 {
		t.Fatalf("expected status json mode exit 0, got %d stderr=%s", code, stderr.String())
	}
	var rep pki2.StatusReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal status JSON: %v", err)
	}
	if rep.LocalState.State != "READY" || rep.CloudState.State != pki2.CloudStateEnrollmentPending {
		t.Fatalf("unexpected status report: %+v", rep)
	}
}

func TestPKI2ClientCheckExpiryAuditOnly(t *testing.T) {
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	hostCfgPath := filepath.Join(dir, "config.json")
	journalPath := filepath.Join(dir, "credential-generation.json")
	if err := os.MkdirAll(deviceDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	_ = os.WriteFile(hostCfgPath, []byte(`{"est_url":"https://est.example.com/.well-known/est","environment":"production"}`), 0o444)

	writeLeaf := func(notBefore, notAfter time.Time) {
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Test CA"},
			NotBefore:             time.Now().Add(-24 * time.Hour),
			NotAfter:              time.Now().AddDate(5, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		caCert, _ := x509.ParseCertificate(caDER)

		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "089798eeb450"},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		_ = os.WriteFile(filepath.Join(deviceDir, "operational.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o644)
	}

	// 1. Fresh cert + pending FILES_INSTALLED journal -> must NOT return OK (exit 1).
	writeLeaf(time.Now().Add(-time.Hour), time.Now().AddDate(2, 0, 0))
	_ = os.WriteFile(journalPath, []byte(`{"state":"FILES_INSTALLED","generation":"002","previous_generation":"001","participants":["operational.pem"]}`), 0o600)
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--mode", "check-expiry",
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--journal-file", journalPath,
	}, &stdout, &stderr, stubInspector{})
	if code == 0 || !strings.Contains(stderr.String(), "PENDING_ROTATION") {
		t.Fatalf("expected PENDING_ROTATION non-zero exit, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 2. Expiring cert + COMMITTED journal -> reports RENEWAL_DUE and exits non-zero without rotating.
	writeLeaf(time.Now().Add(-360*24*time.Hour), time.Now().Add(5*24*time.Hour))
	_ = os.WriteFile(journalPath, []byte(`{"state":"COMMITTED","generation":"002","participants":["operational.pem"]}`), 0o600)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--mode", "check-expiry",
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--journal-file", journalPath,
	}, &stdout, &stderr, stubInspector{})
	if code == 0 || !strings.Contains(stdout.String(), "RENEWAL_DUE") {
		t.Fatalf("expected RENEWAL_DUE non-zero exit, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 3. Fresh cert + COMMITTED journal -> returns 0 OK.
	writeLeaf(time.Now().Add(-time.Hour), time.Now().AddDate(2, 0, 0))
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--mode", "check-expiry",
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--journal-file", journalPath,
	}, &stdout, &stderr, stubInspector{})
	if code != 0 || !strings.Contains(stdout.String(), "OK:") {
		t.Fatalf("expected OK exit 0, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestRecoverRotationUsesCustomJournalFile(t *testing.T) {
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	_ = os.MkdirAll(filepath.Join(deviceDir, "generations", "001"), 0o755)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "001", "operational.pem"), []byte("cert-v1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "001", "operational.ca"), []byte("ca-v1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "generations", "001", "key.pem"), []byte("key-v1\n"), 0o600)
	_ = os.Symlink("generations/001", filepath.Join(deviceDir, "current"))

	customJournal := filepath.Join(dir, "custom-journal.json")
	_ = os.WriteFile(customJournal, []byte(`{"state":"FILES_INSTALLED","generation":"002","previous_generation":"001","participants":["operational.pem","operational.ca","key.pem"]}`), 0o600)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--mode", "recover-rotation",
		"--device-certs-dir", deviceDir,
		"--journal-file", customJournal,
	}, &stdout, &stderr, stubInspector{})
	if code != 0 {
		t.Fatalf("expected recover-rotation with custom --journal-file to succeed, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	raw, err := os.ReadFile(customJournal)
	if err != nil {
		t.Fatalf("read custom journal: %v", err)
	}
	if !strings.Contains(string(raw), "ROLLBACK_COMPLETED") {
		t.Fatalf("expected custom journal updated to ROLLBACK_COMPLETED, got %s", string(raw))
	}
}

func TestCheckExpiryExpiredCertRoutesToLifecycle(t *testing.T) {
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	hostCfgPath := filepath.Join(dir, "config.json")
	journalPath := filepath.Join(dir, "operational-rotation.json")
	rebootPath := filepath.Join(dir, "reboot-required")
	if err := os.WriteFile(hostCfgPath, []byte(`{"environment":"production","est_url":"https://est.example.com/.well-known/est"}`), 0o644); err != nil {
		t.Fatalf("write host config: %v", err)
	}
	// Write an already-expired operational cert.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "089798eeb450"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	genDir := filepath.Join(deviceDir, "generations", "001")
	_ = os.MkdirAll(genDir, 0o755)
	_ = os.WriteFile(filepath.Join(genDir, "operational.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.Symlink("generations/001", filepath.Join(deviceDir, "current"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "operational.pem"))

	// Seed stale pending-reenroll.json that must be cleared on handoff.
	stalePending := filepath.Join(deviceDir, pki2.PendingReenrollFileName)
	_ = os.WriteFile(stalePending, []byte(`{"serial":"089798eeb450"}`), 0o600)

	// Fake systemctl to capture lifecycle request.
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	logFile := filepath.Join(dir, "systemctl.log")
	fakeSystemctl := filepath.Join(binDir, "systemctl")
	_ = os.WriteFile(fakeSystemctl, []byte("#!/bin/sh\necho \"$*\" >> \""+logFile+"\"\n"), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--mode", "check-expiry",
		"--rotate",
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--journal-file", journalPath,
		"--reboot-required", rebootPath,
	}, &stdout, &stderr, stubInspector{})
	if code != 0 || !strings.Contains(stdout.String(), "CERT_EXPIRED_LIFECYCLE_REQUESTED") {
		t.Fatalf("expected CERT_EXPIRED_LIFECYCLE_REQUESTED exit 0, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if _, err := os.Stat(stalePending); !os.IsNotExist(err) {
		t.Fatalf("expected stale pending-reenroll.json cleared, got err=%v", err)
	}
	called, err := os.ReadFile(logFile)
	if err != nil || !strings.Contains(string(called), "start --no-block olg-pki2.service") {
		t.Fatalf("expected systemctl start --no-block olg-pki2.service, got %q (err=%v)", string(called), err)
	}

	// When systemctl exits 1, check-expiry --rotate must report failure and exit nonzero
	// instead of printing CERT_EXPIRED_LIFECYCLE_REQUESTED.
	_ = os.WriteFile(fakeSystemctl, []byte("#!/bin/sh\necho 'Failed to start olg-pki2.service' >&2\nexit 1\n"), 0o755)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--mode", "check-expiry",
		"--rotate",
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--journal-file", journalPath,
		"--reboot-required", rebootPath,
	}, &stdout, &stderr, stubInspector{})
	if code == 0 {
		t.Fatalf("expected nonzero exit when systemctl fails, got stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), "CERT_EXPIRED_LIFECYCLE_REQUESTED") {
		t.Fatalf("must not report CERT_EXPIRED_LIFECYCLE_REQUESTED when systemctl fails, got stdout=%q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "Failed to start olg-pki2.service") {
		t.Fatalf("expected systemctl failure reason on stderr, got %q", stderr.String())
	}
}

func TestCheckExpiryPreparedRecoveryAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	hostCfgPath := filepath.Join(dir, "config.json")
	journalPath := filepath.Join(dir, "operational-rotation.json")
	lockPath := filepath.Join(dir, "lifecycle.lock")
	rebootPath := filepath.Join(dir, "reboot-required")
	if err := os.WriteFile(hostCfgPath, []byte(`{"environment":"production","est_url":"https://est.example.com/.well-known/est"}`), 0o644); err != nil {
		t.Fatalf("write host config: %v", err)
	}

	writeGen := func(name string, notBefore, notAfter time.Time) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "089798eeb450"},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
		genDir := filepath.Join(deviceDir, "generations", name)
		_ = os.MkdirAll(genDir, 0o755)
		_ = os.WriteFile(filepath.Join(genDir, "operational.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		_ = os.WriteFile(filepath.Join(genDir, "operational.ca"), []byte("ca-"+name+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(genDir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	}
	// gen1 (restored target) is expired; gen2 (abandoned candidate) is active via current symlink.
	writeGen("001", time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	writeGen("002", time.Now().Add(-time.Hour), time.Now().Add(180*24*time.Hour))
	_ = os.Symlink("generations/002", filepath.Join(deviceDir, "current"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "operational.pem"))
	_ = os.Symlink("current/operational.ca", filepath.Join(deviceDir, "operational.ca"))
	_ = os.Symlink("current/key.pem", filepath.Join(deviceDir, "key.pem"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "cert.pem"))
	_ = os.Symlink("current/operational.ca", filepath.Join(deviceDir, "ca.pem"))

	_ = os.WriteFile(journalPath, []byte(`{"state":"PREPARED","generation":"002","previous_generation":"001","participants":["operational.pem","operational.ca","key.pem"]}`), 0o600)
	stalePending := filepath.Join(deviceDir, pki2.PendingReenrollFileName)
	_ = os.WriteFile(stalePending, []byte(`{"serial":"089798eeb450"}`), 0o600)

	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	logFile := filepath.Join(dir, "systemctl.log")
	_ = os.WriteFile(filepath.Join(binDir, "systemctl"), []byte("#!/bin/sh\necho \"$*\" >> \""+logFile+"\"\n"), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	// 1. Read-only check-expiry (no --rotate) MUST stay strictly non-mutating.
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--mode", "check-expiry",
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--journal-file", journalPath,
		"--lifecycle-lock", lockPath,
		"--reboot-required", rebootPath,
	}, &stdout, &stderr, stubInspector{})
	if code == 0 || !strings.Contains(stderr.String(), "PENDING_ROTATION") {
		t.Fatalf("read-only check-expiry expected PENDING_ROTATION exit 1, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	target, _ := os.Readlink(filepath.Join(deviceDir, "current"))
	if target != "generations/002" {
		t.Fatalf("read-only check-expiry mutated current symlink to %q", target)
	}
	jRaw, _ := os.ReadFile(journalPath)
	if !strings.Contains(string(jRaw), `"PREPARED"`) {
		t.Fatalf("read-only check-expiry mutated journal: %s", string(jRaw))
	}
	if _, err := os.Stat(stalePending); err != nil {
		t.Fatalf("read-only check-expiry removed pending-reenroll.json: %v", err)
	}

	// 2. check-expiry --rotate recovers abandoned PREPARED to gen1, marks ROLLBACK_COMPLETED,
	//    and because gen1 is expired, clears stale pending-reenroll.json and requests olg-pki2.service.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--mode", "check-expiry",
		"--rotate",
		"--device-certs-dir", deviceDir,
		"--host-config", hostCfgPath,
		"--journal-file", journalPath,
		"--lifecycle-lock", lockPath,
		"--reboot-required", rebootPath,
	}, &stdout, &stderr, stubInspector{})
	if code != 0 || !strings.Contains(stdout.String(), "CERT_EXPIRED_LIFECYCLE_REQUESTED") {
		t.Fatalf("expected CERT_EXPIRED_LIFECYCLE_REQUESTED exit 0, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	target, _ = os.Readlink(filepath.Join(deviceDir, "current"))
	if target != "generations/001" {
		t.Fatalf("expected current restored to generations/001, got %q", target)
	}
	jRaw, _ = os.ReadFile(journalPath)
	if !strings.Contains(string(jRaw), `"ROLLBACK_COMPLETED"`) {
		t.Fatalf("expected journal updated to ROLLBACK_COMPLETED, got %s", string(jRaw))
	}
	if _, err := os.Stat(stalePending); !os.IsNotExist(err) {
		t.Fatalf("expected stale pending-reenroll.json removed, got err=%v", err)
	}
	called, err := os.ReadFile(logFile)
	if err != nil || !strings.Contains(string(called), "start --no-block olg-pki2.service") {
		t.Fatalf("expected systemctl start --no-block olg-pki2.service, got %q (err=%v)", string(called), err)
	}
}
