package pki2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeHardwareInspector struct {
	hw HardwareIdentity
}

func (f fakeHardwareInspector) Inspect(string) (HardwareIdentity, error) {
	return f.hw, nil
}

type factoryFixture struct {
	root           string
	factoryDir     string
	pubKeyPath     string
	bootRecordPath string
	ifaceMapPath   string
	now            time.Time
	ca             *testCA
	mfgPriv        *ecdsa.PrivateKey
	leafKey        crypto.Signer
	leafPEM        []byte
	manifest       FactoryManifest
	inspector      fakeHardwareInspector
}

func newFactoryFixture(t *testing.T, useECDSA bool, env string) *factoryFixture {
	t.Helper()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	factoryDir := filepath.Join(root, "factory")
	caBundleDir := filepath.Join(root, "ca-bundle")
	if err := os.MkdirAll(factoryDir, 0o755); err != nil {
		t.Fatalf("mkdir factory: %v", err)
	}
	if err := os.MkdirAll(caBundleDir, 0o755); err != nil {
		t.Fatalf("mkdir ca-bundle: %v", err)
	}

	ca := newTestCA(t, "OpenLAN Root CA", useECDSA, nil, now)
	ca.Cert.NotAfter = now.AddDate(25, 0, 0)

	var leafKey crypto.Signer
	var ku x509.KeyUsage
	var sigAlg x509.SignatureAlgorithm
	if useECDSA {
		leafKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ku = x509.KeyUsageDigitalSignature
		sigAlg = x509.ECDSAWithSHA256
	} else {
		leafKey, _ = rsa.GenerateKey(rand.Reader, 2048)
		ku = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		sigAlg = x509.SHA256WithRSA
	}

	leaf, _, leafPEM := newTestLeaf(t, leafSpec{
		CN:           "089798eeb450",
		Organization: []string{"OpenLAN"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(-time.Hour).AddDate(15, 0, 0),
		KeyUsage:     ku,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       sigAlg,
		SignerKey:    leafKey,
		Parent:       ca,
	})

	pubFP, err := PublicKeyFingerprint(leaf)
	if err != nil {
		t.Fatalf("PublicKeyFingerprint: %v", err)
	}

	mfgPriv, mfgPubPEM := generateManufacturingKeyPair(t)
	manifest := FactoryManifest{
		Version:     1,
		Serial:      "089798eeb450",
		Environment: env,
		Hardware: ManifestHardware{
			WANMAC:       "08:97:98:ee:b4:50",
			ChassisUUID:  "11111111-2222-3333-4444-555555555555",
			MACAddresses: []string{"08:97:98:ee:b4:50"},
		},
		BirthPublicKeyFingerprint: pubFP,
	}

	var keyPEM []byte
	switch k := leafKey.(type) {
	case *rsa.PrivateKey:
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	case *ecdsa.PrivateKey:
		der, _ := x509.MarshalECPrivateKey(k)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	}

	writeRO(t, filepath.Join(factoryDir, "birth.crt"), leafPEM, 0o444)
	writeRO(t, filepath.Join(factoryDir, "birth.key"), keyPEM, 0o400)
	writeRO(t, filepath.Join(factoryDir, "birth.ca"), ca.PEM, 0o444)
	writeRO(t, filepath.Join(factoryDir, "serial.txt"), []byte("089798eeb450\n"), 0o444)
	pubKeyPath := filepath.Join(caBundleDir, "manufacturing_root.pub")
	writeRO(t, pubKeyPath, mfgPubPEM, 0o444)

	fx := &factoryFixture{
		root:           root,
		factoryDir:     factoryDir,
		pubKeyPath:     pubKeyPath,
		bootRecordPath: filepath.Join(root, "run/olg/factory-verification.json"),
		ifaceMapPath:   filepath.Join(root, "etc/ucentral/interface_map.json"),
		now:            now,
		ca:             ca,
		mfgPriv:        mfgPriv,
		leafKey:        leafKey,
		leafPEM:        leafPEM,
		manifest:       manifest,
		inspector: fakeHardwareInspector{hw: HardwareIdentity{
			WANMAC:      "08:97:98:ee:b4:50",
			WANPCI:      "0000:02:00.0",
			WANDriver:   "igc",
			ChassisUUID: "11111111-2222-3333-4444-555555555555",
			BootID:      "boot-1",
		}},
	}
	fx.writeSignedManifest(t, manifest)
	return fx
}

func (fx *factoryFixture) writeSignedManifest(t *testing.T, m FactoryManifest) {
	t.Helper()
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	sig := signManifestBytes(t, fx.mfgPriv, raw)
	_ = os.Chmod(filepath.Join(fx.factoryDir, "manifest.json"), 0o644)
	_ = os.Chmod(filepath.Join(fx.factoryDir, "manifest.sig"), 0o644)
	writeRO(t, filepath.Join(fx.factoryDir, "manifest.json"), raw, 0o444)
	writeRO(t, filepath.Join(fx.factoryDir, "manifest.sig"), sig, 0o444)
}

func (fx *factoryFixture) opts(env Environment) FactoryVerificationOptions {
	return FactoryVerificationOptions{
		FactoryDir:              fx.factoryDir,
		ManufacturingPubKeyPath: fx.pubKeyPath,
		BootRecordPath:          fx.bootRecordPath,
		InterfaceMapPath:        fx.ifaceMapPath,
		HostEnvironment:         env,
		WANPCI:                  "0000:02:00.0",
		Inspector:               fx.inspector,
		Now:                     fx.now,
	}
}

func writeRO(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %q: %v", path, err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %q: %v", path, err)
	}
}

func assertFactoryCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with code %q, got nil", wantCode)
	}
	var fe *FactoryError
	if !errors.As(err, &fe) {
		t.Fatalf("expected *FactoryError, got %T (%v)", err, err)
	}
	if fe.Code != wantCode {
		t.Fatalf("FactoryError.Code = %q, want %q (err=%v)", fe.Code, wantCode, err)
	}
}

func TestVerifyFactorySuccessAndVFIORestart(t *testing.T) {
	for _, useECDSA := range []bool{false, true} {
		fx := newFactoryFixture(t, useECDSA, "production")
		res, err := VerifyFactory(fx.opts(EnvProduction))
		if err != nil {
			t.Fatalf("VerifyFactory (ecdsa=%v) failed: %v", useECDSA, err)
		}
		if res.Serial != "089798eeb450" || !res.HardwareVerified || res.VFIORestart {
			t.Fatalf("unexpected cold-boot result: %+v", res)
		}

		// Simulate service restart with WAN NIC bound to vfio-pci.
		fx.inspector.hw.WANDriver = "vfio-pci"
		fx.inspector.hw.WANMAC = ""
		res2, err := VerifyFactory(fx.opts(EnvProduction))
		if err != nil {
			t.Fatalf("VerifyFactory VFIO restart failed: %v", err)
		}
		if !res2.VFIORestart || !res2.HardwareVerified {
			t.Fatalf("expected VFIORestart=true, got %+v", res2)
		}
	}

	// Authorized development CA in development environment passes.
	devFx := newFactoryFixture(t, true, "development")
	if _, err := VerifyFactory(devFx.opts(EnvDevelopment)); err != nil {
		t.Fatalf("development environment failed: %v", err)
	}
}

func TestVerifyFactoryFailureCases(t *testing.T) {
	t.Run("missing birth.crt", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		_ = os.Remove(filepath.Join(fx.factoryDir, "birth.crt"))
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeProvisioningRequired)
	})

	t.Run("symlink rejected", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		crtPath := filepath.Join(fx.factoryDir, "birth.crt")
		_ = os.Remove(crtPath)
		_ = os.Symlink(filepath.Join(fx.factoryDir, "birth.ca"), crtPath)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeFileInvalid)
	})

	t.Run("insecure birth.key mode rejected", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		_ = os.Chmod(filepath.Join(fx.factoryDir, "birth.key"), 0o644)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeFileInvalid)
	})

	t.Run("production host with QA manifest rejected", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "qa")
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeEnvironmentMismatch)
	})

	t.Run("untrusted CA bundle rejected", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		rogue := newTestCA(t, "Rogue CA", false, nil, fx.now)
		caPath := filepath.Join(fx.factoryDir, "birth.ca")
		_ = os.Chmod(caPath, 0o644)
		writeRO(t, caPath, rogue.PEM, 0o444)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeCertInvalid)
	})

	t.Run("mismatched public key fingerprint rejected", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		fx.manifest.BirthPublicKeyFingerprint = "0000000000000000000000000000000000000000000000000000000000000000"
		fx.writeSignedManifest(t, fx.manifest)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeFingerprintMismatch)
	})

	t.Run("invalid manifest signature returns FACTORY_SIGNATURE_INVALID", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		sigPath := filepath.Join(fx.factoryDir, "manifest.sig")
		_ = os.Chmod(sigPath, 0o644)
		writeRO(t, sigPath, []byte("bad-signature"), 0o444)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeSignatureInvalid)
	})

	t.Run("signed malformed manifest returns FACTORY_MANIFEST_INVALID", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		raw := []byte(`{"version":99}`)
		sig := signManifestBytes(t, fx.mfgPriv, raw)
		mPath := filepath.Join(fx.factoryDir, "manifest.json")
		sPath := filepath.Join(fx.factoryDir, "manifest.sig")
		_ = os.Chmod(mPath, 0o644)
		_ = os.Chmod(sPath, 0o644)
		writeRO(t, mPath, raw, 0o444)
		writeRO(t, sPath, sig, 0o444)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeManifestInvalid)
	})

	t.Run("VFIO bound without boot record rejected", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		fx.inspector.hw.WANDriver = "vfio-pci"
		fx.inspector.hw.WANMAC = ""
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeBootRecordInvalid)
	})

	t.Run("runtime interface_map.json conflict triggers IDENTITY_TAMPER_DETECTED and writes no boot record", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		writeRO(t, fx.ifaceMapPath, []byte(`{"serial":"aabbccddeeff"}`), 0o644)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeIdentityTamperDetected)
		if _, statErr := os.Stat(fx.bootRecordPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected no boot verification record to be written on failure (statErr=%v)", statErr)
		}
	})

	t.Run("non-MAC serial.txt rejected", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		sPath := filepath.Join(fx.factoryDir, "serial.txt")
		_ = os.Chmod(sPath, 0o644)
		writeRO(t, sPath, []byte("9602497672\n"), 0o444)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeManifestInvalid)
	})

	t.Run("mismatched private key with valid cert returns FACTORY_KEY_MISMATCH", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
		otherPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(otherKey)})
		kPath := filepath.Join(fx.factoryDir, "birth.key")
		_ = os.Chmod(kPath, 0o600)
		writeRO(t, kPath, otherPEM, 0o400)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeKeyMismatch)
	})

	t.Run("invalid cert with matching key returns FACTORY_CERT_INVALID", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		rsaKey := fx.leafKey.(*rsa.PrivateKey)
		badOrgLeaf, _, badOrgPEM := newTestLeaf(t, leafSpec{
			CN:           "089798eeb450",
			Organization: []string{"Rogue Org"},
			NotBefore:    fx.now.Add(-time.Hour),
			NotAfter:     fx.now.Add(-time.Hour).AddDate(15, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			SigAlg:       x509.SHA256WithRSA,
			SignerKey:    rsaKey,
			Parent:       fx.ca,
		})
		pubFP, _ := PublicKeyFingerprint(badOrgLeaf)
		fx.manifest.BirthPublicKeyFingerprint = pubFP
		fx.writeSignedManifest(t, fx.manifest)
		cPath := filepath.Join(fx.factoryDir, "birth.crt")
		_ = os.Chmod(cPath, 0o644)
		writeRO(t, cPath, badOrgPEM, 0o444)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeCertInvalid)
	})

	t.Run("invalid cert AND mismatched key preserves FACTORY_CERT_INVALID without masking", func(t *testing.T) {
		fx := newFactoryFixture(t, false, "production")
		rsaKey := fx.leafKey.(*rsa.PrivateKey)
		_, _, badOrgPEM := newTestLeaf(t, leafSpec{
			CN:           "089798eeb450",
			Organization: []string{"Rogue Org"},
			NotBefore:    fx.now.Add(-time.Hour),
			NotAfter:     fx.now.Add(-time.Hour).AddDate(15, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			SigAlg:       x509.SHA256WithRSA,
			SignerKey:    rsaKey,
			Parent:       fx.ca,
		})
		otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
		otherPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(otherKey)})
		cPath := filepath.Join(fx.factoryDir, "birth.crt")
		kPath := filepath.Join(fx.factoryDir, "birth.key")
		_ = os.Chmod(cPath, 0o644)
		_ = os.Chmod(kPath, 0o600)
		writeRO(t, cPath, badOrgPEM, 0o444)
		writeRO(t, kPath, otherPEM, 0o400)
		_, err := VerifyFactory(fx.opts(EnvProduction))
		assertFactoryCode(t, err, ErrCodeCertInvalid)
	})
}

func TestFactoryVerificationHelpers(t *testing.T) {
	fx := newFactoryFixture(t, true, "production")
	paths := resolveFactoryPaths(fx.opts(EnvProduction))

	if err := validateFactoryFiles(paths, false); err != nil {
		t.Fatalf("validateFactoryFiles: %v", err)
	}

	manifest, manifestSHA, err := authenticateManifest(paths.manifest, paths.manifestSig, paths.pubKey)
	if err != nil {
		t.Fatalf("authenticateManifest: %v", err)
	}

	hostEnv, err := verifyFactoryIdentity(manifest, EnvProduction, paths.serial)
	if err != nil || hostEnv != EnvProduction {
		t.Fatalf("verifyFactoryIdentity: env=%q err=%v", hostEnv, err)
	}

	if err := verifyBirthCredentials(paths, manifest, hostEnv, fx.now); err != nil {
		t.Fatalf("verifyBirthCredentials: %v", err)
	}

	vfioRestart, pending, err := verifyFactoryHardware(manifest, manifestSHA, "0000:02:00.0", paths.bootRecord, false, fx.inspector)
	if err != nil || vfioRestart || pending == nil {
		t.Fatalf("verifyFactoryHardware cold boot: vfio=%v pending=%v err=%v", vfioRestart, pending, err)
	}
}
