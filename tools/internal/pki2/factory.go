package pki2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	DefaultFactoryDir             = "/etc/olg/factory"
	DefaultManufacturingPubKey    = "/etc/olg/ca-bundle/manufacturing_root.pub"
	DefaultBootVerificationRecord = "/run/olg/factory-verification.json"
	DefaultInterfaceMapPath       = "/etc/ucentral/interface_map.json"
)

// Structured Phase 2 factory verification error codes.
const (
	ErrCodeProvisioningRequired   = "FACTORY_PROVISIONING_REQUIRED"
	ErrCodeFileInvalid            = "FACTORY_FILE_INVALID"
	ErrCodeManifestInvalid        = "FACTORY_MANIFEST_INVALID"
	ErrCodeSignatureInvalid       = "FACTORY_SIGNATURE_INVALID"
	ErrCodeTrustMismatch          = "FACTORY_TRUST_MISMATCH"
	ErrCodeEnvironmentMismatch    = "FACTORY_ENVIRONMENT_MISMATCH"
	ErrCodeCertInvalid            = "FACTORY_CERT_INVALID"
	ErrCodeKeyMismatch            = "FACTORY_KEY_MISMATCH"
	ErrCodeFingerprintMismatch    = "FACTORY_FINGERPRINT_MISMATCH"
	ErrCodeHardwareMismatch       = "FACTORY_HARDWARE_MISMATCH"
	ErrCodeBootRecordInvalid      = "FACTORY_BOOT_RECORD_INVALID"
	ErrCodeIdentityTamperDetected = "IDENTITY_TAMPER_DETECTED"
)

// FactoryError wraps an error with a structured Phase 2 failure code.
type FactoryError struct {
	Code string
	Err  error
}

func (e *FactoryError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err == nil {
		return e.Code
	}
	return fmt.Sprintf("%s: %v", e.Code, e.Err)
}

func (e *FactoryError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func newFactoryError(code string, err error) error {
	return &FactoryError{Code: code, Err: err}
}

// FactoryVerificationOptions configures VerifyFactory.
type FactoryVerificationOptions struct {
	FactoryDir              string
	ManufacturingPubKeyPath string
	BootRecordPath          string
	InterfaceMapPath        string
	HostEnvironment         Environment
	WANPCI                  string
	Inspector               HardwareInspector
	CheckOwnership          bool
	Now                     time.Time
}

// FactoryVerificationResult describes the verified appliance factory identity (without secrets).
type FactoryVerificationResult struct {
	Serial              string `json:"serial"`
	Environment         string `json:"environment"`
	ManifestFingerprint string `json:"manifest_sha256"`
	HardwareVerified    bool   `json:"hardware_verified"`
	VFIORestart         bool   `json:"vfio_restart"`
}

// VerifyFactory executes the full Phase 2 REQ-OLG-MFG-02 verification pipeline.
func VerifyFactory(opts FactoryVerificationOptions) (*FactoryVerificationResult, error) {
	factoryDir := opts.FactoryDir
	if strings.TrimSpace(factoryDir) == "" {
		factoryDir = DefaultFactoryDir
	}
	pubKeyPath := opts.ManufacturingPubKeyPath
	if strings.TrimSpace(pubKeyPath) == "" {
		pubKeyPath = DefaultManufacturingPubKey
	}
	bootRecordPath := opts.BootRecordPath
	if strings.TrimSpace(bootRecordPath) == "" {
		bootRecordPath = DefaultBootVerificationRecord
	}
	ifaceMapPath := opts.InterfaceMapPath
	if strings.TrimSpace(ifaceMapPath) == "" {
		ifaceMapPath = DefaultInterfaceMapPath
	}
	inspector := opts.Inspector
	if inspector == nil {
		inspector = SysfsHardwareInspector{}
	}

	birthCrtPath := filepath.Join(factoryDir, "birth.crt")
	birthKeyPath := filepath.Join(factoryDir, "birth.key")
	birthCAPath := filepath.Join(factoryDir, "birth.ca")
	serialPath := filepath.Join(factoryDir, "serial.txt")
	manifestPath := filepath.Join(factoryDir, "manifest.json")
	manifestSigPath := filepath.Join(factoryDir, "manifest.sig")

	// 1. Validate factory paths, file types, permissions, and optional root ownership.
	requiredFiles := []struct {
		path      string
		isPrivate bool
	}{
		{path: birthCrtPath},
		{path: birthKeyPath, isPrivate: true},
		{path: birthCAPath},
		{path: serialPath},
		{path: manifestPath},
		{path: manifestSigPath},
		{path: pubKeyPath},
	}
	for _, f := range requiredFiles {
		if err := validateFactoryFile(f.path, f.isPrivate, opts.CheckOwnership); err != nil {
			return nil, err
		}
	}

	// 2. Authenticate manifest using trusted manufacturing public key.
	pubKey, err := LoadManufacturingPublicKey(pubKeyPath)
	if err != nil {
		return nil, newFactoryError(ErrCodeSignatureInvalid, err)
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, newFactoryError(ErrCodeManifestInvalid, err)
	}
	sigBytes, err := os.ReadFile(manifestSigPath)
	if err != nil {
		return nil, newFactoryError(ErrCodeSignatureInvalid, err)
	}
	if err := VerifyManifestSignature(manifestBytes, sigBytes, pubKey); err != nil {
		return nil, newFactoryError(ErrCodeSignatureInvalid, err)
	}
	manifest, err := ParseFactoryManifest(manifestBytes)
	if err != nil {
		return nil, newFactoryError(ErrCodeManifestInvalid, err)
	}
	manifestSum := sha256.Sum256(manifestBytes)
	manifestSHA := hex.EncodeToString(manifestSum[:])

	// 3. Validate host environment against signed manifest environment.
	hostEnv, err := ParseEnvironment(string(opts.HostEnvironment))
	if err != nil {
		return nil, newFactoryError(ErrCodeEnvironmentMismatch, err)
	}
	manifestEnv, err := ParseEnvironment(manifest.Environment)
	if err != nil {
		return nil, newFactoryError(ErrCodeEnvironmentMismatch, err)
	}
	if hostEnv != manifestEnv {
		return nil, newFactoryError(
			ErrCodeEnvironmentMismatch,
			fmt.Errorf("host environment %q does not match signed manifest environment %q", hostEnv, manifestEnv),
		)
	}

	// 4. Verify serial.txt matches authenticated manifest serial.
	serialBytes, err := os.ReadFile(serialPath)
	if err != nil {
		return nil, newFactoryError(ErrCodeFileInvalid, err)
	}
	fileSerial, err := NormalizeSerial(string(serialBytes))
	if err != nil {
		return nil, newFactoryError(ErrCodeManifestInvalid, fmt.Errorf("invalid serial.txt: %w", err))
	}
	if fileSerial != manifest.Serial {
		return nil, newFactoryError(
			ErrCodeIdentityTamperDetected,
			fmt.Errorf("serial.txt %q does not match signed manifest serial %q", fileSerial, manifest.Serial),
		)
	}

	// 5. Load manually provisioned birth.ca for the verified host environment.
	trust, err := LoadCABundle(birthCAPath, hostEnv)
	if err != nil {
		return nil, newFactoryError(ErrCodeTrustMismatch, err)
	}

	// 6. Load Birth Certificate and private key.
	leaf, intermediates, err := LoadCertificateFile(birthCrtPath)
	if err != nil {
		return nil, newFactoryError(ErrCodeCertInvalid, err)
	}
	birthKey, err := LoadPrivateKeyFile(birthKeyPath)
	if err != nil {
		return nil, newFactoryError(ErrCodeKeyMismatch, err)
	}

	// 7. Validate complete Birth credentials using Phase 1 ValidateCredentials.
	if err := ValidateCredentials(CredentialValidationOptions{
		ValidationOptions: ValidationOptions{
			Profile:        ProfileBirth,
			Leaf:           leaf,
			Intermediates:  intermediates,
			Trust:          trust,
			ExpectedSerial: manifest.Serial,
			Now:            opts.Now,
		},
		PrivateKey: birthKey,
	}); err != nil {
		if err := VerifyKeyPairMatch(leaf, birthKey); err != nil {
			return nil, newFactoryError(ErrCodeKeyMismatch, err)
		}
		return nil, newFactoryError(ErrCodeCertInvalid, err)
	}

	// 8. Validate Birth public key fingerprint matches signed manifest.
	pubFP, err := PublicKeyFingerprint(leaf)
	if err != nil {
		return nil, newFactoryError(ErrCodeFingerprintMismatch, err)
	}
	if pubFP != manifest.BirthPublicKeyFingerprint {
		return nil, newFactoryError(
			ErrCodeFingerprintMismatch,
			fmt.Errorf("birth certificate public key fingerprint %q does not match manifest %q", pubFP, manifest.BirthPublicKeyFingerprint),
		)
	}

	// 9. Verify physical hardware identity or same-boot VFIO record.
	hw, err := inspector.Inspect(opts.WANPCI)
	if err != nil {
		return nil, newFactoryError(ErrCodeHardwareMismatch, err)
	}

	vfioRestart := false
	if hw.WANDriver == "vfio-pci" {
		vfioRestart = true
		rec, err := LoadBootVerificationRecord(bootRecordPath)
		if err != nil {
			return nil, newFactoryError(ErrCodeBootRecordInvalid, err)
		}
		if err := VerifyBootRecord(rec, hw, manifestSHA, manifest.Serial); err != nil {
			return nil, newFactoryError(ErrCodeBootRecordInvalid, err)
		}
		hw.WANMAC = rec.WANMAC
		if err := VerifyHardwareIdentity(manifest, hw); err != nil {
			return nil, newFactoryError(ErrCodeHardwareMismatch, err)
		}
	} else {
		if err := VerifyHardwareIdentity(manifest, hw); err != nil {
			return nil, newFactoryError(ErrCodeHardwareMismatch, err)
		}
		normMAC, _ := NormalizeMAC(hw.WANMAC)
		if err := SaveBootVerificationRecord(bootRecordPath, BootVerificationRecord{
			Version:        BootVerificationRecordVersion,
			BootID:         hw.BootID,
			WANPCI:         hw.WANPCI,
			WANMAC:         normMAC,
			ManifestSHA256: manifestSHA,
			Serial:         manifest.Serial,
		}); err != nil {
			return nil, newFactoryError(ErrCodeBootRecordInvalid, err)
		}
	}

	// 10. Check existing runtime interface_map.json does not contradict factory identity.
	if err := verifyInterfaceMapConsistency(ifaceMapPath, manifest.Serial); err != nil {
		return nil, err
	}

	return &FactoryVerificationResult{
		Serial:              manifest.Serial,
		Environment:         manifest.Environment,
		ManifestFingerprint: manifestSHA,
		HardwareVerified:    true,
		VFIORestart:         vfioRestart,
	}, nil
}

func validateFactoryFile(path string, isPrivate, checkOwnership bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newFactoryError(ErrCodeProvisioningRequired, fmt.Errorf("missing required factory file %q", path))
		}
		return newFactoryError(ErrCodeFileInvalid, fmt.Errorf("stat %q: %w", path, err))
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return newFactoryError(ErrCodeFileInvalid, fmt.Errorf("factory file %q cannot be a symlink", path))
	}
	if !info.Mode().IsRegular() {
		return newFactoryError(ErrCodeFileInvalid, fmt.Errorf("factory file %q must be a regular file", path))
	}

	perm := info.Mode().Perm()
	if isPrivate {
		if perm&0o077 != 0 || perm&0o200 != 0 {
			return newFactoryError(ErrCodeFileInvalid, fmt.Errorf("private factory file %q has insecure mode %04o (expected 0400)", path, perm))
		}
	} else {
		if perm&0o222 != 0 {
			return newFactoryError(ErrCodeFileInvalid, fmt.Errorf("factory file %q has writable mode %04o (expected read-only 0444)", path, perm))
		}
	}

	if checkOwnership {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return newFactoryError(ErrCodeFileInvalid, fmt.Errorf("unable to inspect ownership of %q", path))
		}
		if st.Uid != 0 || st.Gid != 0 {
			return newFactoryError(ErrCodeFileInvalid, fmt.Errorf("factory file %q must be owned by root:root (got %d:%d)", path, st.Uid, st.Gid))
		}
	}
	return nil
}

func verifyInterfaceMapConsistency(path, expectedSerial string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return newFactoryError(ErrCodeIdentityTamperDetected, fmt.Errorf("stat interface map %q: %w", path, err))
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return newFactoryError(ErrCodeIdentityTamperDetected, fmt.Errorf("interface map %q must be a regular file", path))
	}
	data, err := os.ReadFile(path)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return newFactoryError(ErrCodeIdentityTamperDetected, fmt.Errorf("unreadable interface map %q", path))
	}
	var parsed struct {
		Serial string `json:"serial"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return newFactoryError(ErrCodeIdentityTamperDetected, fmt.Errorf("invalid interface map JSON %q: %w", path, err))
	}
	if strings.TrimSpace(parsed.Serial) == "" {
		return nil
	}
	norm, err := NormalizeSerial(parsed.Serial)
	if err != nil || norm != expectedSerial {
		return newFactoryError(
			ErrCodeIdentityTamperDetected,
			fmt.Errorf("runtime interface_map.json serial %q conflicts with authenticated factory serial %q", parsed.Serial, expectedSerial),
		)
	}
	return nil
}
