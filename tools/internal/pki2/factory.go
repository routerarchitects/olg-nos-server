package pki2

import (
	"bytes"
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
	DefaultManufacturingPubKey    = "/usr/share/olg/pki2/manufacturing_root.pub"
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

type factoryPaths struct {
	birthCrt    string
	birthKey    string
	birthCA     string
	serial      string
	manifest    string
	manifestSig string
	pubKey      string
	bootRecord  string
	ifaceMap    string
}

func resolveFactoryPaths(opts FactoryVerificationOptions) factoryPaths {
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

	return factoryPaths{
		birthCrt:    filepath.Join(factoryDir, "birth.crt"),
		birthKey:    filepath.Join(factoryDir, "birth.key"),
		birthCA:     filepath.Join(factoryDir, "birth.ca"),
		serial:      filepath.Join(factoryDir, "serial.txt"),
		manifest:    filepath.Join(factoryDir, "manifest.json"),
		manifestSig: filepath.Join(factoryDir, "manifest.sig"),
		pubKey:      pubKeyPath,
		bootRecord:  bootRecordPath,
		ifaceMap:    ifaceMapPath,
	}
}

// VerifyFactory executes the full Phase 2 REQ-OLG-MFG-02 verification pipeline.
func VerifyFactory(opts FactoryVerificationOptions) (*FactoryVerificationResult, error) {
	paths := resolveFactoryPaths(opts)
	inspector := opts.Inspector
	if inspector == nil {
		inspector = SysfsHardwareInspector{}
	}

	if err := validateFactoryFiles(paths, opts.CheckOwnership); err != nil {
		return nil, err
	}

	manifest, manifestSHA, err := authenticateManifest(paths.manifest, paths.manifestSig, paths.pubKey)
	if err != nil {
		return nil, err
	}

	hostEnv, err := verifyFactoryIdentity(manifest, opts.HostEnvironment, paths.serial)
	if err != nil {
		return nil, err
	}

	if err := verifyBirthCredentials(paths, manifest, hostEnv, opts.Now); err != nil {
		return nil, err
	}

	vfioRestart, pendingRecord, err := verifyFactoryHardware(manifest, manifestSHA, opts.WANPCI, paths.bootRecord, opts.CheckOwnership, inspector)
	if err != nil {
		return nil, err
	}

	if err := verifyInterfaceMapConsistency(paths.ifaceMap, manifest.Serial); err != nil {
		return nil, err
	}

	if pendingRecord != nil {
		if err := SaveBootVerificationRecord(paths.bootRecord, *pendingRecord); err != nil {
			return nil, newFactoryError(ErrCodeBootRecordInvalid, err)
		}
	}

	return &FactoryVerificationResult{
		Serial:              manifest.Serial,
		Environment:         manifest.Environment,
		ManifestFingerprint: manifestSHA,
		HardwareVerified:    true,
		VFIORestart:         vfioRestart,
	}, nil
}

func validateFactoryFiles(paths factoryPaths, checkOwnership bool) error {
	requiredFiles := []struct {
		path      string
		isPrivate bool
	}{
		{path: paths.birthCrt},
		{path: paths.birthKey, isPrivate: true},
		{path: paths.birthCA},
		{path: paths.serial},
		{path: paths.manifest},
		{path: paths.manifestSig},
		{path: paths.pubKey},
	}
	for _, f := range requiredFiles {
		if err := validateFactoryFile(f.path, f.isPrivate, checkOwnership); err != nil {
			return err
		}
	}
	return nil
}

func authenticateManifest(manifestPath, sigPath, pubKeyPath string) (*FactoryManifest, string, error) {
	manifest, manifestSHA, err := LoadFactoryManifest(manifestPath, sigPath, pubKeyPath)
	if err != nil {
		if errors.Is(err, ErrManifestSignature) {
			return nil, "", newFactoryError(ErrCodeSignatureInvalid, err)
		}
		return nil, "", newFactoryError(ErrCodeManifestInvalid, err)
	}
	return manifest, manifestSHA, nil
}

func verifyFactoryIdentity(manifest *FactoryManifest, rawHostEnv Environment, serialPath string) (Environment, error) {
	hostEnv, err := ParseEnvironment(string(rawHostEnv))
	if err != nil {
		return "", newFactoryError(ErrCodeEnvironmentMismatch, err)
	}
	manifestEnv, err := ParseEnvironment(manifest.Environment)
	if err != nil {
		return "", newFactoryError(ErrCodeEnvironmentMismatch, err)
	}
	if hostEnv != manifestEnv {
		return "", newFactoryError(
			ErrCodeEnvironmentMismatch,
			fmt.Errorf("host environment %q does not match signed manifest environment %q", hostEnv, manifestEnv),
		)
	}

	serialBytes, err := os.ReadFile(serialPath)
	if err != nil {
		return "", newFactoryError(ErrCodeFileInvalid, err)
	}
	fileSerial, err := SerialFromMAC(string(serialBytes))
	if err != nil {
		return "", newFactoryError(ErrCodeManifestInvalid, fmt.Errorf("invalid serial.txt: %w", err))
	}
	if fileSerial != manifest.Serial {
		return "", newFactoryError(
			ErrCodeIdentityTamperDetected,
			fmt.Errorf("serial.txt %q does not match signed manifest serial %q", fileSerial, manifest.Serial),
		)
	}
	return hostEnv, nil
}

func verifyBirthCredentials(paths factoryPaths, manifest *FactoryManifest, hostEnv Environment, now time.Time) error {
	trust, err := LoadCABundle(paths.birthCA, hostEnv)
	if err != nil {
		return newFactoryError(ErrCodeTrustMismatch, err)
	}
	leaf, intermediates, err := LoadCertificateFile(paths.birthCrt)
	if err != nil {
		return newFactoryError(ErrCodeCertInvalid, err)
	}
	birthKey, err := LoadPrivateKeyFile(paths.birthKey)
	if err != nil {
		return newFactoryError(ErrCodeKeyMismatch, err)
	}

	if err := ValidateCredentials(CredentialValidationOptions{
		ValidationOptions: ValidationOptions{
			Profile:        ProfileBirth,
			Leaf:           leaf,
			Intermediates:  intermediates,
			Trust:          trust,
			ExpectedSerial: manifest.Serial,
			Now:            now,
		},
		PrivateKey: birthKey,
	}); err != nil {
		if errors.Is(err, ErrKeyPairMismatch) {
			return newFactoryError(ErrCodeKeyMismatch, err)
		}
		return newFactoryError(ErrCodeCertInvalid, err)
	}

	pubFP, err := PublicKeyFingerprint(leaf)
	if err != nil {
		return newFactoryError(ErrCodeFingerprintMismatch, err)
	}
	if pubFP != manifest.BirthPublicKeyFingerprint {
		return newFactoryError(
			ErrCodeFingerprintMismatch,
			fmt.Errorf("birth certificate public key fingerprint %q does not match manifest %q", pubFP, manifest.BirthPublicKeyFingerprint),
		)
	}
	return nil
}

func verifyFactoryHardware(manifest *FactoryManifest, manifestSHA, wanPCI, bootRecordPath string, checkOwnership bool, inspector HardwareInspector) (bool, *BootVerificationRecord, error) {
	hw, err := inspector.Inspect(wanPCI)
	if err != nil {
		return false, nil, newFactoryError(ErrCodeHardwareMismatch, err)
	}

	if hw.WANDriver == "vfio-pci" {
		rec, err := LoadBootVerificationRecord(bootRecordPath, checkOwnership)
		if err != nil {
			return true, nil, newFactoryError(ErrCodeBootRecordInvalid, err)
		}
		if err := VerifyBootRecord(rec, hw, manifestSHA, manifest.Serial); err != nil {
			return true, nil, newFactoryError(ErrCodeBootRecordInvalid, err)
		}
		hw.WANMAC = rec.WANMAC
		if err := VerifyHardwareIdentity(manifest, hw); err != nil {
			return true, nil, newFactoryError(ErrCodeHardwareMismatch, err)
		}
		return true, nil, nil
	}

	if err := VerifyHardwareIdentity(manifest, hw); err != nil {
		return false, nil, newFactoryError(ErrCodeHardwareMismatch, err)
	}
	normMAC, _ := NormalizeMAC(hw.WANMAC)
	return false, &BootVerificationRecord{
		Version:        BootVerificationRecordVersion,
		BootID:         hw.BootID,
		WANPCI:         hw.WANPCI,
		WANMAC:         normMAC,
		ManifestSHA256: manifestSHA,
		Serial:         manifest.Serial,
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
	norm, err := SerialFromMAC(parsed.Serial)
	if err != nil || norm != expectedSerial {
		return newFactoryError(
			ErrCodeIdentityTamperDetected,
			fmt.Errorf("runtime interface_map.json serial %q conflicts with authenticated factory serial %q", parsed.Serial, expectedSerial),
		)
	}
	return nil
}
