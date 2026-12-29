package pki2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const FactoryManifestVersion = 1

var (
	// ErrManifestSignature indicates manufacturing key, signature read, or ECDSA verification failure.
	ErrManifestSignature = errors.New("pki2: manifest signature verification failed")
	// ErrManifestInvalid indicates manifest file read, JSON syntax, or schema validation failure.
	ErrManifestInvalid = errors.New("pki2: invalid factory manifest")
)

// ManifestHardware describes the commissioned physical hardware bound to FactoryManifest.
type ManifestHardware struct {
	WANMAC       string   `json:"wan_mac"`
	ChassisUUID  string   `json:"chassis_uuid"`
	MACAddresses []string `json:"mac_addresses,omitempty"`
}

// FactoryManifest represents the signed /etc/olg/factory/manifest.json payload.
type FactoryManifest struct {
	Version                   int              `json:"version"`
	Serial                    string           `json:"serial"`
	Environment               string           `json:"environment"`
	Hardware                  ManifestHardware `json:"hardware"`
	BirthPublicKeyFingerprint string           `json:"birth_public_key_fingerprint"`
}

// LoadManufacturingPublicKey reads and validates the PEM-encoded ECDSA P-256 public key
// used to verify detached factory manifest signatures (e.g. /etc/olg/ca-bundle/manufacturing_root.pub).
func LoadManufacturingPublicKey(path string) (*ecdsa.PublicKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pki2: manufacturing public key path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: read manufacturing public key %q: %w", path, err)
	}
	return ParseManufacturingPublicKeyPEM(data)
}

// ParseManufacturingPublicKeyPEM parses a strict PEM-encoded ECDSA P-256 SubjectPublicKeyInfo key.
func ParseManufacturingPublicKeyPEM(pemData []byte) (*ecdsa.PublicKey, error) {
	block, rest, err := decodeNextPEMBlock(pemData)
	if err != nil {
		return nil, err
	}
	if block == nil {
		return nil, errors.New("pki2: manufacturing public key PEM is empty")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("pki2: manufacturing public key PEM contains unexpected trailing data")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("pki2: unexpected manufacturing public key PEM block type %q (expected PUBLIC KEY)", block.Type)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki2: parse manufacturing public key: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("pki2: unsupported manufacturing public key type %T (expected ECDSA P-256)", pub)
	}
	if ecPub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("pki2: unsupported manufacturing public key curve %q (expected P-256)", ecPub.Curve.Params().Name)
	}
	return ecPub, nil
}

// VerifyManifestSignature verifies an ASN.1 DER ECDSA P-256 SHA-256 signature over exact manifestBytes.
func VerifyManifestSignature(manifestBytes, signatureBytes []byte, publicKey *ecdsa.PublicKey) error {
	if len(manifestBytes) == 0 {
		return errors.New("pki2: manifest bytes are empty")
	}
	if len(signatureBytes) == 0 {
		return errors.New("pki2: manifest signature is empty")
	}
	if publicKey == nil {
		return errors.New("pki2: manufacturing public key is nil")
	}
	if publicKey.Curve != elliptic.P256() {
		return fmt.Errorf("pki2: unsupported manufacturing public key curve %q (expected P-256)", publicKey.Curve.Params().Name)
	}
	digest := sha256.Sum256(manifestBytes)
	if !ecdsa.VerifyASN1(publicKey, digest[:], signatureBytes) {
		return errors.New("pki2: invalid factory manifest signature")
	}
	return nil
}

// LoadFactoryManifest reads raw manifest, signature, and manufacturing public key files,
// verifies the detached ECDSA signature over the exact raw manifest bytes, and parses/validates
// the manifest schema. Returns the parsed manifest and the SHA-256 hex digest of the raw manifest.
func LoadFactoryManifest(manifestPath, signaturePath, publicKeyPath string) (*FactoryManifest, string, error) {
	if strings.TrimSpace(manifestPath) == "" || strings.TrimSpace(signaturePath) == "" {
		return nil, "", fmt.Errorf("%w: manifest and signature paths are required", ErrManifestInvalid)
	}
	pubKey, err := LoadManufacturingPublicKey(publicKeyPath)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrManifestSignature, err)
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, "", fmt.Errorf("%w: read manifest %q: %w", ErrManifestInvalid, manifestPath, err)
	}
	sigBytes, err := os.ReadFile(signaturePath)
	if err != nil {
		return nil, "", fmt.Errorf("%w: read manifest signature %q: %w", ErrManifestSignature, signaturePath, err)
	}
	if err := VerifyManifestSignature(manifestBytes, sigBytes, pubKey); err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrManifestSignature, err)
	}
	manifest, err := ParseFactoryManifest(manifestBytes)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrManifestInvalid, err)
	}
	sum := sha256.Sum256(manifestBytes)
	return manifest, hex.EncodeToString(sum[:]), nil
}

// ParseFactoryManifest strictly decodes and validates manifestBytes, rejecting unknown fields,
// duplicate JSON keys, trailing data, invalid serials/MACs, and malformed fingerprints.
func ParseFactoryManifest(manifestBytes []byte) (*FactoryManifest, error) {
	if len(bytes.TrimSpace(manifestBytes)) == 0 {
		return nil, errors.New("pki2: manifest JSON is empty")
	}
	if err := checkJSONNoDuplicateKeys(manifestBytes); err != nil {
		return nil, fmt.Errorf("pki2: manifest JSON error: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(manifestBytes))
	dec.DisallowUnknownFields()
	var m FactoryManifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("pki2: parse factory manifest JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("pki2: factory manifest contains trailing JSON data")
	}

	if err := validateFactoryManifest(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

func validateFactoryManifest(m *FactoryManifest) error {
	if m.Version != FactoryManifestVersion {
		return fmt.Errorf("pki2: unsupported factory manifest version %d (expected %d)", m.Version, FactoryManifestVersion)
	}
	serial, err := SerialFromMAC(m.Serial)
	if err != nil {
		return fmt.Errorf("pki2: invalid manifest serial (must be valid MAC identity): %w", err)
	}
	m.Serial = serial

	env, err := ParseEnvironment(m.Environment)
	if err != nil {
		return fmt.Errorf("pki2: invalid manifest environment: %w", err)
	}
	m.Environment = string(env)

	wanMAC, err := NormalizeMAC(m.Hardware.WANMAC)
	if err != nil {
		return fmt.Errorf("pki2: invalid manifest hardware.wan_mac: %w", err)
	}
	m.Hardware.WANMAC = wanMAC

	wanSerial, err := SerialFromMAC(wanMAC)
	if err != nil || wanSerial != m.Serial {
		return fmt.Errorf("pki2: manifest serial %q does not match hardware.wan_mac %q", m.Serial, wanMAC)
	}

	if IsPlaceholderDMI(m.Hardware.ChassisUUID) {
		return fmt.Errorf("pki2: invalid or placeholder manifest hardware.chassis_uuid %q", m.Hardware.ChassisUUID)
	}
	m.Hardware.ChassisUUID = strings.TrimSpace(m.Hardware.ChassisUUID)

	for i, mac := range m.Hardware.MACAddresses {
		normMAC, err := NormalizeMAC(mac)
		if err != nil {
			return fmt.Errorf("pki2: invalid manifest hardware.mac_addresses[%d]: %w", i, err)
		}
		m.Hardware.MACAddresses[i] = normMAC
	}

	if err := ValidateFingerprintHex(m.BirthPublicKeyFingerprint); err != nil {
		return fmt.Errorf("pki2: invalid manifest birth_public_key_fingerprint: %w", err)
	}
	return nil
}

// checkJSONNoDuplicateKeys rejects JSON objects with duplicate keys at any nesting depth.
func checkJSONNoDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return checkJSONValueNoDupes(dec, tok)
}

func checkJSONValueNoDupes(dec *json.Decoder, tok json.Token) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("expected JSON object key")
			}
			lowerKey := strings.ToLower(key)
			if prev, dup := seen[lowerKey]; dup {
				return fmt.Errorf("duplicate or case-conflicting JSON key %q (conflicts with %q)", key, prev)
			}
			seen[lowerKey] = key
			vTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := checkJSONValueNoDupes(dec, vTok); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return errors.New("expected closing '}'")
		}
	case '[':
		for dec.More() {
			vTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := checkJSONValueNoDupes(dec, vTok); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return errors.New("expected closing ']'")
		}
	}
	return nil
}
