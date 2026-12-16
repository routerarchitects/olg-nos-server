package pki2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func generateManufacturingKeyPair(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate manufacturing key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal manufacturing pubkey: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return priv, pubPEM
}

func signManifestBytes(t *testing.T, priv *ecdsa.PrivateKey, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1: %v", err)
	}
	return sig
}

func sampleManifestJSON(fp string) []byte {
	return []byte(`{
  "version": 1,
  "serial": "089798eeb450",
  "environment": "production",
  "hardware": {
    "wan_mac": "08:97:98:ee:b4:50",
    "chassis_uuid": "11111111-2222-3333-4444-555555555555",
    "mac_addresses": ["08:97:98:ee:b4:50", "08:97:98:ee:b4:51"]
  },
  "birth_public_key_fingerprint": "` + fp + `"
}`)
}

func TestLoadAndVerifyFactoryManifest(t *testing.T) {
	priv, pubPEM := generateManufacturingKeyPair(t)
	fp := strings.Repeat("a", 64)
	raw := sampleManifestJSON(fp)
	sig := signManifestBytes(t, priv, raw)

	mPath := writeTempFile(t, "manifest.json", raw)
	sPath := writeTempFile(t, "manifest.sig", sig)
	pPath := writeTempFile(t, "manufacturing_root.pub", pubPEM)

	m, sha, err := LoadFactoryManifest(mPath, sPath, pPath)
	if err != nil {
		t.Fatalf("LoadFactoryManifest: %v", err)
	}
	if m.Serial != "089798eeb450" || m.Environment != "production" {
		t.Fatalf("unexpected parsed manifest: %+v", m)
	}
	if err := ValidateFingerprintHex(sha); err != nil {
		t.Fatalf("manifest SHA-256 invalid: %v", err)
	}

	// Modified manifest after signing must fail with ErrManifestSignature.
	tampered := append(append([]byte{}, raw...), '\n')
	tPath := writeTempFile(t, "tampered.json", tampered)
	if _, _, err := LoadFactoryManifest(tPath, sPath, pPath); !errors.Is(err, ErrManifestSignature) {
		t.Fatalf("expected ErrManifestSignature for modified manifest, got %v", err)
	}

	// Wrong verification key must fail with ErrManifestSignature.
	_, otherPubPEM := generateManufacturingKeyPair(t)
	oPath := writeTempFile(t, "other.pub", otherPubPEM)
	if _, _, err := LoadFactoryManifest(mPath, sPath, oPath); !errors.Is(err, ErrManifestSignature) {
		t.Fatalf("expected ErrManifestSignature for wrong key, got %v", err)
	}

	// Missing manifest file must fail with ErrManifestInvalid.
	if _, _, err := LoadFactoryManifest(filepath.Join(t.TempDir(), "missing.json"), sPath, pPath); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for missing manifest, got %v", err)
	}

	// Valid signature over malformed manifest JSON must fail with ErrManifestInvalid.
	badJSON := []byte(`{"version":99}`)
	badSig := signManifestBytes(t, priv, badJSON)
	badMPath := writeTempFile(t, "bad.json", badJSON)
	badSPath := writeTempFile(t, "bad.sig", badSig)
	if _, _, err := LoadFactoryManifest(badMPath, badSPath, pPath); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for malformed signed manifest, got %v", err)
	}

	// Non-P256 RSA key in manufacturing_root.pub must be rejected.
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaPubDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	rsaPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPubDER})
	if _, err := ParseManufacturingPublicKeyPEM(rsaPubPEM); err == nil {
		t.Fatal("expected non-ECDSA manufacturing public key to fail")
	}
}

func TestParseFactoryManifestRejections(t *testing.T) {
	fp := strings.Repeat("b", 64)
	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: "   "},
		{name: "unsupported version", raw: `{"version":2,"serial":"089798eeb450","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","chassis_uuid":"11111111-2222-3333-4444-555555555555"},"birth_public_key_fingerprint":"` + fp + `"}`},
		{name: "unknown field", raw: `{"version":1,"extra":true,"serial":"089798eeb450","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","chassis_uuid":"11111111-2222-3333-4444-555555555555"},"birth_public_key_fingerprint":"` + fp + `"}`},
		{name: "duplicate key", raw: `{"version":1,"serial":"089798eeb450","serial":"089798eeb450","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","chassis_uuid":"11111111-2222-3333-4444-555555555555"},"birth_public_key_fingerprint":"` + fp + `"}`},
		{name: "case-conflicting duplicate key", raw: `{"version":1,"serial":"089798eeb450","Serial":"089798eeb451","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","chassis_uuid":"11111111-2222-3333-4444-555555555555"},"birth_public_key_fingerprint":"` + fp + `"}`},
		{name: "case-conflicting nested hardware key", raw: `{"version":1,"serial":"089798eeb450","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","WAN_MAC":"08:97:98:ee:b4:51","chassis_uuid":"11111111-2222-3333-4444-555555555555"},"birth_public_key_fingerprint":"` + fp + `"}`},
		{name: "placeholder uuid", raw: `{"version":1,"serial":"089798eeb450","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","chassis_uuid":"Default string"},"birth_public_key_fingerprint":"` + fp + `"}`},
		{name: "non-MAC serial rejected", raw: `{"version":1,"serial":"9602497672","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","chassis_uuid":"11111111-2222-3333-4444-555555555555"},"birth_public_key_fingerprint":"` + fp + `"}`},
		{name: "serial wan_mac mismatch rejected", raw: `{"version":1,"serial":"089798eeb451","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","chassis_uuid":"11111111-2222-3333-4444-555555555555"},"birth_public_key_fingerprint":"` + fp + `"}`},
		{name: "bad fingerprint", raw: `{"version":1,"serial":"089798eeb450","environment":"production","hardware":{"wan_mac":"08:97:98:ee:b4:50","chassis_uuid":"11111111-2222-3333-4444-555555555555"},"birth_public_key_fingerprint":"xyz"}`},
		{name: "trailing json", raw: string(sampleManifestJSON(fp)) + `{}`},
	}
	for _, tc := range cases {
		if _, err := ParseFactoryManifest([]byte(tc.raw)); err == nil {
			t.Fatalf("case %q unexpectedly succeeded", tc.name)
		}
	}
}
