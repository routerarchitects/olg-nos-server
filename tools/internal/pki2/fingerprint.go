package pki2

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
)

// CertificateFingerprint computes the 64-char lowercase hex SHA-256 digest of cert.Raw.
func CertificateFingerprint(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("pki2: certificate is nil")
	}
	if len(cert.Raw) == 0 {
		return "", errors.New("pki2: certificate raw DER bytes are empty")
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// PublicKeyFingerprint computes the 64-char lowercase hex SHA-256 digest of the
// DER-encoded SubjectPublicKeyInfo (x509.MarshalPKIXPublicKey) for cert.PublicKey.
func PublicKeyFingerprint(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("pki2: certificate is nil")
	}
	if cert.PublicKey == nil {
		return "", errors.New("pki2: certificate public key is nil")
	}
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return "", fmt.Errorf("pki2: marshal certificate public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateFingerprintHex checks that fp is a 64-character lowercase hexadecimal SHA-256 string.
func ValidateFingerprintHex(fp string) error {
	if len(fp) != 64 {
		return fmt.Errorf("pki2: invalid SHA-256 fingerprint length %d (expected 64 lowercase hex chars)", len(fp))
	}
	for i := 0; i < len(fp); i++ {
		c := fp[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("pki2: invalid SHA-256 fingerprint character %q (expected lowercase hex)", c)
		}
	}
	return nil
}
