package pki2

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

// NormalizeSerial converts a WAN MAC or hex serial (e.g. "08:97:98:EE:B4:50" or "089798eeb450")
// into the canonical lowercase 12-character hexadecimal format ("089798eeb450").
func NormalizeSerial(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ToLower(cleaned)

	if len(cleaned) != 12 {
		return "", fmt.Errorf("pki2: invalid serial %q (expected 12 hex characters after normalization, got %d)", raw, len(cleaned))
	}
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return "", fmt.Errorf("pki2: invalid non-hex character %q in serial %q", c, raw)
		}
	}
	return cleaned, nil
}

// VerifyCertificateSerial checks that cert.Subject.CommonName normalizes to expectedSerial.
func VerifyCertificateSerial(cert *x509.Certificate, expectedSerial string) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	want, err := NormalizeSerial(expectedSerial)
	if err != nil {
		return fmt.Errorf("pki2: invalid expected serial: %w", err)
	}
	gotRaw := strings.TrimSpace(cert.Subject.CommonName)
	if gotRaw == "" {
		return errors.New("pki2: certificate Subject CommonName (CN) is empty")
	}
	got, err := NormalizeSerial(gotRaw)
	if err != nil {
		return fmt.Errorf("pki2: invalid certificate CN serial: %w", err)
	}
	if got != want {
		return fmt.Errorf("pki2: certificate CN serial mismatch: got %q, want %q", got, want)
	}
	return nil
}
