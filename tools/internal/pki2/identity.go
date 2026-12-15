package pki2

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

const maxSystemSerialLength = 64

// NormalizeSerial normalizes an appliance serial into its canonical lowercase representation.
// It supports both 12-hex WAN MAC identities (with or without ':'/'-' separators, e.g.
// "08:97:98:EE:B4:50" -> "089798eeb450") and general non-MAC system serials documented in
// REQ-OLG-PKI-01.4 (e.g. "9602497672").
func NormalizeSerial(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("pki2: serial cannot be empty")
	}

	if strings.Contains(trimmed, ":") {
		// Colon-separated input is only valid as a 12-hex MAC identity.
		macHex := strings.ToLower(strings.ReplaceAll(trimmed, ":", ""))
		if !isHex12(macHex) {
			return "", fmt.Errorf("pki2: invalid colon-separated MAC serial %q (expected 12 hex characters)", raw)
		}
		return macHex, nil
	}

	dashStripped := strings.ToLower(strings.ReplaceAll(trimmed, "-", ""))
	if isHex12(dashStripped) {
		return dashStripped, nil
	}

	if len(trimmed) > maxSystemSerialLength {
		return "", fmt.Errorf("pki2: serial %q exceeds maximum length of %d characters", raw, maxSystemSerialLength)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		valid := (c >= '0' && c <= '9') ||
			(c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			c == '-' || c == '_' || c == '.'
		if !valid {
			return "", fmt.Errorf("pki2: invalid character %q in serial %q", c, raw)
		}
	}

	return strings.ToLower(trimmed), nil
}

func isHex12(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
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
