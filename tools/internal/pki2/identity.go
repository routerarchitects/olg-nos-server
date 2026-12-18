package pki2

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

const maxSystemSerialLength = 64

// NormalizeSerial normalizes an appliance serial into its canonical comparison form:
//   - Confirmed MAC identities (12 contiguous hex digits, or exactly 6 two-hex-digit octets
//     separated consistently by ':' or '-') are normalized to lowercase 12-hex ("089798eeb450").
//   - General non-MAC system serials (e.g. "9602497672", "ABC-DEF-123456") preserve their
//     exact case and separators and are compared case-sensitively.
func NormalizeSerial(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("pki2: serial cannot be empty")
	}

	if strings.Contains(trimmed, ":") {
		macHex, ok := parseSeparatedMAC(trimmed, ":")
		if !ok {
			return "", fmt.Errorf("pki2: invalid colon-separated MAC serial %q (expected 6 two-hex octets)", raw)
		}
		return macHex, nil
	}

	if isHex12(strings.ToLower(trimmed)) {
		return strings.ToLower(trimmed), nil
	}

	if macHex, ok := parseSeparatedMAC(trimmed, "-"); ok {
		return macHex, nil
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

	return trimmed, nil
}

func parseSeparatedMAC(s, sep string) (string, bool) {
	parts := strings.Split(s, sep)
	if len(parts) != 6 {
		return "", false
	}
	var b strings.Builder
	b.Grow(12)
	for _, p := range parts {
		if len(p) != 2 {
			return "", false
		}
		for i := 0; i < 2; i++ {
			c := p[i]
			switch {
			case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
				b.WriteByte(c)
			case c >= 'A' && c <= 'F':
				b.WriteByte(c + ('a' - 'A'))
			default:
				return "", false
			}
		}
	}
	return b.String(), true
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
