package pki2

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestNormalizeSerial(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "08:97:98:EE:B4:50", want: "089798eeb450"},
		{in: "08-97-98-ee-b4-50", want: "089798eeb450"},
		{in: " 089798EEB450 ", want: "089798eeb450"},
		{in: "089798eeb450", want: "089798eeb450"},
		{in: "9602497672", want: "9602497672"},
		{in: " OLG-AP-00123 ", want: "OLG-AP-00123"},
		{in: "ABC-DEF-123456", want: "ABC-DEF-123456"},
		{in: "", wantErr: true},
		{in: "   ", wantErr: true},
		{in: "08:97:98:gg:b4:50", wantErr: true},
		{in: "08:97:98:ee:b4", wantErr: true},
		{in: "08:97-98:ee:b4:50", wantErr: true},
		{in: "089:798:eeb:450", wantErr: true},
		{in: "bad serial", wantErr: true},
		{in: "bad/serial", wantErr: true},
		{in: strings.Repeat("a", maxSystemSerialLength+1), wantErr: true},
	}
	for _, tc := range tests {
		got, err := NormalizeSerial(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("NormalizeSerial(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("NormalizeSerial(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestVerifyCertificateSerial(t *testing.T) {
	now := time.Now().UTC()
	ca := newTestCA(t, "OpenLAN Root CA", false, nil, now)

	macCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "08:97:98:EE:B4:50",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca,
	})
	if err := VerifyCertificateSerial(macCert, "089798eeb450"); err != nil {
		t.Fatalf("expected matching MAC serial across formats: %v", err)
	}
	if err := VerifyCertificateSerial(macCert, "089798eeb451"); err == nil {
		t.Fatal("expected error for MAC serial mismatch")
	}

	sysCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "9602497672",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca,
	})
	if err := VerifyCertificateSerial(sysCert, "9602497672"); err != nil {
		t.Fatalf("expected matching numeric system serial: %v", err)
	}
	if err := VerifyCertificateSerial(sysCert, "9602497673"); err == nil {
		t.Fatal("expected error for numeric serial mismatch")
	}

	// Non-MAC serial with dashes must never collide with a 12-hex MAC identity, and general serials are case-sensitive.
	dashSerialCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "ABC-DEF-123456",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca,
	})
	if err := VerifyCertificateSerial(dashSerialCert, "AB:CD:EF:12:34:56"); err == nil {
		t.Fatal("expected non-MAC ABC-DEF-123456 not to match MAC AB:CD:EF:12:34:56")
	}
	if err := VerifyCertificateSerial(dashSerialCert, "abc-def-123456"); err == nil {
		t.Fatal("expected general serial comparison to preserve case sensitivity")
	}
	if err := VerifyCertificateSerial(dashSerialCert, "ABC-DEF-123456"); err != nil {
		t.Fatalf("expected exact general serial match: %v", err)
	}

	emptyCNCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca,
	})
	if err := VerifyCertificateSerial(emptyCNCert, "089798eeb450"); err == nil {
		t.Fatal("expected error for empty Subject CN")
	}

	badCNCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "bad serial with space",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca,
	})
	if err := VerifyCertificateSerial(badCNCert, "089798eeb450"); err == nil {
		t.Fatal("expected error for invalid CN")
	}
}
