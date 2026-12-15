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
		{in: " OLG-AP-00123 ", want: "olg-ap-00123"},
		{in: "", wantErr: true},
		{in: "   ", wantErr: true},
		{in: "08:97:98:gg:b4:50", wantErr: true},
		{in: "08:97:98:ee:b4", wantErr: true},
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
