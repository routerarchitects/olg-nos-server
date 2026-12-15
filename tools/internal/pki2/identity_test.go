package pki2

import (
	"crypto/x509"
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
		{in: "", wantErr: true},
		{in: "089798eeb45", wantErr: true},
		{in: "089798eeb4501", wantErr: true},
		{in: "08:97:98:gg:b4:50", wantErr: true},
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

	cert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "08:97:98:EE:B4:50",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca,
	})
	if err := VerifyCertificateSerial(cert, "089798eeb450"); err != nil {
		t.Fatalf("expected matching serial across formats: %v", err)
	}
	if err := VerifyCertificateSerial(cert, "089798eeb451"); err == nil {
		t.Fatal("expected error for serial mismatch")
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
		CN:        "not-a-serial",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca,
	})
	if err := VerifyCertificateSerial(badCNCert, "089798eeb450"); err == nil {
		t.Fatal("expected error for invalid non-hex CN")
	}
}
