package pki2

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestCertificateAndPublicKeyFingerprints(t *testing.T) {
	now := time.Now().UTC()
	ca := newTestCA(t, "OpenLAN Prod Root CA", false, nil, now)
	leaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(15 * 365 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca,
	})

	certFP, err := CertificateFingerprint(ca.Cert)
	if err != nil {
		t.Fatalf("CertificateFingerprint: %v", err)
	}
	if err := ValidateFingerprintHex(certFP); err != nil {
		t.Fatalf("ValidateFingerprintHex(certFP): %v", err)
	}

	pubFP, err := PublicKeyFingerprint(leaf)
	if err != nil {
		t.Fatalf("PublicKeyFingerprint: %v", err)
	}
	if err := ValidateFingerprintHex(pubFP); err != nil {
		t.Fatalf("ValidateFingerprintHex(pubFP): %v", err)
	}

	leafCertFP, _ := CertificateFingerprint(leaf)
	if leafCertFP == pubFP {
		t.Fatal("expected certificate fingerprint and SPKI public key fingerprint to differ")
	}
}
