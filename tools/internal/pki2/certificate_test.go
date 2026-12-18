package pki2

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"
)

func TestLoadAndParseCertificatePEM(t *testing.T) {
	now := time.Now().UTC()
	root := newTestCA(t, "OpenLAN Root CA", false, nil, now)
	inter := newTestCA(t, "OpenLAN Issuing CA", false, root, now)
	leaf, _, leafPEM := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    inter,
	})

	chainPEM := bytes.Join([][]byte{leafPEM, inter.PEM}, []byte("\n"))
	path := writeTempFile(t, "device.crt", chainPEM)

	gotLeaf, gotInter, err := LoadCertificateFile(path)
	if err != nil {
		t.Fatalf("LoadCertificateFile: %v", err)
	}
	if !bytes.Equal(gotLeaf.Raw, leaf.Raw) {
		t.Fatal("parsed leaf does not match expected leaf")
	}
	if len(gotInter) != 1 || !bytes.Equal(gotInter[0].Raw, inter.Cert.Raw) {
		t.Fatalf("expected 1 matching intermediate, got %d", len(gotInter))
	}

	if _, _, err := LoadCertificateFile(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, _, err := ParseCertificatePEM([]byte("")); err == nil {
		t.Fatal("expected error for empty PEM")
	}
	if _, _, err := ParseCertificatePEM(append(leafPEM, []byte("trailing")...)); err == nil {
		t.Fatal("expected error for trailing non-PEM bytes")
	}
	if _, _, err := ParseCertificatePEM(append([]byte("leading garbage\n"), leafPEM...)); err == nil {
		t.Fatal("expected error for leading non-PEM bytes")
	}
	interBlockGarbage := bytes.Join([][]byte{leafPEM, []byte("inter-block garbage"), inter.PEM}, []byte("\n"))
	if _, _, err := ParseCertificatePEM(interBlockGarbage); err == nil {
		t.Fatal("expected error for inter-block non-PEM bytes")
	}
	malformedThenValid := append([]byte("-----BEGIN CERTIFICATE-----\n!!!invalid-base64!!!\n-----END CERTIFICATE-----\n"), leafPEM...)
	if _, _, err := ParseCertificatePEM(malformedThenValid); err == nil {
		t.Fatal("expected error for malformed PEM block followed by valid certificate")
	}
	unclosedThenValid := append([]byte("-----BEGIN CERTIFICATE-----\n"), leafPEM...)
	if _, _, err := ParseCertificatePEM(unclosedThenValid); err == nil {
		t.Fatal("expected error for unclosed BEGIN header followed by valid certificate")
	}
}

func TestVerifyCertificateExpiry(t *testing.T) {
	now := time.Now().UTC()
	root := newTestCA(t, "OpenLAN Root CA", false, nil, now)

	validLeaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    root,
	})
	if err := VerifyCertificateExpiry(validLeaf, now); err != nil {
		t.Fatalf("expected valid cert: %v", err)
	}
	if err := VerifyCertificateExpiry(validLeaf, validLeaf.NotBefore.Add(-time.Second)); err == nil {
		t.Fatal("expected not-yet-valid cert to fail")
	}
	if err := VerifyCertificateExpiry(validLeaf, validLeaf.NotAfter); err == nil {
		t.Fatal("expected cert at exact NotAfter boundary to fail")
	}
	if err := VerifyCertificateExpiry(validLeaf, validLeaf.NotAfter.Add(time.Minute)); err == nil {
		t.Fatal("expected expired cert to fail")
	}
}

func TestVerifyCertificateChain(t *testing.T) {
	now := time.Now().UTC()
	root := newTestCA(t, "OpenLAN Root CA", false, nil, now)
	inter := newTestCA(t, "OpenLAN Issuing CA", false, root, now)
	otherRoot := newTestCA(t, "Rogue CA", false, nil, now)

	leaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    inter,
	})

	rootBundle, err := ParseCABundlePEM(root.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM: %v", err)
	}
	rogueBundle, err := ParseCABundlePEM(otherRoot.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM rogue: %v", err)
	}

	chains, err := VerifyCertificateChain(leaf, []*x509.Certificate{inter.Cert}, rootBundle.Pool, now)
	if err != nil {
		t.Fatalf("expected valid chain with intermediate: %v", err)
	}
	if len(chains) == 0 {
		t.Fatal("expected at least one verified chain")
	}

	// Missing intermediate must fail.
	if _, err := VerifyCertificateChain(leaf, nil, rootBundle.Pool, now); err == nil {
		t.Fatal("expected error when required intermediate is missing")
	}
	// Untrusted root CA must fail.
	if _, err := VerifyCertificateChain(leaf, []*x509.Certificate{inter.Cert}, rogueBundle.Pool, now); err == nil {
		t.Fatal("expected error for untrusted root CA")
	}
	// Wrong EKU (serverAuth only) must fail clientAuth verification.
	serverOnlyLeaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		Parent:    root,
	})
	if _, err := VerifyCertificateChain(serverOnlyLeaf, nil, rootBundle.Pool, now); err == nil {
		t.Fatal("expected error when leaf lacks clientAuth EKU")
	}
}
