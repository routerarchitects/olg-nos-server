package pki2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"
)

func TestValidateCertificateProfilesRSAAndECDSA(t *testing.T) {
	now := time.Now().UTC()
	caRSA := newTestCA(t, "OpenLAN Prod Root CA", false, nil, now)
	caEC := newTestCA(t, "OpenLAN Prod EC Issuing CA", true, caRSA, now)

	bundle, err := ParseCABundlePEM(caRSA.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM: %v", err)
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	birthRSA, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(15 * 365 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.SHA256WithRSA,
		SignerKey: rsaKey,
		Parent:    caRSA,
	})

	if err := ValidateCertificate(ValidationOptions{
		Profile:        ProfileBirth,
		Leaf:           birthRSA,
		Trust:          bundle,
		PrivateKey:     rsaKey,
		ExpectedSerial: "08:97:98:EE:B4:50",
		Now:            now,
	}); err != nil {
		t.Fatalf("valid RSA Birth certificate rejected: %v", err)
	}

	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opEC, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature, // no keyEncipherment required for ECDSA
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: ecKey,
		Parent:    caEC,
	})

	if err := ValidateCertificate(ValidationOptions{
		Profile:        ProfileOperational,
		Leaf:           opEC,
		Intermediates:  []*x509.Certificate{caEC.Cert},
		Trust:          bundle,
		PrivateKey:     ecKey,
		ExpectedSerial: "089798eeb450",
		Now:            now,
	}); err != nil {
		t.Fatalf("valid ECDSA Operational certificate rejected: %v", err)
	}
}

func TestValidateCertificateRejectsPolicyViolations(t *testing.T) {
	now := time.Now().UTC()
	ca := newTestCA(t, "OpenLAN Prod Root CA", false, nil, now)
	caEC := newTestCA(t, "OpenLAN Prod EC CA", true, ca, now)
	bundle, err := ParseCABundlePEM(ca.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM: %v", err)
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	rsaNoKeyEnc, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.SHA256WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})
	ecNoDigSigKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecNoDigSig, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageKeyAgreement,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: ecNoDigSigKey,
		Parent:    caEC,
	})
	noClientAuth, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SigAlg:    x509.SHA256WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})
	sha512Cert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.SHA512WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})
	validCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.SHA384WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})

	cases := []struct {
		name string
		opts ValidationOptions
	}{
		{
			name: "invalid profile",
			opts: ValidationOptions{Profile: CertificateProfile("unknown"), Leaf: validCert, Trust: bundle, Now: now},
		},
		{
			name: "CA cert used as leaf",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: ca.Cert, Trust: bundle, Now: now},
		},
		{
			name: "RSA missing keyEncipherment",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: rsaNoKeyEnc, Trust: bundle, Now: now},
		},
		{
			name: "ECDSA missing digitalSignature",
			opts: ValidationOptions{Profile: ProfileOperational, Leaf: ecNoDigSig, Trust: bundle, Now: now},
		},
		{
			name: "missing clientAuth EKU",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: noClientAuth, Trust: bundle, Now: now},
		},
		{
			name: "disallowed SHA512 signature",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: sha512Cert, Trust: bundle, Now: now},
		},
		{
			name: "mismatched private key",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: validCert, Trust: bundle, PrivateKey: otherKey, Now: now},
		},
		{
			name: "CN mismatch",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: validCert, Trust: bundle, ExpectedSerial: "aabbccddeeff", Now: now},
		},
		{
			name: "expired cert",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: validCert, Trust: bundle, Now: now.Add(48 * time.Hour)},
		},
		{
			name: "missing trust bundle",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: validCert, Now: now},
		},
	}

	for _, tc := range cases {
		if err := ValidateCertificate(tc.opts); err == nil {
			t.Fatalf("case %q unexpectedly succeeded", tc.name)
		}
	}
}
