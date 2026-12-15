package pki2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	PEM  []byte
}

func randomSerial(t *testing.T) *big.Int {
	t.Helper()
	limit := new(big.Int).Lsh(big.NewInt(1), 62)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}
	return n.Add(n, big.NewInt(1))
}

func newTestCA(t *testing.T, cn string, useECDSA bool, parent *testCA, now time.Time) *testCA {
	t.Helper()

	var key crypto.Signer
	var err error
	if useECDSA {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"OpenLAN Test"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	signerCert := tmpl
	var signerKey crypto.Signer = key
	if parent != nil {
		signerCert = parent.Cert
		signerKey = parent.Key
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatalf("create CA cert %q: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert %q: %v", cn, err)
	}

	return &testCA{
		Cert: cert,
		Key:  key,
		PEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

type leafSpec struct {
	CN           string
	Organization []string // nil defaults to []string{"OpenLAN"}; pass []string{} for empty
	NotBefore    time.Time
	NotAfter     time.Time
	KeyUsage     x509.KeyUsage
	ExtKU        []x509.ExtKeyUsage
	SigAlg       x509.SignatureAlgorithm
	IsCA         bool
	SignerKey    crypto.Signer // optional custom key; defaults to RSA 2048
	Parent       *testCA
}

func newTestLeaf(t *testing.T, spec leafSpec) (*x509.Certificate, crypto.Signer, []byte) {
	t.Helper()

	key := spec.SignerKey
	if key == nil {
		var err error
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
	}

	org := spec.Organization
	if org == nil {
		org = []string{"OpenLAN"}
	}

	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject: pkix.Name{
			CommonName:   spec.CN,
			Organization: org,
		},
		NotBefore:             spec.NotBefore,
		NotAfter:              spec.NotAfter,
		KeyUsage:              spec.KeyUsage,
		ExtKeyUsage:           spec.ExtKU,
		SignatureAlgorithm:    spec.SigAlg,
		BasicConstraintsValid: true,
		IsCA:                  spec.IsCA,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, spec.Parent.Cert, key.Public(), spec.Parent.Key)
	if err != nil {
		t.Fatalf("create leaf cert %q: %v", spec.CN, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert %q: %v", spec.CN, err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
	return path
}
