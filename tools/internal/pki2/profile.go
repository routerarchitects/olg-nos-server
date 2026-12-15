package pki2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
)

// CertificateProfile distinguishes Birth vs. Operational device certificate validation rules.
type CertificateProfile string

const (
	ProfileBirth       CertificateProfile = "birth"
	ProfileOperational CertificateProfile = "operational"
)

// ValidationOptions configures end-to-end device certificate profile validation.
type ValidationOptions struct {
	Profile        CertificateProfile
	Leaf           *x509.Certificate
	Intermediates  []*x509.Certificate
	Trust          *TrustBundle
	PrivateKey     crypto.Signer // Optional; verified for correspondence if provided
	ExpectedSerial string        // Optional; verified against Subject CN if provided
	Now            time.Time     // Optional; defaults to time.Now().UTC()
}

// ValidateSignatureAlgorithm verifies that cert uses SHA-256 or SHA-384 with RSA or ECDSA.
func ValidateSignatureAlgorithm(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	switch cert.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384:
		return nil
	default:
		return fmt.Errorf("pki2: unsupported certificate signature algorithm %q (allowed: SHA-256, SHA-384 with RSA/ECDSA)", cert.SignatureAlgorithm)
	}
}

// ValidateKeyUsage enforces algorithm-specific X.509 KeyUsage for device certificates:
// digitalSignature is always required; RSA also requires keyEncipherment.
func ValidateKeyUsage(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("pki2: certificate missing required KeyUsage digitalSignature")
	}
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
			return errors.New("pki2: RSA device certificate missing required KeyUsage keyEncipherment")
		}
	case *ecdsa.PublicKey:
		// ECDSA device certificates require digitalSignature; keyEncipherment is not required for ECDHE/ECDSA.
	default:
		return fmt.Errorf("pki2: unsupported certificate public key type %T", cert.PublicKey)
	}
	return nil
}

// ValidateExtendedKeyUsage requires clientAuth EKU on Birth and Operational device certificates.
func ValidateExtendedKeyUsage(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return errors.New("pki2: certificate missing required ExtendedKeyUsage clientAuth")
	}
	return nil
}

// ValidateCertificate performs complete REQ-OLG-PKI-01 validation for Birth or Operational certificates.
func ValidateCertificate(opts ValidationOptions) error {
	if opts.Profile != ProfileBirth && opts.Profile != ProfileOperational {
		return fmt.Errorf("pki2: unsupported certificate profile %q", opts.Profile)
	}
	if opts.Leaf == nil {
		return errors.New("pki2: leaf certificate is required")
	}
	if opts.Leaf.IsCA {
		return fmt.Errorf("pki2: %s device certificate cannot be a CA certificate", opts.Profile)
	}
	if err := ValidatePublicKey(opts.Leaf.PublicKey); err != nil {
		return err
	}
	if err := ValidateSignatureAlgorithm(opts.Leaf); err != nil {
		return err
	}
	if err := ValidateKeyUsage(opts.Leaf); err != nil {
		return err
	}
	if err := ValidateExtendedKeyUsage(opts.Leaf); err != nil {
		return err
	}
	if opts.ExpectedSerial != "" {
		if err := VerifyCertificateSerial(opts.Leaf, opts.ExpectedSerial); err != nil {
			return err
		}
	}
	if opts.PrivateKey != nil {
		if err := VerifyKeyPairMatch(opts.Leaf, opts.PrivateKey); err != nil {
			return err
		}
	}
	if opts.Trust == nil || opts.Trust.Pool == nil {
		return errors.New("pki2: trust bundle is required for chain validation")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if _, err := VerifyCertificateChain(opts.Leaf, opts.Intermediates, opts.Trust.Pool, now); err != nil {
		return err
	}
	return nil
}
