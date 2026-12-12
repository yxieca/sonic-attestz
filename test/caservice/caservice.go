// Copyright 2026 Google LLC
// Modifications Copyright 2026 Ying Xie (sonic-attestz)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package caservice provides the Public Key Infrastructure (PKI) interface and concrete
// file-backed implementation for Enrollz and Attestz SUT controllers.
package caservice

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

// PKIProvider defines the Public Key Infrastructure interface required by the Enrollz and Attestz SUT controllers.
//
// Implementations must provide two core PKI capabilities:
//  1. Device Trust Anchors: Authoritative Root CAs to authenticate the device's factory identity (IDevID and IAK).
//  2. Owner CA Authority: Signing capabilities (private key / CA service) to mint and issue new owner certificates
//     (oIAK and oIDevID) for the device.
type PKIProvider interface {
	// DeviceTrustBundle returns an x509.CertPool containing the authoritative Root CA certificates
	// used to authenticate the device's factory identity certificates (IDevID and IAK).
	DeviceTrustBundle() *x509.CertPool

	// OwnerTrustBundle returns an x509.CertPool containing the Owner Root CA certificates
	// used to validate owner-issued device certificates (oIDevID and oIAK) during attestation.
	OwnerTrustBundle() *x509.CertPool

	// IssueOIAK generates an Owner Initial Attestation Key (oIAK) certificate.
	IssueOIAK(iakPEM string) (string, error)

	// IssueOIDevID generates an Owner Initial Device Identifier (oIDevID) certificate.
	IssueOIDevID(idevidPEM string) (string, error)

	// GenerateClientCredentials produces an ephemeral or mTLS client certificate and private key pair
	// for the SUT controller to authenticate itself when connecting to the DUT's enrollment/attestation service.
	GenerateClientCredentials() (certPEM, keyPEM []byte, err error)
}

// Engine is a file-backed PKIProvider implementation that loads Vendor and Owner CA
// certificates and signs oIAK, oIDevID, and mTLS client certificates using the Owner CA.
type Engine struct {
	vendorTrustBundle *x509.CertPool
	ownerTrustBundle  *x509.CertPool
	ownerCACert       *x509.Certificate
	ownerCAKey        crypto.Signer
}

var _ PKIProvider = (*Engine)(nil)

// NewEngine constructs a concrete PKIProvider from PEM-encoded CA files.
// vendorCACert is optional (may be empty for Attestz-only controllers that only verify Owner certs).
// ownerCACert and ownerCAKey are required.
func NewEngine(_ context.Context, vendorCACert, ownerCACert, ownerCAKey string) (PKIProvider, error) {
	if ownerCACert == "" {
		return nil, errors.New("ownerCACert path is required")
	}
	if ownerCAKey == "" {
		return nil, errors.New("ownerCAKey path is required")
	}

	var vendorPool *x509.CertPool
	if vendorCACert != "" {
		vendorPEM, err := os.ReadFile(vendorCACert)
		if err != nil {
			return nil, fmt.Errorf("failed to read vendor CA cert %q: %w", vendorCACert, err)
		}
		vendorPool = x509.NewCertPool()
		if !vendorPool.AppendCertsFromPEM(vendorPEM) {
			return nil, fmt.Errorf("failed to parse any certificates from vendor CA bundle %q", vendorCACert)
		}
	}

	ownerCertPEM, err := os.ReadFile(ownerCACert)
	if err != nil {
		return nil, fmt.Errorf("failed to read owner CA cert %q: %w", ownerCACert, err)
	}
	ownerPool := x509.NewCertPool()
	if !ownerPool.AppendCertsFromPEM(ownerCertPEM) {
		return nil, fmt.Errorf("failed to parse any certificates from owner CA cert %q", ownerCACert)
	}
	parsedOwnerCert, err := parseLeafCertificate(ownerCertPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse owner CA leaf cert %q: %w", ownerCACert, err)
	}

	ownerKeyPEM, err := os.ReadFile(ownerCAKey)
	if err != nil {
		return nil, fmt.Errorf("failed to read owner CA key %q: %w", ownerCAKey, err)
	}
	parsedOwnerKey, err := parsePrivateKeyPEM(ownerKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse owner CA key %q: %w", ownerCAKey, err)
	}

	return &Engine{
		vendorTrustBundle: vendorPool,
		ownerTrustBundle:  ownerPool,
		ownerCACert:       parsedOwnerCert,
		ownerCAKey:        parsedOwnerKey,
	}, nil
}

// DeviceTrustBundle returns the authoritative Root CA certificates for the DUT.
func (e *Engine) DeviceTrustBundle() *x509.CertPool {
	return e.vendorTrustBundle
}

// OwnerTrustBundle returns the Owner Root CA certificates used to verify oIDevID and oIAK certificates.
func (e *Engine) OwnerTrustBundle() *x509.CertPool {
	return e.ownerTrustBundle
}

const (
	switchOwnerOrg = "Switch Owner"
	pemCertType    = "CERTIFICATE"
)

// IssueOIAK generates an Owner Initial Attestation Key (oIAK) certificate signed by the Owner CA.
func (e *Engine) IssueOIAK(iakPEM string) (string, error) {
	if iakPEM == "" {
		return "", errors.New("iakPEM cannot be empty")
	}
	iakCert, err := parseLeafCertificate([]byte(iakPEM))
	if err != nil {
		return "", fmt.Errorf("failed to parse IAK certificate: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return "", err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   iakCert.Subject.CommonName,
			SerialNumber: iakCert.Subject.SerialNumber,
			Organization: []string{switchOwnerOrg},
		},
		URIs:                  iakCert.URIs,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, e.ownerCACert, iakCert.PublicKey, e.ownerCAKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign oIAK certificate: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: pemCertType, Bytes: certDER})), nil
}

// IssueOIDevID generates an Owner Initial Device Identifier (oIDevID) certificate signed by the Owner CA.
func (e *Engine) IssueOIDevID(idevidPEM string) (string, error) {
	if idevidPEM == "" {
		return "", errors.New("idevidPEM cannot be empty")
	}
	idevidCert, err := parseLeafCertificate([]byte(idevidPEM))
	if err != nil {
		return "", fmt.Errorf("failed to parse IDevID certificate: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return "", err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   idevidCert.Subject.CommonName,
			SerialNumber: idevidCert.Subject.SerialNumber,
			Organization: []string{switchOwnerOrg},
		},
		DNSNames:              idevidCert.DNSNames,
		IPAddresses:           idevidCert.IPAddresses,
		URIs:                  idevidCert.URIs,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, e.ownerCACert, idevidCert.PublicKey, e.ownerCAKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign oIDevID certificate: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: pemCertType, Bytes: certDER})), nil
}

// GenerateClientCredentials produces ephemeral mTLS client credentials signed by the Owner CA.
func (e *Engine) GenerateClientCredentials() (certPEM, keyPEM []byte, err error) {
	clientKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate client key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "sonic-attestz-client",
			Organization: []string{switchOwnerOrg},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, e.ownerCACert, &clientKey.PublicKey, e.ownerCAKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create client certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal client private key: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: pemCertType, Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func parseLeafCertificate(pemBytes []byte) (*x509.Certificate, error) {
	for rest := pemBytes; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != pemCertType {
			continue
		}
		return x509.ParseCertificate(block.Bytes)
	}
	return nil, errors.New("no CERTIFICATE PEM block found")
}

func parsePrivateKeyPEM(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to decode private key PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, fmt.Errorf("parsed PKCS8 key %T does not implement crypto.Signer", key)
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported or invalid private key (tried PKCS8, EC, PKCS1)")
}

func randomSerialNumber() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate certificate serial number: %w", err)
	}
	return serial, nil
}
