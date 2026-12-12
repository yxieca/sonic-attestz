// Copyright 2026 Ying Xie (sonic-attestz)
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

package caservice

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestCA(t *testing.T, dir, prefix, cn string) (certPath, keyPath string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate() failed: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate() failed: %v", err)
	}

	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("WriteFile(cert) failed: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey() failed: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("WriteFile(key) failed: %v", err)
	}
	return certPath, keyPath, parsed, key
}

func makeDeviceCertPEM(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, serial string, isIDevID bool) (string, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() failed: %v", err)
	}
	u, err := url.Parse("urn:serial:" + serial)
	if err != nil {
		t.Fatalf("url.Parse() failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{
			CommonName:   serial,
			SerialNumber: "SN:" + serial,
		},
		URIs:                  []*url.URL{u},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if isIDevID {
		tmpl.DNSNames = []string{"sonic-dut.local"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate() failed: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), &key.PublicKey
}

func TestNewEngine_AndCertIssuance(t *testing.T) {
	dir := t.TempDir()
	vendorCertPath, _, vendorCert, vendorKey := writeTestCA(t, dir, "vendorca", "Vendor Root CA")
	ownerCertPath, ownerKeyPath, _, _ := writeTestCA(t, dir, "ownerca", "Owner Root CA")

	eng, err := NewEngine(t.Context(), vendorCertPath, ownerCertPath, ownerKeyPath)
	if err != nil {
		t.Fatalf("NewEngine() failed: %v", err)
	}
	if eng.DeviceTrustBundle() == nil {
		t.Fatal("DeviceTrustBundle() returned nil")
	}
	if eng.OwnerTrustBundle() == nil {
		t.Fatal("OwnerTrustBundle() returned nil")
	}

	iakPEM, iakPub := makeDeviceCertPEM(t, vendorCert, vendorKey, "CARD-001", false)
	idevidPEM, idevidPub := makeDeviceCertPEM(t, vendorCert, vendorKey, "CARD-001", true)

	// Issue oIAK and verify chain, subject, SAN, KeyUsage, and public key equality.
	oiakPEM, err := eng.IssueOIAK(iakPEM)
	if err != nil {
		t.Fatalf("IssueOIAK() failed: %v", err)
	}
	oiakCert, err := parseLeafCertificate([]byte(oiakPEM))
	if err != nil {
		t.Fatalf("parseLeafCertificate(oIAK) failed: %v", err)
	}
	if _, err := oiakCert.Verify(x509.VerifyOptions{
		Roots:     eng.OwnerTrustBundle(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Errorf("oIAK Verify() failed: %v", err)
	}
	if !iakPub.Equal(oiakCert.PublicKey) {
		t.Error("oIAK public key does not match input IAK public key")
	}
	if oiakCert.Subject.SerialNumber != "SN:CARD-001" {
		t.Errorf("oIAK Subject.SerialNumber = %q, want %q", oiakCert.Subject.SerialNumber, "SN:CARD-001")
	}
	if oiakCert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("oIAK KeyUsage = %v, want KeyUsageDigitalSignature", oiakCert.KeyUsage)
	}

	// Issue oIDevID and verify chain, ServerAuth EKU, SANs, and public key equality.
	oidevidPEM, err := eng.IssueOIDevID(idevidPEM)
	if err != nil {
		t.Fatalf("IssueOIDevID() failed: %v", err)
	}
	oidevidCert, err := parseLeafCertificate([]byte(oidevidPEM))
	if err != nil {
		t.Fatalf("parseLeafCertificate(oIDevID) failed: %v", err)
	}
	if _, err := oidevidCert.Verify(x509.VerifyOptions{
		Roots:     eng.OwnerTrustBundle(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Errorf("oIDevID Verify(ServerAuth) failed: %v", err)
	}
	if !idevidPub.Equal(oidevidCert.PublicKey) {
		t.Error("oIDevID public key does not match input IDevID public key")
	}
	if len(oidevidCert.IPAddresses) != 1 || oidevidCert.IPAddresses[0].String() != "127.0.0.1" {
		t.Errorf("oIDevID IPAddresses = %v, want [127.0.0.1]", oidevidCert.IPAddresses)
	}

	// Generate mTLS client credentials and verify keypair + ClientAuth chain.
	clientCertPEM, clientKeyPEM, err := eng.GenerateClientCredentials()
	if err != nil {
		t.Fatalf("GenerateClientCredentials() failed: %v", err)
	}
	if _, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM); err != nil {
		t.Fatalf("tls.X509KeyPair() failed: %v", err)
	}
	clientCert, err := parseLeafCertificate(clientCertPEM)
	if err != nil {
		t.Fatalf("parseLeafCertificate(client) failed: %v", err)
	}
	if _, err := clientCert.Verify(x509.VerifyOptions{
		Roots:     eng.OwnerTrustBundle(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("client cert Verify(ClientAuth) failed: %v", err)
	}
}

func TestNewEngine_OptionalVendorCA_AndErrors(t *testing.T) {
	dir := t.TempDir()
	ownerCertPath, ownerKeyPath, _, _ := writeTestCA(t, dir, "ownerca", "Owner Root CA")

	eng, err := NewEngine(t.Context(), "", ownerCertPath, ownerKeyPath)
	if err != nil {
		t.Fatalf("NewEngine(empty vendorCA) failed: %v", err)
	}
	if eng.DeviceTrustBundle() != nil {
		t.Error("DeviceTrustBundle() want nil when vendorCACert is empty")
	}
	if eng.OwnerTrustBundle() == nil {
		t.Error("OwnerTrustBundle() want non-nil")
	}

	if _, err := eng.IssueOIAK(""); err == nil {
		t.Error("IssueOIAK(\"\") want error, got nil")
	}
	if _, err := eng.IssueOIDevID("not-a-pem"); err == nil {
		t.Error("IssueOIDevID(invalid) want error, got nil")
	}
	if _, err := NewEngine(t.Context(), "", "", ownerKeyPath); err == nil {
		t.Error("NewEngine(empty ownerCACert) want error, got nil")
	}
	if _, err := NewEngine(t.Context(), "", ownerCertPath, ""); err == nil {
		t.Error("NewEngine(empty ownerCAKey) want error, got nil")
	}
}
