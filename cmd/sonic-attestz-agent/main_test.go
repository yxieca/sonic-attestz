// Copyright 2026 Ying Xie (sonic-attestz)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestParseSANIPs(t *testing.T) {
	ips, err := parseSANIPs("127.0.0.1, 10.250.0.101, ::1")
	if err != nil {
		t.Fatalf("parseSANIPs failed: %v", err)
	}
	if len(ips) != 3 {
		t.Fatalf("got %d IPs, want 3", len(ips))
	}
	if !ips[1].Equal(net.ParseIP("10.250.0.101")) {
		t.Errorf("ips[1] = %v, want 10.250.0.101", ips[1])
	}

	if _, err := parseSANIPs("127.0.0.1,not-an-ip"); err == nil {
		t.Error("expected error for invalid IP, got nil")
	}
}

func TestParseSANDNS(t *testing.T) {
	names := parseSANDNS("localhost, vlab-01.local, localhost", "sonic-card-1")
	if len(names) != 3 {
		t.Fatalf("got %v, want 3 unique names", names)
	}
	if names[2] != "sonic-card-1" {
		t.Errorf("names[2] = %q, want sonic-card-1", names[2])
	}
}

func TestSignVendorCert_WithCustomSANs(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Vendor CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}

	devKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey dev: %v", err)
	}
	ips, err := parseSANIPs("127.0.0.1,10.250.0.101")
	if err != nil {
		t.Fatalf("parseSANIPs() unexpected error: %v", err)
	}
	dns := parseSANDNS("localhost", "vlab-01")
	certPEM, err := signVendorCert(caCert, caKey, &devKey.PublicKey, "vlab-01", true, ips, dns)
	if err != nil {
		t.Fatalf("signVendorCert: %v", err)
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("failed to decode PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate dev: %v", err)
	}
	if len(cert.IPAddresses) != 2 || !cert.IPAddresses[1].Equal(net.ParseIP("10.250.0.101")) {
		t.Errorf("IPAddresses = %v, want [127.0.0.1 10.250.0.101]", cert.IPAddresses)
	}
	if len(cert.DNSNames) != 2 || cert.DNSNames[1] != "vlab-01" {
		t.Errorf("DNSNames = %v, want [localhost vlab-01]", cert.DNSNames)
	}
}
