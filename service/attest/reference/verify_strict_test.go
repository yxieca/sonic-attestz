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
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	cpb "github.com/openconfig/attestz/proto/common_definitions"
	apb "github.com/openconfig/attestz/proto/tpm_attestz"
)

func buildStrictTestFixture(t *testing.T, serial string) (*apb.AttestResponse, map[int32][]byte, []int32, []byte, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(CA) failed: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Owner Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA) failed: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA) failed: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	oiakKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(oIAK) failed: %v", err)
	}
	oiakTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:   serial,
			SerialNumber: "SN:" + serial,
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}
	oiakDER, err := x509.CreateCertificate(rand.Reader, oiakTmpl, caCert, &oiakKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(oIAK) failed: %v", err)
	}
	oiakPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oiakDER}))

	oidevidKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(oIDevID) failed: %v", err)
	}
	oidevidTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{
			CommonName:   serial,
			SerialNumber: "SN:" + serial,
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	oidevidDER, err := x509.CreateCertificate(rand.Reader, oidevidTmpl, caCert, &oidevidKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(oIDevID) failed: %v", err)
	}
	oidevidPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oidevidDER}))

	pcr0 := make([]byte, 32)
	pcr0[0] = 0xAB
	expectedPCRs := map[int32][]byte{0: pcr0}
	indices := []int32{0}
	nonce := []byte("strict-verify-nonce-123456789012")

	pcrDigest := sha256.Sum256(pcr0)
	attest := tpm2.TPMSAttest{
		Magic:     tpm2.TPMGeneratedValue,
		Type:      tpm2.TPMSTAttestQuote,
		ExtraData: tpm2.TPM2BData{Buffer: nonce},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{
				PCRSelections: []tpm2.TPMSPCRSelection{{
					Hash:      tpm2.TPMAlgSHA256,
					PCRSelect: []byte{0x01, 0x00, 0x00},
				}},
			},
			PCRDigest: tpm2.TPM2BDigest{Buffer: pcrDigest[:]},
		}),
	}
	quoted := tpm2.Marshal(attest)
	qHash := sha256.Sum256(quoted)
	sig, err := ecdsa.SignASN1(rand.Reader, oiakKey, qHash[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1() failed: %v", err)
	}

	resp := &apb.AttestResponse{
		ControlCardId: &cpb.ControlCardVendorId{
			ControlCardRole:   cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
			ControlCardSerial: serial,
		},
		AttestationCert: &apb.AttestResponse_AttestationCert{
			Value: &apb.AttestResponse_AttestationCert_OiakCert{OiakCert: oiakPEM},
		},
		OidevidCert:    oidevidPEM,
		PcrValues:      expectedPCRs,
		Quoted:         quoted,
		QuoteSignature: sig,
	}
	return resp, expectedPCRs, indices, nonce, roots
}

func TestVerifyRemoteAttestationWithOptions_StrictChecks(t *testing.T) {
	resp, expectedPCRs, indices, nonce, roots := buildStrictTestFixture(t, "CARD-99")

	// Matching hash algo (SHA256) and matching serial succeeds.
	if err := VerifyRemoteAttestationWithOptions(resp, expectedPCRs, indices, nonce, roots, nil, VerifyOptions{
		ExpectedHashAlgo:     cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256,
		RequireSerialBinding: true,
	}); err != nil {
		t.Fatalf("expected strict verification to succeed, got: %v", err)
	}

	// Requesting SHA384 against a SHA256 quote must fail.
	if err := VerifyRemoteAttestationWithOptions(resp, expectedPCRs, indices, nonce, roots, nil, VerifyOptions{
		ExpectedHashAlgo:     cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384,
		RequireSerialBinding: true,
	}); err == nil {
		t.Error("expected error when SHA384 requested but SHA256 quote returned")
	}

	// Mismatched control card serial must fail when RequireSerialBinding is true.
	resp.ControlCardId.ControlCardSerial = "OTHER-CARD"
	if err := VerifyRemoteAttestationWithOptions(resp, expectedPCRs, indices, nonce, roots, nil, VerifyOptions{
		ExpectedHashAlgo:     cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256,
		RequireSerialBinding: true,
	}); err == nil {
		t.Error("expected error when control_card_serial does not match oIAK serial")
	}
}
