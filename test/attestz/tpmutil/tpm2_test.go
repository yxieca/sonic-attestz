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

package tpmutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"maps"
	"slices"
	"testing"

	"github.com/google/go-tpm/tpm2"

	cpb "github.com/openconfig/attestz/proto/common_definitions"
)

func TestToTPMTPublic_RSAAndECDSA(t *testing.T) {
	utils := NewTPMCertUtils()

	t.Run("RSA-2048", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa.GenerateKey() failed: %v", err)
		}
		pub, err := utils.ToTPMTPublic(&x509.Certificate{PublicKey: &key.PublicKey})
		if err != nil {
			t.Fatalf("ToTPMTPublic(RSA-2048) failed: %v", err)
		}
		if pub.Type != tpm2.TPMAlgRSA {
			t.Fatalf("Type = %v, want TPMAlgRSA", pub.Type)
		}
		roundTrip, err := tpm2.Pub(*pub)
		if err != nil {
			t.Fatalf("tpm2.Pub() round-trip failed: %v", err)
		}
		if !key.PublicKey.Equal(roundTrip) {
			t.Error("round-tripped RSA public key does not match original")
		}
	})

	for _, tc := range []struct {
		name      string
		curve     elliptic.Curve
		wantCurve tpm2.TPMECCCurve
	}{
		{"ECDSA-P256", elliptic.P256(), tpm2.TPMECCNistP256},
		{"ECDSA-P384", elliptic.P384(), tpm2.TPMECCNistP384},
		{"ECDSA-P521", elliptic.P521(), tpm2.TPMECCNistP521},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
			}
			pub, err := utils.ToTPMTPublic(&x509.Certificate{PublicKey: &key.PublicKey})
			if err != nil {
				t.Fatalf("ToTPMTPublic(%s) failed: %v", tc.name, err)
			}
			if pub.Type != tpm2.TPMAlgECC {
				t.Fatalf("Type = %v, want TPMAlgECC", pub.Type)
			}
			eccDetail, err := pub.Parameters.ECCDetail()
			if err != nil || eccDetail.CurveID != tc.wantCurve {
				t.Fatalf("CurveID = %v (err=%v), want %v", eccDetail, err, tc.wantCurve)
			}
			roundTrip, err := tpm2.Pub(*pub)
			if err != nil {
				t.Fatalf("tpm2.Pub() round-trip failed: %v", err)
			}
			if !key.PublicKey.Equal(roundTrip) {
				t.Error("round-tripped ECDSA public key does not match original")
			}
		})
	}

	t.Run("NilAndUnsupported", func(t *testing.T) {
		if _, err := utils.ToTPMTPublic(nil); err == nil {
			t.Error("ToTPMTPublic(nil) want error")
		}
		if _, err := utils.ToTPMTPublic(&x509.Certificate{}); err == nil {
			t.Error("ToTPMTPublic(nil pubkey) want error")
		}
	})
}

func TestIsIAK_And_IsIDevID(t *testing.T) {
	utils := NewTPMCertUtils()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
	}

	validIAK := &x509.Certificate{
		PublicKey: &key.PublicKey,
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}
	ok, err := utils.IsIAK(validIAK)
	if err != nil || !ok {
		t.Errorf("IsIAK(validIAK) = (%v, %v), want (true, nil)", ok, err)
	}

	caCert := &x509.Certificate{
		PublicKey: &key.PublicKey,
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:      true,
	}
	if ok, err := utils.IsIAK(caCert); err == nil && ok {
		t.Error("IsIAK(CA cert) = true, want false")
	}
	if ok, err := utils.IsIDevID(caCert); err == nil && ok {
		t.Error("IsIDevID(CA cert) = true, want false")
	}

	validIDevID := &x509.Certificate{
		PublicKey:   &key.PublicKey,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ok, err := utils.IsIDevID(validIDevID); err != nil || !ok {
		t.Errorf("IsIDevID(validIDevID) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := utils.IsIAK(validIDevID); err == nil && ok {
		t.Error("IsIAK(ServerAuth cert) = true, want false")
	}
}

func TestVerifyPCRQuoteAndQuoteSignature_Success(t *testing.T) {
	ctx := t.Context()
	utils := NewTPMCertUtils()

	t.Run("RSA-2048 SHA256", func(t *testing.T) {
		privKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa.GenerateKey() failed: %v", err)
		}
		cert := &x509.Certificate{
			PublicKey: &privKey.PublicKey,
			KeyUsage:  x509.KeyUsageDigitalSignature,
		}
		pcrs := map[int32][]byte{
			0: make([]byte, 32),
			7: make([]byte, 32),
		}
		pcrs[0][0] = 0xAA
		pcrs[7][0] = 0x77
		nonce := []byte("test-nonce-rsa-sha256")
		hashAlgo := cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256

		quoted, sig := buildSimulatedQuoteAndSignature(t, privKey, pcrs, nonce, hashAlgo)
		if err := VerifyPCRQuoteAndQuoteSignature(ctx, utils, cert, quoted, sig, pcrs, nonce, hashAlgo); err != nil {
			t.Fatalf("VerifyPCRQuoteAndQuoteSignature(RSA) failed: %v", err)
		}
	})

	t.Run("ECDSA-P384 SHA384", func(t *testing.T) {
		privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
		}
		cert := &x509.Certificate{
			PublicKey: &privKey.PublicKey,
			KeyUsage:  x509.KeyUsageDigitalSignature,
		}
		pcrs := map[int32][]byte{
			0: make([]byte, 48),
			4: make([]byte, 48),
			7: make([]byte, 48),
		}
		pcrs[0][0] = 0x11
		pcrs[4][0] = 0x44
		pcrs[7][0] = 0x77
		nonce := []byte("test-nonce-ecdsa-sha384")
		hashAlgo := cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384

		pcrSelectBytes, err := pcrSelectList(slices.Collect(maps.Keys(pcrs)), tpm2.TPMAlgSHA384)
		if err != nil {
			t.Fatalf("pcrSelectList() failed: %v", err)
		}
		pcrSelect, err := tpm2.Unmarshal[tpm2.TPMLPCRSelection](pcrSelectBytes)
		if err != nil {
			t.Fatalf("Unmarshal(TPMLPCRSelection) failed: %v", err)
		}
		cryptoHash, err := hashAlgoToCryptoHash(hashAlgo)
		if err != nil {
			t.Fatalf("hashAlgoToCryptoHash() failed: %v", err)
		}
		pcrDigest, err := computePCRDigest(pcrs, cryptoHash)
		if err != nil {
			t.Fatalf("computePCRDigest() failed: %v", err)
		}

		attest := tpm2.TPMSAttest{
			Magic:           tpm2.TPMGeneratedValue,
			Type:            tpm2.TPMSTAttestQuote,
			QualifiedSigner: tpm2.TPM2BName{Buffer: []byte("ecdsa_signer")},
			ExtraData:       tpm2.TPM2BData{Buffer: nonce},
			Attested: tpm2.NewTPMUAttest(
				tpm2.TPMSTAttestQuote,
				&tpm2.TPMSQuoteInfo{
					PCRSelect: *pcrSelect,
					PCRDigest: tpm2.TPM2BDigest{Buffer: pcrDigest},
				},
			),
		}
		quoted := tpm2.Marshal(attest)
		digest := sha512.Sum384(quoted)
		r, s, err := ecdsa.Sign(rand.Reader, privKey, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign() failed: %v", err)
		}
		tpmSig := tpm2.TPMTSignature{
			SigAlg: tpm2.TPMAlgECDSA,
			Signature: tpm2.NewTPMUSignature(
				tpm2.TPMAlgECDSA,
				&tpm2.TPMSSignatureECC{
					Hash:       tpm2.TPMAlgSHA384,
					SignatureR: tpm2.TPM2BECCParameter{Buffer: r.Bytes()},
					SignatureS: tpm2.TPM2BECCParameter{Buffer: s.Bytes()},
				},
			),
		}
		sig := tpm2.Marshal(tpmSig)

		if err := VerifyPCRQuoteAndQuoteSignature(ctx, utils, cert, quoted, sig, pcrs, nonce, hashAlgo); err != nil {
			t.Fatalf("VerifyPCRQuoteAndQuoteSignature(ECDSA-P384) failed: %v", err)
		}
	})
}
