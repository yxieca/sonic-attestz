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
	"encoding/pem"
	"testing"

	cpb "github.com/openconfig/attestz/proto/common_definitions"
	apb "github.com/openconfig/attestz/proto/tpm_attestz"
	epb "github.com/openconfig/attestz/proto/tpm_enrollz"
	"github.com/openconfig/attestz/test/attestz/tpmutil"
)

func TestDeviceServer_RotateOIakCert_RejectsMismatchedKey(t *testing.T) {
	srv, err := NewDeviceServer()
	if err != nil {
		t.Fatalf("NewDeviceServer() failed: %v", err)
	}
	ownerCA := newTestOwnerCA(t)

	// Mint a cert for an unrelated key.
	wrongKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() failed: %v", err)
	}
	derPub, err := x509.MarshalPKIXPublicKey(&wrongKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey() failed: %v", err)
	}
	wrongPubPem := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: derPub}))
	wrongCert, err := ownerCA.signCert(srv.ActiveCard().VendorID, wrongPubPem)
	if err != nil {
		t.Fatalf("signCert() failed: %v", err)
	}

	_, err = srv.RotateOIakCert(t.Context(), &epb.RotateOIakCertRequest{
		SslProfileId: "ssl-profile-1",
		Updates: []*epb.ControlCardCertUpdate{{
			ControlCardSelection: &cpb.ControlCardSelection{
				ControlCardId: &cpb.ControlCardSelection_Role{Role: cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE},
			},
			OiakCert: wrongCert,
		}},
	})
	if err == nil {
		t.Fatal("RotateOIakCert() succeeded with mismatched IAK public key, want error")
	}
}

func TestDeviceServer_Attest_BeforeAndAfterEnrollment(t *testing.T) {
	ctx := t.Context()
	srv, err := NewDeviceServer()
	if err != nil {
		t.Fatalf("NewDeviceServer() failed: %v", err)
	}

	// Attest before enrollment must fail.
	_, err = srv.Attest(ctx, &apb.AttestRequest{
		ControlCardSelection: &cpb.ControlCardSelection{
			ControlCardId: &cpb.ControlCardSelection_Role{Role: cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE},
		},
		Nonce:      []byte("pre-enroll-nonce"),
		HashAlgo:   cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384,
		PcrIndices: []int32{0, 1, 2},
	})
	if err == nil {
		t.Fatal("Attest() before enrollment succeeded, want error")
	}

	// Enroll active and standby cards using matching public keys.
	ownerCA := newTestOwnerCA(t)
	var updates []*epb.ControlCardCertUpdate
	for _, role := range []cpb.ControlCardRole{
		cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
		cpb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY,
	} {
		sel := &cpb.ControlCardSelection{
			ControlCardId: &cpb.ControlCardSelection_Role{Role: role},
		}
		getResp, err := srv.GetIakCert(ctx, &epb.GetIakCertRequest{ControlCardSelection: sel})
		if err != nil {
			t.Fatalf("GetIakCert(%v) failed: %v", role, err)
		}
		iakCert, _, err := parseLeafCertAndChain(getResp.GetIakCert())
		if err != nil {
			t.Fatalf("parseLeafCertAndChain(IAK) failed: %v", err)
		}
		idevidCert, _, err := parseLeafCertAndChain(getResp.GetIdevidCert())
		if err != nil {
			t.Fatalf("parseLeafCertAndChain(IDevID) failed: %v", err)
		}
		iakPubDER, err := x509.MarshalPKIXPublicKey(iakCert.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey(IAK) failed: %v", err)
		}
		idevidPubDER, err := x509.MarshalPKIXPublicKey(idevidCert.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey(IDevID) failed: %v", err)
		}
		oiakPem, err := ownerCA.signCert(getResp.GetControlCardId(), string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: iakPubDER})))
		if err != nil {
			t.Fatalf("signCert(oIAK) failed: %v", err)
		}
		oidevidPem, err := ownerCA.signCert(getResp.GetControlCardId(), string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: idevidPubDER})))
		if err != nil {
			t.Fatalf("signCert(oIDevID) failed: %v", err)
		}
		updates = append(updates, &epb.ControlCardCertUpdate{
			ControlCardSelection: sel,
			OiakCert:             oiakPem,
			OidevidCert:          oidevidPem,
		})
	}

	if _, err := srv.RotateOIakCert(ctx, &epb.RotateOIakCertRequest{
		SslProfileId: "sonic-owner-profile",
		Updates:      updates,
	}); err != nil {
		t.Fatalf("RotateOIakCert() failed: %v", err)
	}

	// Verify Attest succeeds for both SHA-256 and SHA-384 across active & standby cards.
	tpmUtils := tpmutil.NewTPMCertUtils()
	for _, tc := range []struct {
		name string
		role cpb.ControlCardRole
		algo cpb.Tpm20HashAlgo
	}{
		{"active-SHA384", cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE, cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384},
		{"standby-SHA256", cpb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY, cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nonce := []byte("attest-nonce-" + tc.name)
			resp, err := srv.Attest(ctx, &apb.AttestRequest{
				ControlCardSelection: &cpb.ControlCardSelection{
					ControlCardId: &cpb.ControlCardSelection_Role{Role: tc.role},
				},
				Nonce:      nonce,
				HashAlgo:   tc.algo,
				PcrIndices: []int32{0, 1, 2},
			})
			if err != nil {
				t.Fatalf("Attest() failed: %v", err)
			}
			oiakCert, _, err := parseLeafCertAndChain(resp.GetAttestationCert().GetOiakCert())
			if err != nil {
				t.Fatalf("parseLeafCertAndChain(oIAK) failed: %v", err)
			}
			if err := tpmutil.VerifyPCRQuoteAndQuoteSignature(
				ctx, tpmUtils, oiakCert, resp.GetQuoted(), resp.GetQuoteSignature(), resp.GetPcrValues(), nonce, tc.algo,
			); err != nil {
				t.Fatalf("VerifyPCRQuoteAndQuoteSignature() failed: %v", err)
			}
			if tc.role == cpb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY && resp.GetOidevidCert() == "" {
				t.Error("expected standby AttestResponse to include oidevid_cert")
			}
		})
	}
}
