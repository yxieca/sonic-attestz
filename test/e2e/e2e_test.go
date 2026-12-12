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

// Package e2e provides end-to-end integration tests exercising the full
// TPM 2.0 EnrollZ -> mTLS oIDevID rotation -> AttestZ workflow across
// device/emulator, service/biz, test/caservice, and service/attest/reference.
package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	cpb "github.com/openconfig/attestz/proto/common_definitions"
	epb "github.com/openconfig/attestz/proto/tpm_enrollz"
	"github.com/openconfig/attestz/service/biz"
	"github.com/openconfig/attestz/test/caservice"
)

func reservePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() failed: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func waitForTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to listen", addr)
}

func writeSelfSignedCA(t *testing.T, certPath, keyPath, cn string) {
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
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate() failed: %v", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("WriteFile(%s) failed: %v", certPath, err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey() failed: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("WriteFile(%s) failed: %v", keyPath, err)
	}
}

func buildBinary(t *testing.T, repoRoot, pkg, outPath string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", outPath, pkg)
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s failed: %v\n%s", pkg, err, string(out))
	}
}

func startProcess(t *testing.T, bin string, args ...string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start %s: %v", bin, err)
	}
	t.Cleanup(func() {
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Logf("cleanup kill %s: %v", bin, err)
		}
		if err := cmd.Wait(); err != nil {
			t.Logf("cleanup wait %s: %v", bin, err)
		}
	})
}

type e2eEnrollzDeps struct {
	biz.DefaultTpmCertVerifier
	client epb.TpmEnrollzServiceClient
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
}

func (d *e2eEnrollzDeps) GetIakCert(ctx context.Context, req *epb.GetIakCertRequest) (*epb.GetIakCertResponse, error) {
	return d.client.GetIakCert(ctx, req)
}
func (d *e2eEnrollzDeps) RotateOIakCert(ctx context.Context, req *epb.RotateOIakCertRequest) (*epb.RotateOIakCertResponse, error) {
	return d.client.RotateOIakCert(ctx, req)
}
func (d *e2eEnrollzDeps) RotateAIKCert(ctx context.Context, opts ...grpc.CallOption) (epb.TpmEnrollzService_RotateAIKCertClient, error) {
	return d.client.RotateAIKCert(ctx, opts...)
}
func (d *e2eEnrollzDeps) GetControlCardVendorID(ctx context.Context, req *epb.GetControlCardVendorIDRequest) (*epb.GetControlCardVendorIDResponse, error) {
	return d.client.GetControlCardVendorID(ctx, req)
}
func (d *e2eEnrollzDeps) Challenge(ctx context.Context, req *epb.ChallengeRequest) (*epb.ChallengeResponse, error) {
	return d.client.Challenge(ctx, req)
}
func (d *e2eEnrollzDeps) GetIdevidCsr(ctx context.Context, req *epb.GetIdevidCsrRequest) (*epb.GetIdevidCsrResponse, error) {
	return d.client.GetIdevidCsr(ctx, req)
}

func (d *e2eEnrollzDeps) signOwnerCert(cardID *cpb.ControlCardVendorId, pubPem string, isIDevID bool) (string, error) {
	block, _ := pem.Decode([]byte(pubPem))
	if block == nil {
		return "", fmt.Errorf("failed to decode public key PEM")
	}
	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	sn := cardID.GetControlCardSerial()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   sn,
			SerialNumber: sn,
			Organization: []string{"SONiC Switch Owner"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if isIDevID {
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, d.caCert, pubKey, d.caKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func (d *e2eEnrollzDeps) IssueOwnerIakCert(_ context.Context, req *biz.IssueOwnerIakCertReq) (*biz.IssueOwnerIakCertResp, error) {
	certPem, err := d.signOwnerCert(req.CardID, req.IakPubPem, false)
	if err != nil {
		return nil, err
	}
	return &biz.IssueOwnerIakCertResp{OwnerIakCertPem: certPem}, nil
}

func (d *e2eEnrollzDeps) IssueOwnerIDevIDCert(_ context.Context, req *biz.IssueOwnerIDevIDCertReq) (*biz.IssueOwnerIDevIDCertResp, error) {
	certPem, err := d.signOwnerCert(req.CardID, req.IDevIDPubPem, true)
	if err != nil {
		return nil, err
	}
	return &biz.IssueOwnerIDevIDCertResp{OwnerIDevIDCertPem: certPem}, nil
}

func (d *e2eEnrollzDeps) IssueAikCert(_ context.Context, req *biz.IssueAikCertReq) (*biz.IssueAikCertResp, error) {
	certPem, err := d.signOwnerCert(req.CardID, req.AikPubPem, false)
	if err != nil {
		return nil, err
	}
	return &biz.IssueAikCertResp{AikCertPem: certPem}, nil
}

func loadCAKeyPair(t *testing.T, certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed: %v", certPath, err)
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed: %v", keyPath, err)
	}
	cb, _ := pem.Decode(certBytes)
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate() failed: %v", err)
	}
	kb, _ := pem.Decode(keyBytes)
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		t.Fatalf("ParseECPrivateKey() failed: %v", err)
	}
	return cert, key
}

func TestE2E_EnrollzAndAttestz_PositiveAndNegative(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("filepath.Abs() failed: %v", err)
	}
	workDir := t.TempDir()

	deviceBin := filepath.Join(workDir, "device_emulator")
	attestBin := filepath.Join(workDir, "attest")
	buildBinary(t, repoRoot, "./device/emulator", deviceBin)
	buildBinary(t, repoRoot, "./service/attest/reference", attestBin)

	vendorCACert := filepath.Join(workDir, "vendorca.crt")
	vendorCAKey := filepath.Join(workDir, "vendorca.key")
	ownerCACert := filepath.Join(workDir, "ownerca.crt")
	ownerCAKey := filepath.Join(workDir, "ownerca.key")
	rogueCACert := filepath.Join(workDir, "rogueca.crt")
	rogueCAKey := filepath.Join(workDir, "rogueca.key")
	writeSelfSignedCA(t, vendorCACert, vendorCAKey, "SONiC Vendor Root CA")
	writeSelfSignedCA(t, ownerCACert, ownerCAKey, "SONiC Owner Root CA")
	writeSelfSignedCA(t, rogueCACert, rogueCAKey, "Untrusted Rogue CA")

	devicePort := reservePort(t)
	deviceAddr := fmt.Sprintf("127.0.0.1:%d", devicePort)
	startProcess(t, deviceBin,
		"--port="+deviceAddr,
		"--ca_cert="+vendorCACert,
		"--ca_key="+vendorCAKey,
		"--owner_ca_cert="+ownerCACert,
	)
	waitForTCP(t, deviceAddr, 5*time.Second)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	pki, err := caservice.NewEngine(ctx, vendorCACert, ownerCACert, ownerCAKey)
	if err != nil {
		t.Fatalf("caservice.NewEngine() failed: %v", err)
	}
	clientCertPEM, clientKeyPEM, err := pki.GenerateClientCredentials()
	if err != nil {
		t.Fatalf("GenerateClientCredentials() failed: %v", err)
	}
	clientTLSCert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		t.Fatalf("tls.X509KeyPair() failed: %v", err)
	}

	// 1. EnrollZ: connect using Vendor CA trust bundle (device starts with Vendor IDevID).
	enrollConn, err := grpc.NewClient(deviceAddr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:      pki.DeviceTrustBundle(),
		Certificates: []tls.Certificate{clientTLSCert},
		ServerName:   "localhost",
	})))
	if err != nil {
		t.Fatalf("grpc.NewClient(enrollz) failed: %v", err)
	}
	defer enrollConn.Close()

	ownerCert, ownerKey := loadCAKeyPair(t, ownerCACert, ownerCAKey)
	deps := &e2eEnrollzDeps{
		client: epb.NewTpmEnrollzServiceClient(enrollConn),
		caCert: ownerCert,
		caKey:  ownerKey,
	}

	if err := biz.EnrollControlCard(ctx, &biz.EnrollControlCardReq{
		ControlCardSelections: []*cpb.ControlCardSelection{
			{ControlCardId: &cpb.ControlCardSelection_Role{Role: cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE}},
			{ControlCardId: &cpb.ControlCardSelection_Role{Role: cpb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY}},
		},
		Deps:                 deps,
		CertVerificationOpts: x509.VerifyOptions{Roots: pki.DeviceTrustBundle()},
		SSLProfileID:         "sonic-owner-profile",
	}); err != nil {
		t.Fatalf("EnrollControlCard() failed: %v", err)
	}

	// 2. AttestZ (positive): device now serves Owner-signed oIDevID over mTLS; run reference attest CLI
	// against BOTH active and standby control cards.
	goodPCRs := `{"0":"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30","1":"1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40","2":"2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50"}`

	for _, role := range []string{"CONTROL_CARD_ROLE_ACTIVE", "CONTROL_CARD_ROLE_STANDBY"} {
		t.Run("AttestPositive_"+role, func(t *testing.T) {
			cmd := exec.CommandContext(ctx, attestBin,
				"--addr="+deviceAddr,
				"--owner_ca_cert="+ownerCACert,
				"--owner_ca_key="+ownerCAKey,
				"--hash_algo=SHA384",
				"--control_card_role="+role,
				"--expected_pcrs="+goodPCRs,
				"--alsologtostderr",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("attest CLI (%s) failed: %v\n%s", role, err, string(out))
			}
			if !strings.Contains(string(out), "Remote attestation verification succeeded") {
				t.Errorf("unexpected attest CLI output:\n%s", string(out))
			}
		})
	}

	// 3. AttestZ (negative — tampered PCR / Secure Boot violation).
	t.Run("AttestNegative_TamperedPCR", func(t *testing.T) {
		badPCRs := `{"0":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}`
		cmd := exec.CommandContext(ctx, attestBin,
			"--addr="+deviceAddr,
			"--owner_ca_cert="+ownerCACert,
			"--owner_ca_key="+ownerCAKey,
			"--hash_algo=SHA384",
			"--control_card_role=CONTROL_CARD_ROLE_ACTIVE",
			"--expected_pcrs="+badPCRs,
			"--alsologtostderr",
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected attest CLI to fail on PCR mismatch, but it succeeded:\n%s", string(out))
		}
		if !strings.Contains(string(out), "policy failure: PCR 0") {
			t.Errorf("expected PCR 0 policy failure message, got:\n%s", string(out))
		}
	})

	// 4. AttestZ (negative — untrusted CA).
	t.Run("AttestNegative_UntrustedCA", func(t *testing.T) {
		cmd := exec.CommandContext(ctx, attestBin,
			"--addr="+deviceAddr,
			"--owner_ca_cert="+rogueCACert,
			"--owner_ca_key="+rogueCAKey,
			"--hash_algo=SHA384",
			"--control_card_role=CONTROL_CARD_ROLE_ACTIVE",
			"--expected_pcrs="+goodPCRs,
			"--alsologtostderr",
		)
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("expected attest CLI to fail with untrusted CA, but it succeeded:\n%s", string(out))
		}
	})
}
