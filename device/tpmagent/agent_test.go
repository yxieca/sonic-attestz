// Copyright 2026 Google LLC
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

package tpmagent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/tcp"
	cpb "github.com/openconfig/attestz/proto/common_definitions"
	apb "github.com/openconfig/attestz/proto/tpm_attestz"
	epb "github.com/openconfig/attestz/proto/tpm_enrollz"
	"github.com/openconfig/attestz/service/biz"
	"github.com/openconfig/attestz/test/caservice"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func startSwtpm(t *testing.T) (*tcp.TPM, func()) {
	t.Helper()
	swtpmBin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm not installed; skipping real TPM 2.0 swtpm test")
	}

	// Pick two free ephemeral TCP ports.
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate cmd port: %v", err)
	}
	cmdPort := l1.Addr().(*net.TCPAddr).Port
	l1.Close()

	l2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate ctrl port: %v", err)
	}
	ctrlPort := l2.Addr().(*net.TCPAddr).Port
	l2.Close()

	stateDir := t.TempDir()
	cmd := exec.Command(swtpmBin, "socket",
		"--tpm2",
		"--tpmstate", "dir="+stateDir,
		"--server", fmt.Sprintf("type=tcp,port=%d,bindaddr=127.0.0.1", cmdPort),
		"--ctrl", fmt.Sprintf("type=tcp,port=%d,bindaddr=127.0.0.1", ctrlPort),
		"--flags", "not-need-init,startup-clear",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting swtpm: %v", err)
	}

	var tpmConn *tcp.TPM
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tpmConn, err = tcp.Open(tcp.Config{
			CommandAddress:  fmt.Sprintf("127.0.0.1:%d", cmdPort),
			PlatformAddress: fmt.Sprintf("127.0.0.1:%d", ctrlPort),
		})
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if tpmConn == nil {
		if killErr := cmd.Process.Kill(); killErr != nil {
			t.Logf("kill swtpm: %v", killErr)
		}
		t.Fatalf("failed connecting to swtpm: %v", err)
	}

	cleanup := func() {
		if closeErr := tpmConn.Close(); closeErr != nil {
			t.Logf("close swtpm conn: %v", closeErr)
		}
		if killErr := cmd.Process.Kill(); killErr != nil {
			t.Logf("kill swtpm: %v", killErr)
		}
		if waitErr := cmd.Wait(); waitErr != nil {
			t.Logf("wait swtpm: %v", waitErr)
		}
	}
	return tpmConn, cleanup
}

func generateTestCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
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
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatalf("write CA cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal CA key: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatalf("write CA key: %v", err)
	}
	return cert, key, certPath, keyPath
}

func signLeafCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, pub crypto.PublicKey, serial string, isServer bool) string {
	t.Helper()
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatalf("generate cert serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject: pkix.Name{
			CommonName:   serial,
			SerialNumber: serial,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		t.Fatalf("sign leaf cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type swtpmEnrollzDeps struct {
	biz.DefaultTpmCertVerifier
	client epb.TpmEnrollzServiceClient
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
}

func (d *swtpmEnrollzDeps) GetIakCert(ctx context.Context, req *epb.GetIakCertRequest) (*epb.GetIakCertResponse, error) {
	return d.client.GetIakCert(ctx, req)
}

func (d *swtpmEnrollzDeps) RotateOIakCert(ctx context.Context, req *epb.RotateOIakCertRequest) (*epb.RotateOIakCertResponse, error) {
	return d.client.RotateOIakCert(ctx, req)
}

func (d *swtpmEnrollzDeps) RotateAIKCert(ctx context.Context, opts ...grpc.CallOption) (epb.TpmEnrollzService_RotateAIKCertClient, error) {
	return d.client.RotateAIKCert(ctx, opts...)
}

func (d *swtpmEnrollzDeps) GetControlCardVendorID(ctx context.Context, req *epb.GetControlCardVendorIDRequest) (*epb.GetControlCardVendorIDResponse, error) {
	return d.client.GetControlCardVendorID(ctx, req)
}

func (d *swtpmEnrollzDeps) Challenge(ctx context.Context, req *epb.ChallengeRequest) (*epb.ChallengeResponse, error) {
	return d.client.Challenge(ctx, req)
}

func (d *swtpmEnrollzDeps) GetIdevidCsr(ctx context.Context, req *epb.GetIdevidCsrRequest) (*epb.GetIdevidCsrResponse, error) {
	return d.client.GetIdevidCsr(ctx, req)
}

func (d *swtpmEnrollzDeps) signOwnerCert(cardID *cpb.ControlCardVendorId, pubPEM string, isServer bool) (string, error) {
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		return "", fmt.Errorf("failed to decode public key PEM")
	}
	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", err
	}
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return "", err
	}
	cardSN := cardID.GetControlCardSerial()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject: pkix.Name{
			CommonName:   cardSN,
			SerialNumber: cardSN,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, d.caCert, pubKey, d.caKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func (d *swtpmEnrollzDeps) IssueOwnerIakCert(_ context.Context, req *biz.IssueOwnerIakCertReq) (*biz.IssueOwnerIakCertResp, error) {
	certPEM, err := d.signOwnerCert(req.CardID, req.IakPubPem, false)
	if err != nil {
		return nil, err
	}
	return &biz.IssueOwnerIakCertResp{OwnerIakCertPem: certPEM}, nil
}

func (d *swtpmEnrollzDeps) IssueOwnerIDevIDCert(_ context.Context, req *biz.IssueOwnerIDevIDCertReq) (*biz.IssueOwnerIDevIDCertResp, error) {
	certPEM, err := d.signOwnerCert(req.CardID, req.IDevIDPubPem, true)
	if err != nil {
		return nil, err
	}
	return &biz.IssueOwnerIDevIDCertResp{OwnerIDevIDCertPem: certPEM}, nil
}

func (d *swtpmEnrollzDeps) IssueAikCert(_ context.Context, req *biz.IssueAikCertReq) (*biz.IssueAikCertResp, error) {
	certPEM, err := d.signOwnerCert(req.CardID, req.AikPubPem, false)
	if err != nil {
		return nil, err
	}
	return &biz.IssueAikCertResp{AikCertPem: certPEM}, nil
}

func TestAgent_RealSwtpm_EnrollAndAttest(t *testing.T) {
	tpmConn, cleanupSwtpm := startSwtpm(t)
	defer cleanupSwtpm()

	// Extend PCR[0] and PCR[7] in the real swtpm with simulated UEFI Secure Boot measurements.
	ev0 := sha256.Sum256([]byte("OVMF_SECBOOT_CODE"))
	ev7 := sha256.Sum256([]byte("SecureBoot=1"))
	for _, item := range []struct {
		pcr    tpm2.TPMHandle
		digest []byte
	}{
		{0, ev0[:]},
		{7, ev7[:]},
	} {
		if _, err := (tpm2.PCRExtend{
			PCRHandle: tpm2.AuthHandle{
				Handle: item.pcr,
				Auth:   tpm2.PasswordAuth(nil),
			},
			Digests: tpm2.TPMLDigestValues{
				Digests: []tpm2.TPMTHA{
					{HashAlg: tpm2.TPMAlgSHA256, Digest: item.digest},
				},
			},
		}).Execute(tpmConn); err != nil {
			t.Fatalf("TPM2_PCR_Extend(%d) failed: %v", item.pcr, err)
		}
	}

	vendorCACert, vendorCAKey, vendorCAPath, _ := generateTestCA(t, "SONiC Vendor CA")
	ownerCACert, ownerCAKey, ownerCAPath, ownerCAKeyPath := generateTestCA(t, "SONiC Owner CA")

	cardID := &cpb.ControlCardVendorId{
		ControlCardRole:     cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
		ControlCardSerial:   "sonic-kvm-card-1",
		ControlCardSlot:     "slot-1",
		ChassisManufacturer: "SONiC-VS",
		ChassisPartNumber:   "KVM-UEFI-TPM2",
		ChassisSerialNumber: "sonic-kvm-chassis-1",
	}

	agent, err := New(Config{
		TPM:           tpmConn,
		ControlCardID: cardID,
		IAKHashAlg:    tpm2.TPMAlgSHA256,
	})
	if err != nil {
		t.Fatalf("tpmagent.New failed: %v", err)
	}
	defer agent.Close()

	vendorIAKPEM := signLeafCert(t, vendorCACert, vendorCAKey, agent.IAKPublicKey(), cardID.ControlCardSerial, false)
	vendorIDevIDPEM := signLeafCert(t, vendorCACert, vendorCAKey, agent.IDevIDPublicKey(), cardID.ControlCardSerial, true)
	if err := agent.SetVendorCerts(vendorIAKPEM, vendorIDevIDPEM); err != nil {
		t.Fatalf("SetVendorCerts failed: %v", err)
	}

	ownerPool := x509.NewCertPool()
	ownerPool.AddCert(ownerCACert)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		GetCertificate: agent.GetCertificate,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      ownerPool,
	})))
	epb.RegisterTpmEnrollzServiceServer(srv, agent)
	apb.RegisterTpmAttestzServiceServer(srv, agent)
	go func() {
		if serveErr := srv.Serve(lis); serveErr != nil {
			t.Logf("grpc server exited: %v", serveErr)
		}
	}()
	defer srv.Stop()

	ctx := context.Background()
	pki, err := caservice.NewEngine(ctx, vendorCAPath, ownerCAPath, ownerCAKeyPath)
	if err != nil {
		t.Fatalf("caservice.NewEngine: %v", err)
	}
	clientCertPEM, clientKeyPEM, err := pki.GenerateClientCredentials()
	if err != nil {
		t.Fatalf("GenerateClientCredentials: %v", err)
	}
	clientTLSCert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		t.Fatalf("tls.X509KeyPair: %v", err)
	}

	// 1. Run real EnrollZ over Vendor TLS.
	enrollConn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:      pki.DeviceTrustBundle(),
		Certificates: []tls.Certificate{clientTLSCert},
		ServerName:   "localhost",
	})))
	if err != nil {
		t.Fatalf("dial enrollz: %v", err)
	}
	defer enrollConn.Close()

	deps := &swtpmEnrollzDeps{
		client: epb.NewTpmEnrollzServiceClient(enrollConn),
		caCert: ownerCACert,
		caKey:  ownerCAKey,
	}
	if err := biz.EnrollControlCard(ctx, &biz.EnrollControlCardReq{
		ControlCardSelections: []*cpb.ControlCardSelection{
			{ControlCardId: &cpb.ControlCardSelection_Role{Role: cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE}},
		},
		Deps:                 deps,
		CertVerificationOpts: x509.VerifyOptions{Roots: pki.DeviceTrustBundle()},
		SSLProfileID:         "tls",
	}); err != nil {
		t.Fatalf("EnrollControlCard against real swtpm failed: %v", err)
	}

	// 2. Connect over rotated Owner mTLS (trusting ONLY Owner CA) and call real TPM2_Quote.
	attestConn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:      ownerPool,
		Certificates: []tls.Certificate{clientTLSCert},
		ServerName:   "localhost",
	})))
	if err != nil {
		t.Fatalf("dial attestz: %v", err)
	}
	defer attestConn.Close()

	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	attestClient := apb.NewTpmAttestzServiceClient(attestConn)
	resp, err := attestClient.Attest(ctx, &apb.AttestRequest{
		ControlCardSelection: &cpb.ControlCardSelection{
			ControlCardId: &cpb.ControlCardSelection_Role{Role: cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE},
		},
		Nonce:      nonce,
		HashAlgo:   cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256,
		PcrIndices: []int32{0, 7},
	})
	if err != nil {
		t.Fatalf("Attest RPC against real swtpm failed: %v", err)
	}

	// Verify the returned PCR values match SHA256(0x00*32 || ev0) and SHA256(0x00*32 || ev7).
	exp0 := sha256.Sum256(append(make([]byte, 32), ev0[:]...))
	exp7 := sha256.Sum256(append(make([]byte, 32), ev7[:]...))
	if string(resp.GetPcrValues()[0]) != string(exp0[:]) {
		t.Fatalf("PCR[0] mismatch: got %x, want %x", resp.GetPcrValues()[0], exp0)
	}
	if string(resp.GetPcrValues()[7]) != string(exp7[:]) {
		t.Fatalf("PCR[7] mismatch: got %x, want %x", resp.GetPcrValues()[7], exp7)
	}

	// Verify the real TPM2_Quote structure and ECDSA signature with the oIAK cert.
	block, _ := pem.Decode([]byte(resp.GetAttestationCert().GetOiakCert()))
	if block == nil {
		t.Fatal("missing oIAK PEM in AttestResponse")
	}
	oiakCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse oIAK cert: %v", err)
	}
	if _, err := oiakCert.Verify(x509.VerifyOptions{Roots: ownerPool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("oIAK chain verify failed: %v", err)
	}

	quotedHash := sha256.Sum256(resp.GetQuoted())
	tpmSig, err := tpm2.Unmarshal[tpm2.TPMTSignature](resp.GetQuoteSignature())
	if err != nil {
		t.Fatalf("unmarshal TPMTSignature: %v", err)
	}
	eccSig, err := tpmSig.Signature.ECDSA()
	if err != nil {
		t.Fatalf("extract ECDSA signature: %v", err)
	}
	r := new(big.Int).SetBytes(eccSig.SignatureR.Buffer)
	s := new(big.Int).SetBytes(eccSig.SignatureS.Buffer)
	if !ecdsa.Verify(oiakCert.PublicKey.(*ecdsa.PublicKey), quotedHash[:], r, s) {
		t.Fatal("real swtpm TPM2_Quote ECDSA signature verification failed")
	}
}
