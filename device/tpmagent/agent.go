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

// Package tpmagent implements a real TPM 2.0 device-side OpenConfig EnrollZ
// and AttestZ gRPC service backed by /dev/tpmrm0 or a swtpm/MSSIM transport.
package tpmagent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	cpb "github.com/openconfig/attestz/proto/common_definitions"
	apb "github.com/openconfig/attestz/proto/tpm_attestz"
	epb "github.com/openconfig/attestz/proto/tpm_enrollz"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Config configures a real TPM 2.0 device agent.
type Config struct {
	// TPM is an open TPM 2.0 transport (e.g. linuxtpm.Open("/dev/tpmrm0") or tcp.Open(...)).
	TPM transport.TPMCloser

	// ControlCardID identifies this control card / switch chassis.
	ControlCardID *cpb.ControlCardVendorId

	// VendorIAKCertPEM is the PEM-encoded Vendor IAK certificate binding the TPM IAK public key.
	// Optional if SignVendorCert is provided (useful for swtpm / lab provisioning).
	VendorIAKCertPEM string

	// VendorIDevIDCertPEM and IDevIDKey are the device's initial TLS identity.
	// If IDevIDKey is nil, a fresh P-384 key is generated.
	VendorIDevIDCertPEM string
	IDevIDKey           crypto.Signer

	// EventLogPath is the optional path to the TCG Crypto Agile binary event log
	// (e.g. /sys/kernel/security/tpm0/binary_bios_measurements).
	EventLogPath string

	// IAKHashAlg selects the TPM IAK signing hash algorithm (default: TPMAlgSHA384 with P-384).
	IAKHashAlg tpm2.TPMAlgID
}

// Agent serves TpmEnrollzService and TpmAttestzService using a real TPM 2.0.
type Agent struct {
	epb.UnimplementedTpmEnrollzServiceServer
	apb.UnimplementedTpmAttestzServiceServer

	mu            sync.RWMutex
	tpm           transport.TPMCloser
	iakHandle     tpm2.TPMHandle
	iakName       tpm2.TPM2BName
	iakPub        crypto.PublicKey
	iakHashAlg    tpm2.TPMAlgID
	controlCardID *cpb.ControlCardVendorId

	vendorIAKCertPEM    string
	vendorIDevIDCertPEM string
	idevidKey           crypto.Signer
	oiakCertPEM         string
	oidevidCertPEM      string
	activeTLSCert       *tls.Certificate
	eventLogPath        string
}

// New creates a TPM 2.0 backed Agent, creating a restricted ECDSA IAK signing key
// inside the TPM endorsement hierarchy.
func New(cfg Config) (*Agent, error) {
	if cfg.TPM == nil {
		return nil, errors.New("TPM transport is required")
	}
	if cfg.ControlCardID == nil {
		return nil, errors.New("ControlCardID is required")
	}

	hashAlg := cfg.IAKHashAlg
	curve := tpm2.TPMECCNistP384
	if hashAlg == 0 {
		hashAlg = tpm2.TPMAlgSHA384
	}
	if hashAlg == tpm2.TPMAlgSHA256 {
		curve = tpm2.TPMECCNistP256
	}

	// Create a restricted ECDSA signing key (IAK) in the TPM Endorsement Hierarchy.
	iakTemplate := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: hashAlg,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Restricted:          true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCParms{
				Scheme: tpm2.TPMTECCScheme{
					Scheme: tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgECDSA,
						&tpm2.TPMSSigSchemeECDSA{HashAlg: hashAlg},
					),
				},
				CurveID: curve,
			},
		),
	}

	createResp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(iakTemplate),
	}.Execute(cfg.TPM)
	if err != nil {
		return nil, fmt.Errorf("TPM2_CreatePrimary(IAK) failed: %w", err)
	}

	flushHandle := func() {
		if _, flushErr := (tpm2.FlushContext{FlushHandle: createResp.ObjectHandle}).Execute(cfg.TPM); flushErr != nil {
			fmt.Fprintf(os.Stderr, "TPM2_FlushContext(0x%x) failed: %v\n", createResp.ObjectHandle, flushErr)
		}
	}

	outPub, err := createResp.OutPublic.Contents()
	if err != nil {
		flushHandle()
		return nil, fmt.Errorf("failed parsing TPM IAK public area: %w", err)
	}
	iakPub, err := eccPubFromTPMTPublic(outPub)
	if err != nil {
		flushHandle()
		return nil, fmt.Errorf("failed extracting TPM IAK crypto.PublicKey: %w", err)
	}

	idevidKey := cfg.IDevIDKey
	if idevidKey == nil {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			flushHandle()
			return nil, fmt.Errorf("failed generating IDevID key: %w", err)
		}
		idevidKey = k
	}

	a := &Agent{
		tpm:                 cfg.TPM,
		iakHandle:           createResp.ObjectHandle,
		iakName:             createResp.Name,
		iakPub:              iakPub,
		iakHashAlg:          hashAlg,
		controlCardID:       cfg.ControlCardID,
		vendorIAKCertPEM:    cfg.VendorIAKCertPEM,
		vendorIDevIDCertPEM: cfg.VendorIDevIDCertPEM,
		idevidKey:           idevidKey,
		eventLogPath:        cfg.EventLogPath,
	}

	if cfg.VendorIDevIDCertPEM != "" {
		if err := a.setActiveTLSCertLocked(cfg.VendorIDevIDCertPEM); err != nil {
			_ = a.Close()
			return nil, fmt.Errorf("failed loading initial Vendor IDevID TLS cert: %w", err)
		}
	}

	return a, nil
}

// IAKPublicKey returns the hardware/TPM-generated IAK public key.
func (a *Agent) IAKPublicKey() crypto.PublicKey {
	return a.iakPub
}

// IDevIDPublicKey returns the device's IDevID public key.
func (a *Agent) IDevIDPublicKey() crypto.PublicKey {
	return a.idevidKey.Public()
}

// SetVendorCerts sets the Vendor IAK and Vendor IDevID certificates (and updates active TLS cert).
// Useful for lab / swtpm bootstrapping where the Vendor CA signs the freshly created TPM IAK key.
func (a *Agent) SetVendorCerts(vendorIAKCertPEM, vendorIDevIDCertPEM string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.vendorIAKCertPEM = vendorIAKCertPEM
	a.vendorIDevIDCertPEM = vendorIDevIDCertPEM
	if vendorIDevIDCertPEM != "" {
		return a.setActiveTLSCertLocked(vendorIDevIDCertPEM)
	}
	return nil
}

// GetCertificate implements tls.Config.GetCertificate so the gRPC server dynamically
// serves the active IDevID or rotated oIDevID certificate without restarting.
func (a *Agent) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.activeTLSCert == nil {
		return nil, errors.New("no active TLS certificate configured")
	}
	return a.activeTLSCert, nil
}

// Close flushes the TPM IAK handle. It does not close the caller-owned TPM transport.
func (a *Agent) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.iakHandle != 0 && a.tpm != nil {
		_, err := tpm2.FlushContext{FlushHandle: a.iakHandle}.Execute(a.tpm)
		a.iakHandle = 0
		return err
	}
	return nil
}

func (a *Agent) setActiveTLSCertLocked(certPEM string) error {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return errors.New("failed to decode TLS certificate PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse TLS certificate: %w", err)
	}
	a.activeTLSCert = &tls.Certificate{
		Certificate: [][]byte{block.Bytes},
		PrivateKey:  a.idevidKey,
		Leaf:        leaf,
	}
	return nil
}

// GetIakCert implements TpmEnrollzService.GetIakCert.
func (a *Agent) GetIakCert(_ context.Context, req *epb.GetIakCertRequest) (*epb.GetIakCertResponse, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if err := a.matchSelectionLocked(req.GetControlCardSelection()); err != nil {
		return nil, err
	}
	if a.vendorIAKCertPEM == "" || a.vendorIDevIDCertPEM == "" {
		return nil, status.Error(codes.FailedPrecondition, "vendor IAK/IDevID certificates not provisioned")
	}
	return &epb.GetIakCertResponse{
		ControlCardId:               a.controlCardID,
		IakCert:                     a.vendorIAKCertPEM,
		IdevidCert:                  a.vendorIDevIDCertPEM,
		AtomicCertRotationSupported: true,
	}, nil
}

// RotateOIakCert implements TpmEnrollzService.RotateOIakCert.
func (a *Agent) RotateOIakCert(_ context.Context, req *epb.RotateOIakCertRequest) (*epb.RotateOIakCertResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	updates := req.GetUpdates()
	if len(updates) == 0 {
		// Backward-compatible single-card fields.
		updates = []*epb.ControlCardCertUpdate{
			{
				ControlCardSelection: req.GetControlCardSelection(), //nolint:staticcheck // legacy fallback
				OiakCert:             req.GetOiakCert(),             //nolint:staticcheck // legacy fallback
				OidevidCert:          req.GetOidevidCert(),          //nolint:staticcheck // legacy fallback
			},
		}
	}

	for _, u := range updates {
		if err := a.matchSelectionLocked(u.GetControlCardSelection()); err != nil {
			return nil, err
		}
		if err := verifyCertMatchesPublicKey(u.GetOiakCert(), a.iakPub); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "oIAK cert does not match TPM IAK public key: %v", err)
		}
		if u.GetOidevidCert() != "" {
			if err := verifyCertMatchesPublicKey(u.GetOidevidCert(), a.idevidKey.Public()); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "oIDevID cert does not match device IDevID public key: %v", err)
			}
		}
	}

	// Commit atomically after all validations succeed.
	for _, u := range updates {
		a.oiakCertPEM = u.GetOiakCert()
		if u.GetOidevidCert() != "" {
			a.oidevidCertPEM = u.GetOidevidCert()
			if err := a.setActiveTLSCertLocked(u.GetOidevidCert()); err != nil {
				return nil, status.Errorf(codes.Internal, "failed rotating active TLS certificate: %v", err)
			}
		}
	}

	return &epb.RotateOIakCertResponse{}, nil
}

// Attest implements TpmAttestzService.Attest using real TPM2_PCR_Read and TPM2_Quote.
func (a *Agent) Attest(_ context.Context, req *apb.AttestRequest) (*apb.AttestResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := a.matchSelectionLocked(req.GetControlCardSelection()); err != nil {
		return nil, err
	}
	if a.oiakCertPEM == "" {
		return nil, status.Errorf(codes.FailedPrecondition, "control card %s is not enrolled (missing oIAK cert)", a.controlCardID.GetControlCardSerial())
	}
	if len(req.GetPcrIndices()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "pcr_indices must not be empty")
	}

	tpmHashAlg, err := protoToTPMHashAlg(req.GetHashAlgo())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}

	sortedIndices := append([]int32(nil), req.GetPcrIndices()...)
	sort.Slice(sortedIndices, func(i, j int) bool { return sortedIndices[i] < sortedIndices[j] })

	pcrValues, err := a.readPCRsLocked(tpmHashAlg, sortedIndices)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "TPM2_PCR_Read failed: %v", err)
	}

	pcrSelect := makePCRSelection(tpmHashAlg, sortedIndices)
	quoteCmd := tpm2.Quote{
		SignHandle: tpm2.AuthHandle{
			Handle: a.iakHandle,
			Name:   a.iakName,
			Auth:   tpm2.PasswordAuth(nil),
		},
		QualifyingData: tpm2.TPM2BData{Buffer: req.GetNonce()},
		InScheme: tpm2.TPMTSigScheme{
			Scheme: tpm2.TPMAlgNull,
		},
		PCRSelect: pcrSelect,
	}
	var quoteResp *tpm2.QuoteResponse
	for attempt := 0; attempt < 5; attempt++ {
		quoteResp, err = quoteCmd.Execute(a.tpm)
		if !errors.Is(err, tpm2.TPMRCRetry) {
			break
		}
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "TPM2_Quote failed: %v", err)
	}

	var eventLog []byte
	if a.eventLogPath != "" {
		data, err := os.ReadFile(a.eventLogPath)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed reading event log %s: %v", a.eventLogPath, err)
		}
		eventLog = data
	}

	quotedBytes := quoteResp.Quoted.Bytes()
	sigBytes := tpm2.Marshal(quoteResp.Signature)

	return &apb.AttestResponse{
		ControlCardId:  a.controlCardID,
		PcrValues:      pcrValues,
		Quoted:         quotedBytes,
		QuoteSignature: sigBytes,
		AttestationCert: &apb.AttestResponse_AttestationCert{
			Value: &apb.AttestResponse_AttestationCert_OiakCert{
				OiakCert: a.oiakCertPEM,
			},
		},
		EventlogBytes: eventLog,
		Format:        apb.AttestResponse_ATTESTATION_FORMAT_TPM_RAW,
	}, nil
}

func (a *Agent) readPCRsLocked(hashAlg tpm2.TPMAlgID, sortedIndices []int32) (map[int32][]byte, error) {
	result := make(map[int32][]byte, len(sortedIndices))
	// Read in chunks of up to 8 PCRs (TPM2_PCR_Read may return <= 8 digests per call).
	for start := 0; start < len(sortedIndices); start += 8 {
		end := start + 8
		if end > len(sortedIndices) {
			end = len(sortedIndices)
		}
		chunk := sortedIndices[start:end]
		resp, err := tpm2.PCRRead{
			PCRSelectionIn: makePCRSelection(hashAlg, chunk),
		}.Execute(a.tpm)
		if err != nil {
			return nil, err
		}
		if len(resp.PCRValues.Digests) != len(chunk) {
			return nil, fmt.Errorf("TPM2_PCR_Read returned %d digests for %d requested PCRs", len(resp.PCRValues.Digests), len(chunk))
		}
		for i, idx := range chunk {
			result[idx] = append([]byte(nil), resp.PCRValues.Digests[i].Buffer...)
		}
	}
	return result, nil
}

func (a *Agent) matchSelectionLocked(sel *cpb.ControlCardSelection) error {
	if sel == nil {
		return nil
	}
	switch id := sel.GetControlCardId().(type) {
	case *cpb.ControlCardSelection_Role:
		if id.Role != cpb.ControlCardRole_CONTROL_CARD_ROLE_UNSPECIFIED && id.Role != a.controlCardID.GetControlCardRole() {
			return status.Errorf(codes.NotFound, "control card role %v not found (this card is %v)", id.Role, a.controlCardID.GetControlCardRole())
		}
	case *cpb.ControlCardSelection_Serial:
		if id.Serial != "" && id.Serial != a.controlCardID.GetControlCardSerial() {
			return status.Errorf(codes.NotFound, "control card serial %q not found", id.Serial)
		}
	case *cpb.ControlCardSelection_Slot:
		if id.Slot != "" && id.Slot != a.controlCardID.GetControlCardSlot() {
			return status.Errorf(codes.NotFound, "control card slot %q not found", id.Slot)
		}
	}
	return nil
}

func protoToTPMHashAlg(algo cpb.Tpm20HashAlgo) (tpm2.TPMAlgID, error) {
	switch algo {
	case cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256:
		return tpm2.TPMAlgSHA256, nil
	case cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384:
		return tpm2.TPMAlgSHA384, nil
	default:
		return 0, fmt.Errorf("unsupported hash algorithm %v", algo)
	}
}

func makePCRSelection(hashAlg tpm2.TPMAlgID, indices []int32) tpm2.TPMLPCRSelection {
	mask := make([]byte, 3)
	for _, idx := range indices {
		if idx >= 0 && idx <= 23 {
			mask[idx/8] |= 1 << (idx % 8)
		}
	}
	return tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      hashAlg,
				PCRSelect: mask,
			},
		},
	}
}

func eccPubFromTPMTPublic(pub *tpm2.TPMTPublic) (*ecdsa.PublicKey, error) {
	eccDetail, err := pub.Parameters.ECCDetail()
	if err != nil {
		return nil, fmt.Errorf("not an ECC public key: %w", err)
	}
	eccPoint, err := pub.Unique.ECC()
	if err != nil {
		return nil, fmt.Errorf("missing ECC point: %w", err)
	}
	var c elliptic.Curve
	switch eccDetail.CurveID {
	case tpm2.TPMECCNistP256:
		c = elliptic.P256()
	case tpm2.TPMECCNistP384:
		c = elliptic.P384()
	case tpm2.TPMECCNistP521:
		c = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported ECC curve 0x%x", eccDetail.CurveID)
	}
	coordLen := (c.Params().BitSize + 7) / 8
	uncompressed := make([]byte, 1+2*coordLen)
	uncompressed[0] = 0x04
	xBuf := eccPoint.X.Buffer
	yBuf := eccPoint.Y.Buffer
	if len(xBuf) > coordLen || len(yBuf) > coordLen {
		return nil, fmt.Errorf("ECC point coordinate exceeds %d bytes", coordLen)
	}
	copy(uncompressed[1+coordLen-len(xBuf):1+coordLen], xBuf)
	copy(uncompressed[1+2*coordLen-len(yBuf):1+2*coordLen], yBuf)
	return ecdsa.ParseUncompressedPublicKey(c, uncompressed)
}

func verifyCertMatchesPublicKey(certPEM string, expectedPub crypto.PublicKey) error {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return errors.New("failed to decode certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %w", err)
	}
	eq, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(expectedPub) {
		return errors.New("certificate public key mismatch")
	}
	return nil
}
