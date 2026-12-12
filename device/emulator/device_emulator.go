// Copyright 2024 Google LLC
// Modifications Copyright 2026 Ying Xie (sonic-attestz)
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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/golang/glog"
	"github.com/google/go-tpm/tpm2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	cpb "github.com/openconfig/attestz/proto/common_definitions"
	apb "github.com/openconfig/attestz/proto/tpm_attestz"
	epb "github.com/openconfig/attestz/proto/tpm_enrollz"
)

var (
	port            = flag.String("port", "4321", "Port to listen on")
	caCertOut       = flag.String("ca_cert_out", "", "Optional path to write the vendor CA certificate PEM")
	caCertFile      = flag.String("ca_cert", "", "Optional path to existing vendor CA certificate PEM")
	caKeyFile       = flag.String("ca_key", "", "Optional path to existing vendor CA private key PEM")
	ownerCACertFile = flag.String("owner_ca_cert", "", "Optional path to switch owner CA certificate PEM file to verify client certificates")
	insecureConn    = flag.Bool("insecure", false, "Use plaintext (insecure) connection instead of TLS")
)

// CardState holds the certificate, key, PCR, and identity state of a control card.
type CardState struct {
	VendorID           *cpb.ControlCardVendorId
	IakKey             *ecdsa.PrivateKey
	IdevidKey          *ecdsa.PrivateKey
	IakCertPem         string
	IdevidCertPem      string
	OwnerIakCertPem    string
	OwnerIdevidCertPem string
	PCRsSHA256         map[int32][]byte
	PCRsSHA384         map[int32][]byte
}

// DeviceServer implements epb.TpmEnrollzServiceServer and apb.TpmAttestzServiceServer for the emulator.
type DeviceServer struct {
	epb.UnimplementedTpmEnrollzServiceServer
	apb.UnimplementedTpmAttestzServiceServer

	mu           sync.RWMutex
	caCertPem    string
	activeCard   *CardState
	standbyCard  *CardState
	sslProfileID string
	tlsCert      tls.Certificate
}

// CaCertPem returns the vendor CA certificate PEM string.
func (s *DeviceServer) CaCertPem() string {
	return s.caCertPem
}

// TLSCertificate returns the device server's current TLS certificate.
func (s *DeviceServer) TLSCertificate() tls.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tlsCert
}

// ActiveCard returns the active card state.
func (s *DeviceServer) ActiveCard() *CardState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeCard
}

// StandbyCard returns the standby card state.
func (s *DeviceServer) StandbyCard() *CardState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.standbyCard
}

// SslProfileID returns the configured SSL profile ID.
func (s *DeviceServer) SslProfileID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sslProfileID
}

// SetPCR updates a simulated PCR value on the selected control card for testing.
func (s *DeviceServer) SetPCR(role cpb.ControlCardRole, algo cpb.Tpm20HashAlgo, index int32, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	card := s.activeCard
	if role == cpb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY {
		card = s.standbyCard
	}
	cp := make([]byte, len(value))
	copy(cp, value)
	switch algo {
	case cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256:
		card.PCRsSHA256[index] = cp
	case cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384:
		card.PCRsSHA384[index] = cp
	default:
		return fmt.Errorf("unsupported hash algo %v", algo)
	}
	return nil
}

func defaultPCRBanks() (map[int32][]byte, map[int32][]byte) {
	sha256Bank := make(map[int32][]byte, 24)
	sha384Bank := make(map[int32][]byte, 24)
	for i := int32(0); i < 24; i++ {
		seed := fmt.Sprintf("sonic-emulator-pcr-%d", i)
		h256 := sha256.Sum256([]byte(seed))
		h384 := sha512.Sum384([]byte(seed))
		sha256Bank[i] = h256[:]
		sha384Bank[i] = h384[:]
	}
	// Match the reference example-device golden PCRs for PCR 0..2 in SHA-384.
	for idx, hexVal := range map[int32]string{
		0: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30",
		1: "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40",
		2: "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50",
	} {
		if b, err := hex.DecodeString(hexVal); err == nil {
			sha384Bank[idx] = b
		}
	}
	return sha256Bank, sha384Bank
}

func generateCert(tmpl, parent *x509.Certificate, pub, priv any) (string, []byte, error) {
	certDer, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		return "", nil, err
	}
	certPem := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDer,
	})
	return string(certPem), certDer, nil
}

func generateCardCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, serial string, isIDevID bool) (*ecdsa.PrivateKey, string, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, "", nil, fmt.Errorf("failed to generate card key: %w", err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, "", nil, fmt.Errorf("failed to generate card serial number: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   serial,
			SerialNumber: serial,
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if isIDevID {
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	certPem, certDer, err := generateCert(tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, "", nil, err
	}
	return key, certPem, certDer, nil
}

func initCard(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, vendorID *cpb.ControlCardVendorId) (*CardState, []byte, error) {
	iakKey, iakCertPem, _, err := generateCardCert(caCert, caKey, vendorID.GetControlCardSerial(), false)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate IAK cert: %w", err)
	}
	idevidKey, idevidCertPem, idevidDer, err := generateCardCert(caCert, caKey, vendorID.GetControlCardSerial(), true)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate IDevID cert: %w", err)
	}
	sha256Bank, sha384Bank := defaultPCRBanks()
	return &CardState{
		VendorID:      vendorID,
		IakKey:        iakKey,
		IdevidKey:     idevidKey,
		IakCertPem:    iakCertPem,
		IdevidCertPem: idevidCertPem,
		PCRsSHA256:    sha256Bank,
		PCRsSHA384:    sha384Bank,
	}, idevidDer, nil
}

// NewDeviceServerWithCA creates a new DeviceServer with the provided vendor CA.
func NewDeviceServerWithCA(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, caCertPem string) (*DeviceServer, error) {
	activeVendorID := &cpb.ControlCardVendorId{
		ControlCardRole:     cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
		ControlCardSerial:   "card-serial-active-1",
		ControlCardSlot:     "slot-1",
		ChassisManufacturer: "Vendor",
		ChassisPartNumber:   "Part123",
		ChassisSerialNumber: "chassis-serial-1",
	}
	activeCard, activeIDevIDDer, err := initCard(caCert, caKey, activeVendorID)
	if err != nil {
		return nil, fmt.Errorf("failed to init active card: %w", err)
	}

	standbyVendorID := &cpb.ControlCardVendorId{
		ControlCardRole:     cpb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY,
		ControlCardSerial:   "card-serial-standby-2",
		ControlCardSlot:     "slot-2",
		ChassisManufacturer: "Vendor",
		ChassisPartNumber:   "Part123",
		ChassisSerialNumber: "chassis-serial-1",
	}
	standbyCard, _, err := initCard(caCert, caKey, standbyVendorID)
	if err != nil {
		return nil, fmt.Errorf("failed to init standby card: %w", err)
	}

	// Serve TLS using the active control card's IDevID key pair and cert (per OpenConfig spec).
	tlsCert := tls.Certificate{
		Certificate: [][]byte{activeIDevIDDer, caCert.Raw},
		PrivateKey:  activeCard.IdevidKey,
	}

	return &DeviceServer{
		caCertPem:   caCertPem,
		activeCard:  activeCard,
		standbyCard: standbyCard,
		tlsCert:     tlsCert,
	}, nil
}

// NewDeviceServer generates a self-signed vendor CA and creates a new DeviceServer.
func NewDeviceServer() (*DeviceServer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate vendor CA key: %w", err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate vendor CA serial number: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Switch Vendor CA"},
			CommonName:   "Switch Vendor Root CA",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	certPem, _, err := generateCert(tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("failed to generate vendor CA cert: %w", err)
	}
	block, _ := pem.Decode([]byte(certPem))
	if block == nil {
		return nil, errors.New("failed to decode vendor CA PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse vendor CA cert: %w", err)
	}
	return NewDeviceServerWithCA(cert, key, certPem)
}

func (s *DeviceServer) getCard(selection *cpb.ControlCardSelection) *CardState {
	if selection == nil || selection.GetControlCardId() == nil {
		return s.activeCard
	}
	switch id := selection.GetControlCardId().(type) {
	case *cpb.ControlCardSelection_Role:
		if id.Role == cpb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY {
			return s.standbyCard
		}
		return s.activeCard
	case *cpb.ControlCardSelection_Serial:
		if id.Serial == s.standbyCard.VendorID.GetControlCardSerial() {
			return s.standbyCard
		}
		return s.activeCard
	case *cpb.ControlCardSelection_Slot:
		if id.Slot == s.standbyCard.VendorID.GetControlCardSlot() {
			return s.standbyCard
		}
		return s.activeCard
	default:
		return s.activeCard
	}
}

// GetIakCert returns the IAK and IDevID certificates for the selected control card.
func (s *DeviceServer) GetIakCert(_ context.Context, req *epb.GetIakCertRequest) (*epb.GetIakCertResponse, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	card := s.getCard(req.GetControlCardSelection())
	return &epb.GetIakCertResponse{
		ControlCardId:               card.VendorID,
		IakCert:                     card.IakCertPem,
		IdevidCert:                  card.IdevidCertPem,
		AtomicCertRotationSupported: true,
	}, nil
}

func parseLeafCertAndChain(pemStr string) (*x509.Certificate, [][]byte, error) {
	var rawCerts [][]byte
	var leaf *x509.Certificate
	for rest := []byte(pemStr); len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse certificate: %w", err)
		}
		if leaf == nil {
			leaf = c
		}
		rawCerts = append(rawCerts, block.Bytes)
	}
	if leaf == nil {
		return nil, nil, errors.New("no CERTIFICATE PEM block found")
	}
	return leaf, rawCerts, nil
}

// RotateOIakCert validates public key bindings and updates the owner IAK and IDevID certificates on the device.
func (s *DeviceServer) RotateOIakCert(_ context.Context, req *epb.RotateOIakCertRequest) (*epb.RotateOIakCertResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	updates := req.GetUpdates()
	if len(updates) == 0 && req.GetOiakCert() != "" { //nolint:staticcheck // support legacy single-card clients
		updates = []*epb.ControlCardCertUpdate{{
			ControlCardSelection: req.GetControlCardSelection(), //nolint:staticcheck // legacy fallback
			OiakCert:             req.GetOiakCert(),             //nolint:staticcheck // legacy fallback
			OidevidCert:          req.GetOidevidCert(),          //nolint:staticcheck // legacy fallback
		}}
	}

	type validatedUpdate struct {
		card          *CardState
		oiakPem       string
		oidevidPem    string
		oidevidDerAll [][]byte
	}
	validated := make([]validatedUpdate, 0, len(updates))

	// Validate all updates before mutating state so rotation remains atomic.
	for _, update := range updates {
		card := s.getCard(update.GetControlCardSelection())
		if card == nil {
			return nil, status.Errorf(codes.InvalidArgument, "unknown control card selection")
		}
		if update.GetOiakCert() == "" {
			return nil, status.Errorf(codes.InvalidArgument, "oiak_cert cannot be empty")
		}
		oiakCert, _, err := parseLeafCertAndChain(update.GetOiakCert())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid oiak_cert: %v", err)
		}
		if !card.IakKey.PublicKey.Equal(oiakCert.PublicKey) {
			return nil, status.Errorf(codes.InvalidArgument, "oiak_cert public key does not match card IAK public key")
		}

		var oidevidDerAll [][]byte
		if update.GetOidevidCert() != "" {
			oidevidCert, chain, err := parseLeafCertAndChain(update.GetOidevidCert())
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid oidevid_cert: %v", err)
			}
			if !card.IdevidKey.PublicKey.Equal(oidevidCert.PublicKey) {
				return nil, status.Errorf(codes.InvalidArgument, "oidevid_cert public key does not match card IDevID public key")
			}
			oidevidDerAll = chain
		}

		validated = append(validated, validatedUpdate{
			card:          card,
			oiakPem:       update.GetOiakCert(),
			oidevidPem:    update.GetOidevidCert(),
			oidevidDerAll: oidevidDerAll,
		})
	}

	s.sslProfileID = req.GetSslProfileId()
	for _, v := range validated {
		v.card.OwnerIakCertPem = v.oiakPem
		if v.oidevidPem != "" {
			v.card.OwnerIdevidCertPem = v.oidevidPem
			if v.card == s.activeCard {
				s.tlsCert = tls.Certificate{
					Certificate: v.oidevidDerAll,
					PrivateKey:  v.card.IdevidKey,
				}
			}
		}
	}
	return &epb.RotateOIakCertResponse{}, nil
}

// GetControlCardVendorID returns vendor identity fields for the selected control card.
func (s *DeviceServer) GetControlCardVendorID(_ context.Context, req *epb.GetControlCardVendorIDRequest) (*epb.GetControlCardVendorIDResponse, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	card := s.getCard(req.GetControlCardSelection())
	return &epb.GetControlCardVendorIDResponse{
		ControlCardId: card.VendorID,
	}, nil
}

// Attest returns a TPM 2.0 quote over the requested PCR indices signed by the card's IAK key.
func (s *DeviceServer) Attest(_ context.Context, req *apb.AttestRequest) (*apb.AttestResponse, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	card := s.getCard(req.GetControlCardSelection())
	if card == nil {
		return nil, status.Errorf(codes.InvalidArgument, "unknown control card selection")
	}
	if card.OwnerIakCertPem == "" {
		return nil, status.Errorf(codes.FailedPrecondition, "control card %s is not enrolled (missing oIAK cert)", card.VendorID.GetControlCardSerial())
	}
	if len(req.GetPcrIndices()) == 0 {
		return nil, status.Errorf(codes.InvalidArgument, "pcr_indices cannot be empty")
	}

	var bank map[int32][]byte
	var tpmHashAlg tpm2.TPMAlgID
	var cryptoHash crypto.Hash
	switch req.GetHashAlgo() {
	case cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256:
		bank = card.PCRsSHA256
		tpmHashAlg = tpm2.TPMAlgSHA256
		cryptoHash = crypto.SHA256
	case cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384:
		bank = card.PCRsSHA384
		tpmHashAlg = tpm2.TPMAlgSHA384
		cryptoHash = crypto.SHA384
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported hash_algo %v", req.GetHashAlgo())
	}

	indices := append([]int32(nil), req.GetPcrIndices()...)
	sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })

	pcrBitmask := make([]byte, 3)
	pcrValues := make(map[int32][]byte, len(indices))
	pcrHasher := cryptoHash.New()
	for _, idx := range indices {
		if idx < 0 || idx > 23 {
			return nil, status.Errorf(codes.InvalidArgument, "PCR index %d out of range [0..23]", idx)
		}
		val, ok := bank[idx]
		if !ok {
			return nil, status.Errorf(codes.Internal, "missing emulated PCR %d", idx)
		}
		pcrBitmask[idx/8] |= 1 << (idx % 8)
		cp := make([]byte, len(val))
		copy(cp, val)
		pcrValues[idx] = cp
		pcrHasher.Write(val)
	}

	attest := tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestQuote,
		QualifiedSigner: tpm2.TPM2BName{Buffer: []byte("emulator-iak")},
		ExtraData:       tpm2.TPM2BData{Buffer: req.GetNonce()},
		Attested: tpm2.NewTPMUAttest(
			tpm2.TPMSTAttestQuote,
			&tpm2.TPMSQuoteInfo{
				PCRSelect: tpm2.TPMLPCRSelection{
					PCRSelections: []tpm2.TPMSPCRSelection{{
						Hash:      tpmHashAlg,
						PCRSelect: pcrBitmask,
					}},
				},
				PCRDigest: tpm2.TPM2BDigest{Buffer: pcrHasher.Sum(nil)},
			},
		),
	}
	quoted := tpm2.Marshal(attest)

	quoteHasher := cryptoHash.New()
	quoteHasher.Write(quoted)
	r, sigS, err := ecdsa.Sign(rand.Reader, card.IakKey, quoteHasher.Sum(nil))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to sign quote: %v", err)
	}
	tpmSig := tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgECDSA,
		Signature: tpm2.NewTPMUSignature(
			tpm2.TPMAlgECDSA,
			&tpm2.TPMSSignatureECC{
				Hash:       tpmHashAlg,
				SignatureR: tpm2.TPM2BECCParameter{Buffer: r.Bytes()},
				SignatureS: tpm2.TPM2BECCParameter{Buffer: sigS.Bytes()},
			},
		),
	}

	resp := &apb.AttestResponse{
		ControlCardId: card.VendorID,
		AttestationCert: &apb.AttestResponse_AttestationCert{
			Value: &apb.AttestResponse_AttestationCert_OiakCert{
				OiakCert: card.OwnerIakCertPem,
			},
		},
		PcrValues:      pcrValues,
		Quoted:         quoted,
		QuoteSignature: tpm2.Marshal(tpmSig),
		Format:         apb.AttestResponse_ATTESTATION_FORMAT_TPM_RAW,
	}
	if card == s.standbyCard && card.OwnerIdevidCertPem != "" {
		resp.OidevidCert = card.OwnerIdevidCertPem
	}
	return resp, nil
}

func loadCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, string, error) {
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to read CA cert file: %w", err)
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to read CA key file: %w", err)
	}
	certBlock, _ := pem.Decode(certBytes)
	if certBlock == nil {
		return nil, nil, "", errors.New("failed to decode CA cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to parse CA cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyBytes)
	if keyBlock == nil {
		return nil, nil, "", errors.New("failed to decode CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to parse CA private key: %w", err)
	}
	return cert, key, string(certBytes), nil
}

func main() {
	flag.Parse()

	var server *DeviceServer
	var err error
	if *caCertFile != "" && *caKeyFile != "" {
		cert, key, certPem, err := loadCA(*caCertFile, *caKeyFile)
		if err != nil {
			log.Exitf("Failed to load CA: %v", err)
		}
		server, err = NewDeviceServerWithCA(cert, key, certPem)
		if err != nil {
			log.Exitf("Failed to initialize Device Server with CA: %v", err)
		}
	} else {
		server, err = NewDeviceServer()
		if err != nil {
			log.Exitf("Failed to initialize Device Server: %v", err)
		}
	}

	if *caCertOut != "" {
		if err := os.WriteFile(*caCertOut, []byte(server.CaCertPem()), 0600); err != nil {
			log.Exitf("Failed to write vendor CA certificate to %s: %v", *caCertOut, err)
		}
		log.Infof("Wrote switch vendor CA certificate to %s", *caCertOut)
	}

	listenAddr := *port
	if !strings.Contains(listenAddr, ":") {
		listenAddr = ":" + listenAddr
	}
	lis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Exitf("Failed to listen on %s: %v", listenAddr, err)
	}
	defer lis.Close()

	var serverCreds credentials.TransportCredentials
	if *insecureConn {
		log.Warning("Running Device Emulator in insecure (plaintext) mode")
	} else {
		tlsConfig := &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				c := server.TLSCertificate()
				return &c, nil
			},
			ClientAuth: tls.RequireAnyClientCert,
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
		}
		if *ownerCACertFile != "" {
			ownerCAData, err := os.ReadFile(*ownerCACertFile)
			if err != nil {
				log.Exitf("Failed to read owner CA cert from %s: %v", *ownerCACertFile, err)
			}
			ownerPool := x509.NewCertPool()
			if !ownerPool.AppendCertsFromPEM(ownerCAData) {
				log.Exitf("Failed to parse owner CA cert from %s", *ownerCACertFile)
			}
			tlsConfig.ClientCAs = ownerPool
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
		serverCreds = credentials.NewTLS(tlsConfig)
	}

	var grpcServer *grpc.Server
	if serverCreds != nil {
		grpcServer = grpc.NewServer(grpc.Creds(serverCreds))
	} else {
		grpcServer = grpc.NewServer()
	}
	epb.RegisterTpmEnrollzServiceServer(grpcServer, server)
	apb.RegisterTpmAttestzServiceServer(grpcServer, server)

	log.Infof("Device Emulator listening on %s (mTLS: %v)", lis.Addr().String(), !*insecureConn)
	if err := grpcServer.Serve(lis); err != nil {
		log.Exitf("gRPC server failed: %v", err)
	}
}
