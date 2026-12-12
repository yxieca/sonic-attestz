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

// Binary sonic-attestz-agent runs the device-side OpenConfig TpmEnrollzService
// and TpmAttestzService backed by a real TPM 2.0 (/dev/tpmrm0 or swtpm TCP).
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	log "github.com/golang/glog"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/tcp"
	"github.com/openconfig/attestz/device/tpmagent"
	cpb "github.com/openconfig/attestz/proto/common_definitions"
	apb "github.com/openconfig/attestz/proto/tpm_attestz"
	epb "github.com/openconfig/attestz/proto/tpm_enrollz"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

var (
	listenAddr     = flag.String("listen", ":4321", "gRPC listen address")
	tpmPath        = flag.String("tpm_path", "/dev/tpmrm0", "Linux TPM 2.0 device path (used when --swtpm_cmd_addr is empty)")
	swtpmCmdAddr   = flag.String("swtpm_cmd_addr", "", "Optional swtpm TCP command address (e.g. 127.0.0.1:2321)")
	swtpmCtrlAddr  = flag.String("swtpm_ctrl_addr", "", "Optional swtpm TCP control/platform address (e.g. 127.0.0.1:2322)")
	eventLogPath   = flag.String("eventlog_path", "", "Optional path to TCG Crypto Agile binary event log (e.g. /sys/kernel/security/tpm0/binary_bios_measurements)")
	ownerCACert    = flag.String("owner_ca_cert", "", "Path to Switch Owner CA certificate PEM (for mTLS client auth)")
	vendorCACert   = flag.String("vendor_ca_cert", "", "Path to Vendor CA cert PEM (for lab/swtpm auto-provisioning of Vendor IAK/IDevID certs)")
	vendorCAKey    = flag.String("vendor_ca_key", "", "Path to Vendor CA key PEM (for lab/swtpm auto-provisioning of Vendor IAK/IDevID certs)")
	vendorIAKCert  = flag.String("vendor_iak_cert", "", "Path to pre-provisioned Vendor IAK cert PEM")
	vendorIDevCert = flag.String("vendor_idevid_cert", "", "Path to pre-provisioned Vendor IDevID cert PEM")
	cardSerial     = flag.String("card_serial", "sonic-card-1", "Control card serial number")
	cardSlot       = flag.String("card_slot", "slot-1", "Control card slot")
	chassisSerial  = flag.String("chassis_serial", "sonic-chassis-1", "Chassis serial number")
	manufacturer   = flag.String("manufacturer", "SONiC", "Chassis manufacturer")
	partNumber     = flag.String("part_number", "SONiC-VS", "Chassis part number")
	iakHashAlgo    = flag.String("iak_hash_algo", "SHA256", "TPM IAK signing hash algorithm (SHA256 or SHA384)")
	sanIPs         = flag.String("san_ips", "127.0.0.1,::1", "Comma-separated IP SANs for lab auto-provisioned Vendor IDevID TLS cert")
	sanDNS         = flag.String("san_dns", "localhost", "Comma-separated DNS SANs for lab auto-provisioned Vendor IDevID TLS cert")
)

func openTPM() (transport.TPMCloser, error) {
	if *swtpmCmdAddr != "" {
		if *swtpmCtrlAddr == "" {
			return nil, fmt.Errorf("--swtpm_ctrl_addr is required when --swtpm_cmd_addr is set")
		}
		return tcp.Open(tcp.Config{
			CommandAddress:  *swtpmCmdAddr,
			PlatformAddress: *swtpmCtrlAddr,
		})
	}
	return linuxtpm.Open(*tpmPath)
}

func loadCA(certPath, keyPath string) (*x509.Certificate, crypto.Signer, error) {
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(cb)
	if block == nil {
		return nil, nil, fmt.Errorf("failed decoding CA cert PEM %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}

	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	kblock, _ := pem.Decode(kb)
	if kblock == nil {
		return nil, nil, fmt.Errorf("failed decoding CA key PEM %s", keyPath)
	}
	var signer crypto.Signer
	if k, err := x509.ParseECPrivateKey(kblock.Bytes); err == nil {
		signer = k
	} else if k, err := x509.ParsePKCS8PrivateKey(kblock.Bytes); err == nil {
		var ok bool
		signer, ok = k.(crypto.Signer)
		if !ok {
			return nil, nil, fmt.Errorf("PKCS8 key does not implement crypto.Signer")
		}
	} else if k, err := x509.ParsePKCS1PrivateKey(kblock.Bytes); err == nil {
		signer = k
	} else {
		return nil, nil, fmt.Errorf("failed parsing CA private key %s", keyPath)
	}
	return cert, signer, nil
}

func parseSANIPs(csv string) ([]net.IP, error) {
	var ips []net.IP
	for _, part := range strings.Split(csv, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		ip := net.ParseIP(p)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP in --san_ips: %q", p)
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

func parseSANDNS(csv string, serial string) []string {
	var names []string
	seen := map[string]bool{}
	for _, part := range strings.Split(csv, ",") {
		p := strings.TrimSpace(part)
		if p != "" && !seen[p] {
			seen[p] = true
			names = append(names, p)
		}
	}
	if serial != "" && !seen[serial] {
		names = append(names, serial)
	}
	return names
}

func signVendorCert(caCert *x509.Certificate, caKey crypto.Signer, pub crypto.PublicKey, serial string, isServer bool, ips []net.IP, dnsNames []string) (string, error) {
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject: pkix.Name{
			CommonName:   serial,
			SerialNumber: serial,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if isServer {
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = dnsNames
		tmpl.IPAddresses = ips
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func main() {
	flag.Parse()

	if *ownerCACert == "" {
		log.Exit("--owner_ca_cert is required")
	}
	ownerCABytes, err := os.ReadFile(*ownerCACert)
	if err != nil {
		log.Exitf("Failed reading --owner_ca_cert: %v", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(ownerCABytes) {
		log.Exitf("Failed parsing --owner_ca_cert %s", *ownerCACert)
	}

	tpmConn, err := openTPM()
	if err != nil {
		log.Exitf("Failed opening TPM 2.0: %v", err)
	}
	defer tpmConn.Close()

	hashAlg := tpm2.TPMAlgSHA256
	if strings.EqualFold(strings.TrimSpace(*iakHashAlgo), "SHA384") {
		hashAlg = tpm2.TPMAlgSHA384
	}

	var iakPEM, idevidPEM string
	if *vendorIAKCert != "" {
		b, err := os.ReadFile(*vendorIAKCert)
		if err != nil {
			log.Exitf("Failed reading --vendor_iak_cert: %v", err)
		}
		iakPEM = string(b)
	}
	if *vendorIDevCert != "" {
		b, err := os.ReadFile(*vendorIDevCert)
		if err != nil {
			log.Exitf("Failed reading --vendor_idevid_cert: %v", err)
		}
		idevidPEM = string(b)
	}

	agent, err := tpmagent.New(tpmagent.Config{
		TPM: tpmConn,
		ControlCardID: &cpb.ControlCardVendorId{
			ControlCardRole:     cpb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
			ControlCardSerial:   *cardSerial,
			ControlCardSlot:     *cardSlot,
			ChassisManufacturer: *manufacturer,
			ChassisPartNumber:   *partNumber,
			ChassisSerialNumber: *chassisSerial,
		},
		VendorIAKCertPEM:    iakPEM,
		VendorIDevIDCertPEM: idevidPEM,
		EventLogPath:        *eventLogPath,
		IAKHashAlg:          hashAlg,
	})
	if err != nil {
		log.Exitf("Failed initializing TPM agent: %v", err)
	}
	defer agent.Close()

	// Lab/swtpm auto-provisioning: sign the freshly created TPM IAK & IDevID keys with Vendor CA.
	if (iakPEM == "" || idevidPEM == "") && *vendorCACert != "" && *vendorCAKey != "" {
		caCert, caKey, err := loadCA(*vendorCACert, *vendorCAKey)
		if err != nil {
			log.Exitf("Failed loading Vendor CA: %v", err)
		}
		parsedIPs, err := parseSANIPs(*sanIPs)
		if err != nil {
			log.Exitf("Invalid --san_ips: %v", err)
		}
		parsedDNS := parseSANDNS(*sanDNS, *cardSerial)
		if iakPEM == "" {
			iakPEM, err = signVendorCert(caCert, caKey, agent.IAKPublicKey(), *cardSerial, false, nil, nil)
			if err != nil {
				log.Exitf("Failed signing Vendor IAK cert: %v", err)
			}
		}
		if idevidPEM == "" {
			idevidPEM, err = signVendorCert(caCert, caKey, agent.IDevIDPublicKey(), *cardSerial, true, parsedIPs, parsedDNS)
			if err != nil {
				log.Exitf("Failed signing Vendor IDevID cert: %v", err)
			}
		}
		if err := agent.SetVendorCerts(iakPEM, idevidPEM); err != nil {
			log.Exitf("Failed setting Vendor certs: %v", err)
		}
		// Ensure ECDSA key type is used cleanly without unused import warnings.
		_ = (*ecdsa.PublicKey)(nil)
	}

	lis, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Exitf("Failed listening on %s: %v", *listenAddr, err)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		GetCertificate: agent.GetCertificate,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      clientCAs,
	})))
	epb.RegisterTpmEnrollzServiceServer(srv, agent)
	apb.RegisterTpmAttestzServiceServer(srv, agent)

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Infof("Shutting down sonic-attestz-agent...")
		srv.GracefulStop()
	}()

	log.Infof("sonic-attestz-agent listening on %s (card=%s, tpm_swtpm=%v)", *listenAddr, *cardSerial, *swtpmCmdAddr != "")
	if err := srv.Serve(lis); err != nil {
		log.Exitf("gRPC server exited with error: %v", err)
	}
}
