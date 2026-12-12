//
// Copyright 2026 Google LLC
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
//

// Package tpmutil contains helper functions for TPM 2.0 operations and remote attestation verification.
package tpmutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/google/go-tpm/tpm2"
)

// TPMCertUtils defines the TPM 2.0 certificate and key utility interface required by the
// Attestz SUT controller and verification suite.
//
// Implementations follow TCG specifications (v1.10r9, Section 7.4.4) for Initial Attestation Key
// (IAK) and Initial Device ID (IDevID) certificate profiles and TPMTPublic key templates.
type TPMCertUtils interface {
	// ToTPMTPublic converts the public key of an X.509 certificate into a TPM 2.0 TPMTPublic
	// structure matching the device's key template parameters.
	ToTPMTPublic(cert *x509.Certificate) (*tpm2.TPMTPublic, error)

	// IsIAK reports whether the provided X.509 certificate is a valid Initial Attestation Key
	// (IAK / oIAK) certificate.
	IsIAK(cert *x509.Certificate) (bool, error)

	// IsIDevID reports whether the provided X.509 certificate is a valid Initial Device ID
	// (IDevID / oIDevID) certificate.
	IsIDevID(cert *x509.Certificate) (bool, error)
}

type tpmCertUtilsImpl struct{}

var _ TPMCertUtils = (*tpmCertUtilsImpl)(nil)

// NewTPMCertUtils returns the default TPMCertUtils implementation.
func NewTPMCertUtils() TPMCertUtils {
	return &tpmCertUtilsImpl{}
}

// ToTPMTPublic converts the RSA or ECDSA public key of an X.509 certificate into a TPM 2.0 TPMTPublic.
func (u *tpmCertUtilsImpl) ToTPMTPublic(cert *x509.Certificate) (*tpm2.TPMTPublic, error) {
	if cert == nil {
		return nil, errors.New("certificate cannot be nil")
	}
	if cert.PublicKey == nil {
		return nil, errors.New("certificate public key cannot be nil")
	}

	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return rsaPublicKeyToTPMTPublic(pub)
	case *ecdsa.PublicKey:
		return ecdsaPublicKeyToTPMTPublic(pub)
	default:
		return nil, fmt.Errorf("unsupported public key type %T", cert.PublicKey)
	}
}

func rsaPublicKeyToTPMTPublic(pub *rsa.PublicKey) (*tpm2.TPMTPublic, error) {
	if pub == nil || pub.N == nil {
		return nil, errors.New("invalid RSA public key")
	}
	keyBits := pub.Size() * 8
	if keyBits < 2048 {
		return nil, fmt.Errorf("RSA key size %d bits is below minimum 2048 bits", keyBits)
	}
	if pub.E < 2 || pub.E%2 == 0 || pub.E > 1<<31-1 {
		return nil, fmt.Errorf("invalid RSA public exponent %d", pub.E)
	}

	exp := uint32(pub.E) // #nosec G115
	if exp == 65537 {
		exp = 0 // TPM 2.0 represents default exponent 65537 as 0.
	}

	hashAlg := tpm2.TPMAlgSHA256
	if keyBits >= 3072 {
		hashAlg = tpm2.TPMAlgSHA384
	}

	return &tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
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
			tpm2.TPMAlgRSA,
			&tpm2.TPMSRSAParms{
				Scheme: tpm2.TPMTRSAScheme{
					Scheme: tpm2.TPMAlgRSASSA,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgRSASSA,
						&tpm2.TPMSSigSchemeRSASSA{HashAlg: hashAlg},
					),
				},
				KeyBits:  tpm2.TPMKeyBits(keyBits), // #nosec G115
				Exponent: exp,
			},
		),
		Unique: tpm2.NewTPMUPublicID(
			tpm2.TPMAlgRSA,
			&tpm2.TPM2BPublicKeyRSA{Buffer: pub.N.Bytes()},
		),
	}, nil
}

func ecdsaPublicKeyToTPMTPublic(pub *ecdsa.PublicKey) (*tpm2.TPMTPublic, error) {
	if pub == nil || pub.Curve == nil {
		return nil, errors.New("invalid ECDSA public key")
	}

	var curveID tpm2.TPMECCCurve
	var hashAlg tpm2.TPMAlgID
	switch pub.Curve {
	case elliptic.P256():
		curveID = tpm2.TPMECCNistP256
		hashAlg = tpm2.TPMAlgSHA256
	case elliptic.P384():
		curveID = tpm2.TPMECCNistP384
		hashAlg = tpm2.TPMAlgSHA384
	case elliptic.P521():
		curveID = tpm2.TPMECCNistP521
		hashAlg = tpm2.TPMAlgSHA512
	default:
		return nil, fmt.Errorf("unsupported ECDSA curve %s", pub.Curve.Params().Name)
	}

	raw, err := pub.Bytes()
	if err != nil {
		return nil, fmt.Errorf("failed to encode ECDSA public key: %w", err)
	}
	coordLen := (pub.Curve.Params().BitSize + 7) / 8
	if len(raw) != 1+2*coordLen || raw[0] != 0x04 {
		return nil, fmt.Errorf("unexpected uncompressed ECDSA public key length %d", len(raw))
	}
	xBytes := raw[1 : 1+coordLen]
	yBytes := raw[1+coordLen:]

	return &tpm2.TPMTPublic{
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
				CurveID: curveID,
			},
		),
		Unique: tpm2.NewTPMUPublicID(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCPoint{
				X: tpm2.TPM2BECCParameter{Buffer: xBytes},
				Y: tpm2.TPM2BECCParameter{Buffer: yBytes},
			},
		),
	}, nil
}

// IsIAK reports whether the provided certificate is a valid Initial Attestation Key (IAK/oIAK) certificate.
func (u *tpmCertUtilsImpl) IsIAK(cert *x509.Certificate) (bool, error) {
	if cert == nil {
		return false, errors.New("certificate cannot be nil")
	}
	if cert.IsCA {
		return false, nil
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false, nil
	}
	if err := validateSupportedKey(cert); err != nil {
		return false, err
	}
	// IAK certificates are attestation signing keys and should not carry TLS ServerAuth EKU.
	if slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return false, nil
	}
	return true, nil
}

// IsIDevID reports whether the provided certificate is a valid Initial Device ID (IDevID/oIDevID) certificate.
func (u *tpmCertUtilsImpl) IsIDevID(cert *x509.Certificate) (bool, error) {
	if cert == nil {
		return false, errors.New("certificate cannot be nil")
	}
	if cert.IsCA {
		return false, nil
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false, nil
	}
	if err := validateSupportedKey(cert); err != nil {
		return false, err
	}
	if len(cert.ExtKeyUsage) > 0 &&
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) &&
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return false, nil
	}
	return true, nil
}

func validateSupportedKey(cert *x509.Certificate) error {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.Size()*8 < 2048 {
			return fmt.Errorf("RSA key size %d bits is below minimum 2048 bits", pub.Size()*8)
		}
		return nil
	case *ecdsa.PublicKey:
		if pub.Curve == nil || pub.Curve.Params().BitSize < 256 {
			return fmt.Errorf("ECDSA curve bit size is below minimum 256 bits")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T", cert.PublicKey)
	}
}
