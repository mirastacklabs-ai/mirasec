package endpoint

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// CertificateAnalysis holds parsed certificate information for an endpoint
type CertificateAnalysis struct {
	Leaf             *x509.Certificate
	Chain            []*x509.Certificate
	IsSelfSigned     bool
	ValidChain       bool
	ChainVerifyError string
}

// ExtractCertificateChain connects to the endpoint and returns the certificate chain
func (d *EndpointDetector) ExtractCertificateChain(endpoint string, serverName string) (*CertificateAnalysis, error) {
	cfg := ModernTLSConfig(serverName, nil, nil, nil)
	cfg.InsecureSkipVerify = true // manual verification
	res, err := PerformTLSHandshake(context.Background(), endpoint, cfg, d.timeout)
	if err != nil {
		return nil, err
	}
	if res.Conn != nil {
		defer func() { _ = res.Conn.Close() }()
	}
	state := res.Conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificates retrieved")
	}
	leaf := state.PeerCertificates[0]
	chain := make([]*x509.Certificate, len(state.PeerCertificates))
	copy(chain, state.PeerCertificates)
	analysis := &CertificateAnalysis{Leaf: leaf, Chain: chain}

	// Check self-signed
	if leaf.Issuer.String() == leaf.Subject.String() {
		analysis.IsSelfSigned = true
	}

	// Verify chain against system roots
	opts := x509.VerifyOptions{DNSName: leaf.Subject.CommonName, Intermediates: x509.NewCertPool()}
	for i := 1; i < len(chain); i++ {
		opts.Intermediates.AddCert(chain[i])
	}
	_, verr := leaf.Verify(opts)
	if verr != nil {
		analysis.ValidChain = false
		analysis.ChainVerifyError = verr.Error()
	} else {
		analysis.ValidChain = true
	}
	return analysis, nil
}

// parseDN converts a pkix.Name into a structured JSON-friendly map with human-readable field names
// for non-technical business operations team members. Each field includes a description where applicable.
func parseDN(name pkix.Name) map[string]any {
	dn := make(map[string]any)

	// Common Name - typically the domain name or person's name
	if name.CommonName != "" {
		dn["commonName"] = name.CommonName
		dn["commonName_description"] = "The primary identifier (e.g., website domain or person's name)"
	}

	// Country - 2-letter country code
	if len(name.Country) > 0 {
		if len(name.Country) == 1 {
			dn["country"] = name.Country[0]
		} else {
			dn["country"] = name.Country
		}
		dn["country_description"] = "Country where the organization is legally registered (ISO 3166 code)"
	}

	// Organization - company or entity name
	if len(name.Organization) > 0 {
		if len(name.Organization) == 1 {
			dn["organization"] = name.Organization[0]
		} else {
			dn["organization"] = name.Organization
		}
		dn["organization_description"] = "Legal name of the company or organization"
	}

	// Organizational Unit - department or division
	if len(name.OrganizationalUnit) > 0 {
		if len(name.OrganizationalUnit) == 1 {
			dn["organizationalUnit"] = name.OrganizationalUnit[0]
		} else {
			dn["organizationalUnit"] = name.OrganizationalUnit
		}
		dn["organizationalUnit_description"] = "Department, division, or business unit within the organization"
	}

	// Locality - city name
	if len(name.Locality) > 0 {
		if len(name.Locality) == 1 {
			dn["locality"] = name.Locality[0]
		} else {
			dn["locality"] = name.Locality
		}
		dn["locality_description"] = "City or locality where the organization is located"
	}

	// State/Province
	if len(name.Province) > 0 {
		if len(name.Province) == 1 {
			dn["stateOrProvince"] = name.Province[0]
		} else {
			dn["stateOrProvince"] = name.Province
		}
		dn["stateOrProvince_description"] = "State, province, or region where the organization operates"
	}

	// Street Address
	if len(name.StreetAddress) > 0 {
		if len(name.StreetAddress) == 1 {
			dn["streetAddress"] = name.StreetAddress[0]
		} else {
			dn["streetAddress"] = name.StreetAddress
		}
		dn["streetAddress_description"] = "Physical street address of the organization"
	}

	// Postal Code
	if len(name.PostalCode) > 0 {
		if len(name.PostalCode) == 1 {
			dn["postalCode"] = name.PostalCode[0]
		} else {
			dn["postalCode"] = name.PostalCode
		}
		dn["postalCode_description"] = "Postal or ZIP code of the organization's address"
	}

	// Serial Number - unique identifier for the certificate subject
	if name.SerialNumber != "" {
		dn["serialNumber"] = name.SerialNumber
		dn["serialNumber_description"] = "Unique serial number assigned to this certificate subject"
	}

	// Include the full DN string for technical reference and backwards compatibility
	dn["technicalFormat"] = name.String()
	dn["technicalFormat_description"] = "Complete distinguished name in standard X.509 format (for technical reference)"

	return dn
}

// calculateFingerprint computes the SHA-256 fingerprint of a certificate
func calculateFingerprint(cert *x509.Certificate) string {
	hash := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(hash[:])
}

// getKeyUsageDescription converts x509.KeyUsage flags to human-readable descriptions
func getKeyUsageDescription(usage x509.KeyUsage) []string {
	var descriptions []string

	if usage&x509.KeyUsageDigitalSignature != 0 {
		descriptions = append(descriptions, "Digital Signature - Can sign data and verify signatures")
	}
	if usage&x509.KeyUsageContentCommitment != 0 {
		descriptions = append(descriptions, "Non-Repudiation - Prevents denial of actions")
	}
	if usage&x509.KeyUsageKeyEncipherment != 0 {
		descriptions = append(descriptions, "Key Encryption - Can encrypt other encryption keys")
	}
	if usage&x509.KeyUsageDataEncipherment != 0 {
		descriptions = append(descriptions, "Data Encryption - Can encrypt user data directly")
	}
	if usage&x509.KeyUsageKeyAgreement != 0 {
		descriptions = append(descriptions, "Key Agreement - Can establish shared secrets")
	}
	if usage&x509.KeyUsageCertSign != 0 {
		descriptions = append(descriptions, "Certificate Signing - Can sign other certificates (Certificate Authority)")
	}
	if usage&x509.KeyUsageCRLSign != 0 {
		descriptions = append(descriptions, "CRL Signing - Can sign certificate revocation lists")
	}
	if usage&x509.KeyUsageEncipherOnly != 0 {
		descriptions = append(descriptions, "Encipher Only - Used only for encryption")
	}
	if usage&x509.KeyUsageDecipherOnly != 0 {
		descriptions = append(descriptions, "Decipher Only - Used only for decryption")
	}

	if len(descriptions) == 0 {
		return []string{"No specific key usage restrictions"}
	}
	return descriptions
}

// getExtendedKeyUsageDescription converts x509.ExtKeyUsage to human-readable descriptions
func getExtendedKeyUsageDescription(usages []x509.ExtKeyUsage) []string {
	var descriptions []string

	for _, usage := range usages {
		switch usage {
		case x509.ExtKeyUsageAny:
			descriptions = append(descriptions, "Any Purpose - No restrictions on usage")
		case x509.ExtKeyUsageServerAuth:
			descriptions = append(descriptions, "Server Authentication - Identifies web servers (HTTPS/TLS)")
		case x509.ExtKeyUsageClientAuth:
			descriptions = append(descriptions, "Client Authentication - Identifies clients connecting to servers")
		case x509.ExtKeyUsageCodeSigning:
			descriptions = append(descriptions, "Code Signing - Signs software and applications")
		case x509.ExtKeyUsageEmailProtection:
			descriptions = append(descriptions, "Email Protection - Secures and signs email (S/MIME)")
		case x509.ExtKeyUsageIPSECEndSystem:
			descriptions = append(descriptions, "IPSEC End System - Secures network communications")
		case x509.ExtKeyUsageIPSECTunnel:
			descriptions = append(descriptions, "IPSEC Tunnel - Creates secure network tunnels")
		case x509.ExtKeyUsageIPSECUser:
			descriptions = append(descriptions, "IPSEC User - Authenticates VPN users")
		case x509.ExtKeyUsageTimeStamping:
			descriptions = append(descriptions, "Time Stamping - Provides trusted timestamps")
		case x509.ExtKeyUsageOCSPSigning:
			descriptions = append(descriptions, "OCSP Signing - Signs certificate status responses")
		case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
			descriptions = append(descriptions, "Microsoft Server Gated Crypto - Legacy strong encryption")
		case x509.ExtKeyUsageNetscapeServerGatedCrypto:
			descriptions = append(descriptions, "Netscape Server Gated Crypto - Legacy strong encryption")
		case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
			descriptions = append(descriptions, "Microsoft Commercial Code Signing - Signs commercial software")
		case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
			descriptions = append(descriptions, "Microsoft Kernel Code Signing - Signs operating system drivers")
		default:
			descriptions = append(descriptions, fmt.Sprintf("Unknown Usage Type (%d)", usage))
		}
	}

	if len(descriptions) == 0 {
		return []string{"General purpose certificate"}
	}
	return descriptions
}

// StoreCertificateAsset persists certificate signature info as a CryptoAsset
func (d *EndpointDetector) StoreCertificateAsset(ctx context.Context, scanID uuid.UUID, endpoint string, ca *CertificateAnalysis) error {
	if ca == nil || ca.Leaf == nil {
		return fmt.Errorf("no certificate to store")
	}
	leaf := ca.Leaf
	name := fmt.Sprintf("%s-%s", leaf.SignatureAlgorithm.String(), leaf.PublicKeyAlgorithm.String())

	// Parse Issuer and Subject into structured JSON dictionaries
	issuerDN := parseDN(leaf.Issuer)
	subjectDN := parseDN(leaf.Subject)

	// Calculate certificate fingerprint
	fingerprint := calculateFingerprint(leaf)

	asset := models.CryptoAsset{
		ID:        uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-cert:%s:%s:%s", scanID.String(), endpoint, leaf.Subject.CommonName)),
		ScanID:    scanID,
		AssetType: "certificate-signature",
		Name:      name,
		Usage:     "signature",
		Evidence:  []models.Evidence{{File: endpoint}},
		Metadata: map[string]any{
			"issuer":                              issuerDN,
			"issuer_description":                  "Certificate Authority or entity that issued this certificate",
			"subject":                             subjectDN,
			"subject_description":                 "Entity or domain that this certificate identifies and secures",
			"validFrom":                           leaf.NotBefore,
			"validFrom_description":               "Date and time when this certificate becomes valid",
			"validUntil":                          leaf.NotAfter,
			"validUntil_description":              "Date and time when this certificate expires",
			"isSelfSigned":                        ca.IsSelfSigned,
			"isSelfSigned_description":            "Whether this certificate is self-signed (not issued by a trusted authority)",
			"validChain":                          ca.ValidChain,
			"validChain_description":              "Whether the certificate chain is valid and trusted by the system",
			"fingerprint":                         fingerprint,
			"fingerprint_description":             "Unique SHA-256 hash identifier for this certificate (can be used to verify authenticity)",
			"keySize":                             publicKeyBits(leaf.PublicKey),
			"publicKeyAlgorithm":                  leaf.PublicKeyAlgorithm.String(),
			"publicKeyAlgorithm_description":      "Cryptographic algorithm used for the public key (e.g., RSA, ECDSA)",
			"signatureAlgorithm":                  leaf.SignatureAlgorithm.String(),
			"signatureAlgorithm_description":      "Cryptographic algorithm used to sign this certificate",
			"keyUsage":                            getKeyUsageDescription(leaf.KeyUsage),
			"extendedKeyUsage":                    getExtendedKeyUsageDescription(leaf.ExtKeyUsage),
			"subjectAlternativeNames":             leaf.DNSNames,
			"subjectAlternativeNames_description": "Additional domain names this certificate is valid for",
		},
		Confidence:   1.0,
		DiscoveredAt: time.Now(),
	}
	return d.store.CreateCryptoAsset(ctx, asset)
}

// publicKeyBits returns the size in bits of an RSA, ECDSA or Ed25519 public
// key, or 0 when the key type is not recognised.
func publicKeyBits(pub any) int {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	}
	return 0
}
