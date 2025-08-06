// modules/ssl.go
package modules

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/fatih/color"
)

type CertInfo struct {
	Domain           string    `json:"domain"`
	Issuer          string    `json:"issuer"`
	Subject         string    `json:"subject"`
	AltNames        []string  `json:"alt_names"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
	ExpiresIn       int       `json:"expires_in_days"`
	KeyAlgorithm    string    `json:"key_algorithm"`
	SignatureAlg    string    `json:"signature_algorithm"`
	Version         int       `json:"version"`
	SerialNumber    string    `json:"serial_number"`
	OCSPServer      []string  `json:"ocsp_server"`
	IssuingCertURL  []string  `json:"issuing_cert_url"`
	CRLDistribution []string  `json:"crl_distribution"`
	IsValid         bool      `json:"is_valid"`
	IsSelfSigned    bool      `json:"is_self_signed"`
	WeakCipherSuites []string `json:"weak_cipher_suites,omitempty"`
	Protocols       []string  `json:"protocols,omitempty"`
}

type SSLConfig struct {
	Domain       string
	Port         int
	Timeout      time.Duration
	CheckWeak    bool
	CheckProtocols bool
	FullChain    bool
	OutputFile   string
}

var (
	weakCiphers = map[string]bool{
		"TLS_RSA_WITH_RC4_128_SHA":                true,
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA":           true,
		"TLS_RSA_WITH_AES_128_CBC_SHA":            true,
		"TLS_RSA_WITH_AES_256_CBC_SHA":            true,
		"TLS_RSA_WITH_AES_128_CBC_SHA256":         true,
		"TLS_RSA_WITH_AES_256_CBC_SHA256":         true,
		"TLS_ECDHE_RSA_WITH_RC4_128_SHA":          true,
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA":     true,
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA":      true,
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA":      true,
		"TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA":       true,
		"TLS_DHE_RSA_WITH_AES_128_CBC_SHA":         true,
		"TLS_DHE_RSA_WITH_AES_256_CBC_SHA":        true,
		"TLS_DHE_RSA_WITH_AES_128_CBC_SHA256":     true,
		"TLS_DHE_RSA_WITH_AES_256_CBC_SHA256":     true,
	}
)

func GetSSLInfo(config SSLConfig) (*CertInfo, error) {
	// Validate and normalize domain
	domain := normalizeDomain(config.Domain)
	if domain == "" {
		return nil, fmt.Errorf("invalid domain")
	}

	if config.Port == 0 {
		config.Port = 443
	}

	// Set up TLS connection
	dialer := &net.Dialer{
		Timeout: config.Timeout,
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", 
		fmt.Sprintf("%s:%d", domain, config.Port), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %v", err)
	}
	defer conn.Close()

	// Get certificate chain
	var certs []*x509.Certificate
	if config.FullChain {
		certs = conn.ConnectionState().PeerCertificates
	} else {
		if len(conn.ConnectionState().PeerCertificates) > 0 {
			certs = []*x509.Certificate{conn.ConnectionState().PeerCertificates[0]}
		}
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found")
	}

	cert := certs[0]
	info := &CertInfo{
		Domain:          domain,
		Issuer:          cert.Issuer.String(),
		Subject:         cert.Subject.String(),
		NotBefore:       cert.NotBefore,
		NotAfter:        cert.NotAfter,
		ExpiresIn:       int(cert.NotAfter.Sub(time.Now()).Hours() / 24),
		KeyAlgorithm:    cert.PublicKeyAlgorithm.String(),
		SignatureAlg:    cert.SignatureAlgorithm.String(),
		Version:         cert.Version,
		SerialNumber:    cert.SerialNumber.String(),
		OCSPServer:      cert.OCSPServer,
		IssuingCertURL:  cert.IssuingCertificateURL,
		CRLDistribution: cert.CRLDistributionPoints,
		IsValid:         time.Now().After(cert.NotBefore) && time.Now().Before(cert.NotAfter),
		IsSelfSigned:    isSelfSigned(cert),
	}

	// Extract SANs
	if len(cert.DNSNames) > 0 {
		info.AltNames = cert.DNSNames
	} else if len(cert.IPAddresses) > 0 {
		for _, ip := range cert.IPAddresses {
			info.AltNames = append(info.AltNames, ip.String())
		}
	}

	// Check weak cipher suites if requested
	if config.CheckWeak {
		info.WeakCipherSuites = checkWeakCiphers(conn.ConnectionState().CipherSuite)
	}

	// Check supported protocols if requested
	if config.CheckProtocols {
		info.Protocols = checkSupportedProtocols(domain, config.Port, config.Timeout)
	}

	// Save to file if specified
	if config.OutputFile != "" {
		if err := saveCertInfo(info, config.OutputFile); err != nil {
			return info, fmt.Errorf("failed to save results: %v", err)
		}
	}

	return info, nil
}

func isSelfSigned(cert *x509.Certificate) bool {
	if cert.Subject.String() == cert.Issuer.String() {
		return true
	}
	return false
}

func checkWeakCiphers(cipherSuite uint16) []string {
	var weak []string
	for name, weak := range weakCiphers {
		if weak {
			weak = append(weak, name)
		}
	}
	return weak
}

func checkSupportedProtocols(domain string, port int, timeout time.Duration) []string {
	var protocols []string
	protocolTests := []struct {
		name string
		min  uint16
		max  uint16
	}{
		{"SSLv3", tls.VersionSSL30, tls.VersionSSL30},
		{"TLSv1.0", tls.VersionTLS10, tls.VersionTLS10},
		{"TLSv1.1", tls.VersionTLS11, tls.VersionTLS11},
		{"TLSv1.2", tls.VersionTLS12, tls.VersionTLS12},
		{"TLSv1.3", tls.VersionTLS13, tls.VersionTLS13},
	}

	for _, pt := range protocolTests {
		conn, err := tls.Dial("tcp", fmt.Sprintf("%s:%d", domain, port), &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         pt.min,
			MaxVersion:         pt.max,
		})
		if err == nil {
			protocols = append(protocols, pt.name)
			conn.Close()
		}
	}

	return protocols
}

func saveCertInfo(info *CertInfo, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(info)
}

func normalizeDomain(rawDomain string) string {
	u, err := url.Parse(rawDomain)
	if err != nil {
		return strings.TrimSpace(rawDomain)
	}

	if u.Host != "" {
		return strings.TrimPrefix(u.Host, "www.")
	}
	return strings.TrimPrefix(u.Path, "www.")
}

func PrintCertInfo(info *CertInfo) {
	header := color.New(color.FgCyan, color.Bold)
	label := color.New(color.FgYellow)
	value := color.New(color.FgGreen)
	warning := color.New(color.FgRed, color.Bold)
	notice := color.New(color.FgYellow)

	header.Println("\nSSL Certificate Information")
	label.Printf("Domain: ")
	value.Println(info.Domain)

	label.Printf("Issuer: ")
	value.Println(info.Issuer)

	label.Printf("Subject: ")
	value.Println(info.Subject)

	label.Printf("Valid From: ")
	value.Println(info.NotBefore.Format("2006-01-02 15:04:05"))

	label.Printf("Valid Until: ")
	expiryColor := value
	if info.ExpiresIn < 30 {
		expiryColor = warning
	} else if info.ExpiresIn < 90 {
		expiryColor = notice
	}
	expiryColor.Printf("%s (%d days remaining)\n", 
		info.NotAfter.Format("2006-01-02 15:04:05"), info.ExpiresIn)

	label.Printf("Key Algorithm: ")
	value.Println(info.KeyAlgorithm)

	label.Printf("Signature Algorithm: ")
	value.Println(info.SignatureAlg)

	label.Printf("Version: ")
	value.Printf("v%d\n", info.Version+1) // X509 v1 is 0, v3 is 2

	label.Printf("Serial Number: ")
	value.Println(info.SerialNumber)

	if len(info.AltNames) > 0 {
		label.Println("\nSubject Alternative Names:")
		for _, name := range info.AltNames {
			value.Printf("  %s\n", name)
		}
	}

	if len(info.WeakCipherSuites) > 0 {
		warning.Println("\nWeak Cipher Suites Detected:")
		for _, cipher := range info.WeakCipherSuites {
			warning.Printf("  %s\n", cipher)
		}
	}

	if len(info.Protocols) > 0 {
		label.Println("\nSupported Protocols:")
		for _, proto := range info.Protocols {
			if strings.HasPrefix(proto, "SSL") || strings.HasPrefix(proto, "TLSv1.0") || strings.HasPrefix(proto, "TLSv1.1") {
				warning.Printf("  %s (INSECURE)\n", proto)
			} else {
				value.Printf("  %s\n", proto)
			}
		}
	}

	if info.IsSelfSigned {
		notice.Println("\nWarning: Self-signed certificate detected!")
	}

	if !info.IsValid {
		warning.Println("\nWarning: Certificate is not currently valid!")
	}
}
