package main

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// expiryWarnDays defines how many days before expiry a certificate is
// considered "expiring soon" and highlighted in orange.
const expiryWarnDays = 30

// maxCertFileSize rejects absurdly large drops/opens before they're read
// into memory. Real cert/chain/bundle files are a few KB.
const maxCertFileSize = 1 << 20 // 1 MiB

// readCertFile reads path, refusing anything bigger than maxCertFileSize.
func readCertFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxCertFileSize {
		return nil, fmt.Errorf(tr("file_too_large"), info.Size(), maxCertFileSize)
	}
	return os.ReadFile(path)
}

type CertData struct {
	ParseError      string
	Subject         string
	Issuer          string
	Serial          string
	Version         string
	NotBefore       string
	NotAfter        string
	NotAfterTime    time.Time
	SigAlgo         string
	Fingerprint     string // SHA-256
	FingerprintSHA1 string
	PubKeyAlgo      string // e.g. "RSA 2048 bit" or "ECDSA P-256"
	IsCA            string
	DNSNames        []string
	Emails          []string
	IPs             []string
	Raw             string
	// ShortID is a quick visual identifier built from the PEM body's
	// base64 text: the first 8 and last 4 characters, e.g.
	// "MIID0TCC...p/JY". Useful for eyeballing
	// which certificate is which in a bundle without comparing fingerprints.
	ShortID string

	// IsCSR marks this CertData as parsed from a PEM "CERTIFICATE REQUEST"
	// block rather than an issued certificate: no validity period, issuer,
	// or CA flag exist yet, only what was requested.
	IsCSR bool

	// cert holds the parsed certificate for chain-link verification
	// (CheckSignatureFrom). Not used for display.
	cert *x509.Certificate
}

// commonName extracts the CN= value from a Subject/Issuer string, falling
// back to the full string if no CN is present (e.g. empty subject).
func commonName(dn string) string {
	for _, part := range strings.Split(dn, ",") {
		part = strings.TrimSpace(part)
		if v, ok := strings.CutPrefix(part, "CN="); ok {
			return v
		}
	}
	return dn
}

// shortID re-encodes der as PEM to get its base64 body text, then returns
// the first 8 and last 4 characters joined by "...", e.g.
// "MIID0TCC...p/JY".
func shortID(der []byte) string {
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	lines := strings.Split(strings.TrimSpace(string(block)), "\n")
	if len(lines) < 3 {
		return ""
	}
	body := strings.Join(lines[1:len(lines)-1], "")
	if len(body) <= 16 {
		return body
	}
	return body[:8] + "..." + body[len(body)-4:]
}

// pubKeyDescription returns a human-readable public key summary like
// "RSA 2048 bit" or "ECDSA P-256", matching common certificate viewers.
func pubKeyDescription(cert *x509.Certificate) string {
	return pubKeyDescriptionFor(cert.PublicKey, cert.PublicKeyAlgorithm)
}

// pubKeyDescriptionFor is the algorithm shared by certificates and CSRs:
// both expose a PublicKey plus a PublicKeyAlgorithm fallback.
func pubKeyDescriptionFor(pubKey any, algo x509.PublicKeyAlgorithm) string {
	switch pub := pubKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bit", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + pub.Curve.Params().Name
	default:
		return algo.String()
	}
}

func firstNLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) <= n {
		return s
	}
	return strings.Join(lines[:n], "\n") + "\n\n[...]"
}

// normalizePEM repairs two common copy-paste artifacts that break pem.Decode's
// strict line-based parsing: literal "\n"/"\r\n" escape sequences (e.g. pasted
// from a .env/JSON/YAML file instead of a raw .pem) and per-line indentation
// (e.g. pasted from an indented config block).
func normalizePEM(s string) string {
	if !strings.Contains(s, "\n") && strings.Contains(s, "\\n") {
		s = strings.ReplaceAll(s, "\\r\\n", "\n")
		s = strings.ReplaceAll(s, "\\n", "\n")
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	return strings.Join(lines, "\n")
}

// parseCertChain parses every CERTIFICATE PEM block in pemText (a bundle of
// leaf + intermediate + root certs, in any order) and returns one CertData
// per block. Non-certificate PEM blocks (e.g. private keys) are skipped.
// If pemText contains no certificate block at all, a single CertData with
// ParseError set is returned so callers can still show a "not found" state.
func parseCertChain(pemText string) []CertData {
	rest := []byte(normalizePEM(pemText))
	var out []CertData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			out = append(out, certDataFromDER(block.Bytes, pemText))
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			out = append(out, csrDataFromDER(block.Bytes, pemText))
		}
	}
	if len(out) == 0 {
		c := CertData{ParseError: tr("no_pem_found"), Raw: firstNLines(pemText, 12)}
		out = append(out, c)
	}
	return out
}

// parseCert parses the first certificate found in pemText. Use
// parseCertChain to inspect a bundle containing multiple certificates.
func parseCert(pemText string) CertData {
	return parseCertChain(pemText)[0]
}

// csrDataFromDER parses a PKCS#10 certificate signing request and maps it
// onto CertData so it can reuse the same cards/sections as an issued
// certificate. Fields that don't exist yet (issuer, validity, CA flag,
// serial) are left empty; renderCertCard hides them when IsCSR is set.
func csrDataFromDER(der []byte, rawSource string) CertData {
	out := CertData{Raw: firstNLines(rawSource, 20), IsCSR: true}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		out.ParseError = err.Error()
		out.Raw = firstNLines(rawSource, 12)
		return out
	}

	sum256 := sha256.Sum256(csr.Raw)
	sum1 := sha1.Sum(csr.Raw)
	ips := make([]string, 0, len(csr.IPAddresses))
	for _, ip := range csr.IPAddresses {
		ips = append(ips, ip.String())
	}

	out.Subject = csr.Subject.String()
	out.SigAlgo = csr.SignatureAlgorithm.String()
	out.Fingerprint = fmt.Sprintf("%X", sum256[:])
	out.FingerprintSHA1 = fmt.Sprintf("%X", sum1[:])
	out.PubKeyAlgo = pubKeyDescriptionFor(csr.PublicKey, csr.PublicKeyAlgorithm)
	out.DNSNames = append([]string(nil), csr.DNSNames...)
	out.Emails = append([]string(nil), csr.EmailAddresses...)
	out.IPs = ips
	out.ShortID = shortID(der)

	return out
}

// leafHostname picks the hostname a leaf certificate is meant for, so the
// live-deployment check knows what to connect to: the first SAN DNS name,
// falling back to the Subject's CN.
func leafHostname(c CertData) string {
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	return commonName(c.Subject)
}

// fetchLiveLeafCert connects to host:443 over TLS and returns the leaf
// certificate the server actually presents, so it can be compared against
// a locally loaded certificate (e.g. to confirm a rotation went live).
// Verification is intentionally skipped (InsecureSkipVerify): the point is
// to see *what* is being served, not whether it's trusted.
func fetchLiveLeafCert(host string) (CertData, error) {
	addr := host
	if !strings.Contains(addr, ":") {
		addr += ":443"
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return CertData{}, err
	}
	defer conn.Close()

	peers := conn.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return CertData{}, fmt.Errorf("server presented no certificate")
	}
	der := peers[0].Raw
	raw := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return certDataFromDER(der, raw), nil
}

func certDataFromDER(der []byte, rawSource string) CertData {
	out := CertData{Raw: firstNLines(rawSource, 20)}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		out.ParseError = err.Error()
		out.Raw = firstNLines(rawSource, 12)
		return out
	}

	sum256 := sha256.Sum256(cert.Raw)
	sum1 := sha1.Sum(cert.Raw)
	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}

	out.Subject = cert.Subject.String()
	out.Issuer = cert.Issuer.String()
	out.Serial = fmt.Sprintf("%X", cert.SerialNumber)
	out.Version = fmt.Sprintf("V%d", cert.Version)
	out.NotBefore = cert.NotBefore.Format(time.RFC1123Z)
	out.NotAfter = cert.NotAfter.Format(time.RFC1123Z)
	out.NotAfterTime = cert.NotAfter
	out.SigAlgo = cert.SignatureAlgorithm.String()
	out.Fingerprint = fmt.Sprintf("%X", sum256[:])
	out.FingerprintSHA1 = fmt.Sprintf("%X", sum1[:])
	out.PubKeyAlgo = pubKeyDescription(cert)
	out.IsCA = fmt.Sprintf("%v", cert.IsCA)
	out.DNSNames = append([]string(nil), cert.DNSNames...)
	out.Emails = append([]string(nil), cert.EmailAddresses...)
	out.IPs = ips
	out.cert = cert
	out.ShortID = shortID(der)

	return out
}

// chainLinkStatus describes how certificate chain[i] relates to chain[i+1]
// (its presumed issuer in the bundle), or whether it is a self-signed root.
func chainLinkStatus(chain []CertData, i int) string {
	c := chain[i]
	if c.cert == nil {
		return ""
	}
	if i == len(chain)-1 {
		if c.cert.CheckSignatureFrom(c.cert) == nil {
			return tr("link_self_signed")
		}
		return tr("link_missing_root")
	}
	next := chain[i+1]
	if next.cert == nil {
		return tr("link_next_broken")
	}
	if c.cert.CheckSignatureFrom(next.cert) == nil {
		return fmt.Sprintf(tr("link_signed_by"), i+2, next.Subject)
	}
	return fmt.Sprintf(tr("link_broken"), i+2)
}
