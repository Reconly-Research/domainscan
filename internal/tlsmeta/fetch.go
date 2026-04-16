package tlsmeta

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"domainscan/internal/model"
)

// Fetch inspects the leaf certificate presented on tcp/443.
func Fetch(domain string, timeout time.Duration) model.TLSIntel {
	out := model.TLSIntel{}
	d := strings.TrimSpace(strings.ToLower(domain))
	if d == "" {
		out.Error = "empty domain"
		return out
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(d, "443"), &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         d,
		InsecureSkipVerify: true, // we still read peer certs; many scans need self-signed visibility
	})
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer conn.Close()

	st := conn.ConnectionState()
	out.Version = tlsVersionName(st.Version)
	out.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	if st.NegotiatedProtocol != "" {
		out.NegotiatedProto = st.NegotiatedProtocol
	}
	if len(st.VerifiedChains) > 0 {
		out.VerifiedChains = len(st.VerifiedChains)
	}

	pc := st.PeerCertificates
	if len(pc) == 0 {
		out.Error = "no peer certificates"
		return out
	}
	leaf := pc[0]
	out.SubjectCommonName = leaf.Subject.CommonName
	out.SubjectOrganization = append([]string{}, leaf.Subject.Organization...)
	out.SubjectCountry = append([]string{}, leaf.Subject.Country...)
	if leaf.Issuer.CommonName != "" {
		out.IssuerCommonName = leaf.Issuer.CommonName
	}
	out.IssuerOrganization = append([]string{}, leaf.Issuer.Organization...)
	out.DNSNames = append([]string{}, leaf.DNSNames...)
	if !leaf.NotBefore.IsZero() {
		out.NotBeforeUTC = leaf.NotBefore.UTC().Format(time.RFC3339)
	}
	if !leaf.NotAfter.IsZero() {
		out.NotAfterUTC = leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	out.SignatureAlgorithm = leaf.SignatureAlgorithm.String()
	return out
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}
