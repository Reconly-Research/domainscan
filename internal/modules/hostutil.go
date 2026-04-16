package modules

import (
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// HostFromURL returns the hostname for a URL string, lowercased.
func HostFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// SiteKey is eTLD+1 for names, or the literal IP / host if parsing fails.
func SiteKey(host string) string {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return host
	}
	e, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return e
}

// SameSite is true when two hosts belong to the same registrable site (eTLD+1) or same IP.
func SameSite(a, b string) bool {
	ka, kb := SiteKey(a), SiteKey(b)
	return ka != "" && ka == kb
}

// IsHTTPURL reports whether the URL uses http or https.
func IsHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	s := strings.ToLower(u.Scheme)
	return s == "http" || s == "https"
}
