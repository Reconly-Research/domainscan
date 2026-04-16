package report

import (
	"net/url"
	"strings"

	"domainscan/internal/modules"
)

func trunc(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max-1] + "..."
}

func firstNonEmptyStr(a, b string) string {
	a = strings.TrimSpace(a)
	if a != "" {
		return a
	}
	return strings.TrimSpace(b)
}

func joinOrDash(ss []string) string {
	if len(ss) == 0 {
		return "-"
	}
	return strings.Join(ss, ", ")
}

func dashEmpty(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return s
}

func summarizeTXTEmail(txt []string) string {
	var spf, dmarc, dkim []string
	for _, t := range txt {
		low := strings.ToLower(t)
		if strings.Contains(low, "v=spf1") {
			spf = append(spf, trunc(t, 140))
		}
		if strings.Contains(low, "v=dmarc1") {
			dmarc = append(dmarc, trunc(t, 140))
		}
		if strings.Contains(low, "dkim") || strings.Contains(low, "k=rsa") {
			dkim = append(dkim, trunc(t, 100))
		}
	}
	var parts []string
	if len(spf) > 0 {
		parts = append(parts, "SPF: "+strings.Join(spf, " | "))
	}
	if len(dmarc) > 0 {
		parts = append(parts, "DMARC (in apex TXT): "+strings.Join(dmarc, " | "))
	}
	if len(dkim) > 0 {
		parts = append(parts, "DKIM hints: "+strings.Join(dkim, " | "))
	}
	if len(parts) == 0 {
		return "No SPF/DMARC/DKIM strings detected in sampled TXT (DMARC often lives on _dmarc host only)."
	}
	return strings.Join(parts, "\n")
}

func classifyEnvironment(host, primary string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	p := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(primary), "https://"), "http://"))
	if p == "" {
		return "Unknown"
	}
	if h == p || h == "www."+p {
		return "Production"
	}
	env := []struct {
		substr, label string
	}{
		{"uat", "UAT"}, {"-uat", "UAT"}, {".uat.", "UAT"},
		{"staging", "Staging"}, {"stage.", "Staging"}, {"stg.", "Staging"}, {"-stg", "Staging"},
		{"dev.", "Development"}, {"-dev.", "Development"}, {".dev.", "Development"}, {"development", "Development"},
		{"test.", "Test"}, {"-test.", "Test"}, {"qa.", "QA"}, {"sandbox", "Sandbox"},
		{"preprod", "Pre-production"}, {"pre-prod", "Pre-production"},
		{"demo.", "Demo"}, {"-demo", "Demo"},
		{"local", "Local"}, {"localhost", "Local"},
	}
	for _, e := range env {
		if strings.Contains(h, e.substr) {
			return e.label
		}
	}
	return "Production"
}

func classifyAssetType(ct, pageURL string, techs []string) string {
	ct = strings.ToLower(ct)
	u := strings.ToLower(pageURL)
	if strings.Contains(ct, "json") || strings.Contains(ct, "graphql") {
		return "API"
	}
	if strings.Contains(ct, "xml") && strings.Contains(ct, "application") {
		return "API"
	}
	if strings.Contains(u, "/api/") || strings.Contains(u, "/v1/") || strings.Contains(u, "/v2/") || strings.HasSuffix(u, ".json") {
		return "API"
	}
	for _, t := range techs {
		tl := strings.ToLower(t)
		if strings.Contains(tl, "graphql") || strings.Contains(tl, "swagger") || strings.Contains(tl, "openapi") {
			return "API"
		}
	}
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "html") {
		return "Website"
	}
	if ct == "" && !strings.Contains(u, "/api/") {
		return "Website"
	}
	return "API"
}

func classifyVendorType(ct, exampleURL string) string {
	ct = strings.ToLower(ct)
	u := strings.ToLower(exampleURL)
	if ct != "" {
		if strings.Contains(ct, "json") || strings.Contains(ct, "graphql") {
			return "API"
		}
	}
	if strings.Contains(u, "/collect") || strings.Contains(u, "/api/") || strings.Contains(u, "beacon") || strings.Contains(u, "/services/collector") {
		return "API"
	}
	return "Non-API"
}

func hostnameFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// sameSiteVendorSkip returns true if vendor host is same registrable site as primary (internal subdomain).
func sameSiteVendorSkip(primaryDomain, vendorHost string) bool {
	p := strings.ToLower(strings.TrimSpace(primaryDomain))
	h := strings.ToLower(strings.TrimSpace(vendorHost))
	if p == "" || h == "" {
		return false
	}
	return modules.SameSite(p, h)
}
