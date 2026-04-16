package modules

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type DNSBundle struct {
	A       []string `json:"a"`
	AAAA    []string `json:"aaaa"`
	MX      []MXRow  `json:"mx"`
	NS      []string `json:"ns"`
	TXT     []string `json:"txt"`
	CNAME   string   `json:"cname,omitempty"`
	SOA     string   `json:"soa,omitempty"`
	SRV     []string `json:"srv,omitempty"`
	PTR     []string `json:"ptr,omitempty"`
	Error   string   `json:"error,omitempty"`
}

type MXRow struct {
	Host string `json:"host"`
	Pref uint16 `json:"preference"`
}

// RunDNS resolves common record types (web-check dns.js) plus SOA/SRV via Google DoH when httpClient is set.
func RunDNS(ctx context.Context, domain string, timeout time.Duration, httpClient *http.Client) DNSBundle {
	r := &net.Resolver{
		PreferGo: true,
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out := DNSBundle{}
	addrs, err := r.LookupHost(dctx, domain)
	if err != nil {
		out.Error = err.Error()
	}
	for _, a := range addrs {
		if strings.Contains(a, ":") {
			out.AAAA = append(out.AAAA, a)
		} else {
			out.A = append(out.A, a)
		}
	}

	if mxs, err := r.LookupMX(dctx, domain); err == nil {
		for _, mx := range mxs {
			h := strings.TrimSuffix(strings.TrimSpace(mx.Host), ".")
			if h == "" || h == "." {
				continue
			}
			out.MX = append(out.MX, MXRow{Host: h, Pref: mx.Pref})
		}
	}
	if ns, err := r.LookupNS(dctx, domain); err == nil {
		for _, n := range ns {
			out.NS = append(out.NS, strings.TrimSuffix(n.Host, "."))
		}
	}
	if txt, err := r.LookupTXT(dctx, domain); err == nil {
		out.TXT = append(out.TXT, txt...)
	}
	if c, err := r.LookupCNAME(dctx, domain); err == nil && c != "" {
		out.CNAME = strings.TrimSuffix(strings.TrimSpace(c), ".")
	}

	// SRV (_https._tcp) — web-check dns.js includes SRV
	if _, srvs, err := r.LookupSRV(dctx, "https", "tcp", domain); err == nil {
		for _, s := range srvs {
			tgt := strings.TrimSuffix(strings.TrimSpace(s.Target), ".")
			out.SRV = append(out.SRV, fmt.Sprintf("%d %d %d %s", s.Priority, s.Weight, s.Port, tgt))
		}
	}

	// PTR for first few A records
	for i, ip := range out.A {
		if i >= 8 {
			break
		}
		names, err := r.LookupAddr(dctx, ip)
		if err != nil {
			continue
		}
		for _, n := range names {
			out.PTR = append(out.PTR, ip+" -> "+strings.TrimSuffix(n, "."))
		}
	}

	// SOA + extra SRV via Google DNS-over-HTTPS (same source as web-check dnssec.js)
	if httpClient != nil {
		if msg, err := GoogleDNSResolve(dctx, httpClient, domain, dnsTypeSOA); err == nil {
			if ans, ok := msg["answers"].([]string); ok && len(ans) > 0 {
				out.SOA = ans[0]
			}
		}
		srvName := "_https._tcp." + domain
		if msg, err := GoogleDNSResolve(dctx, httpClient, srvName, dnsTypeSRV); err == nil {
			if ans, ok := msg["answers"].([]string); ok {
				for _, line := range ans {
					if line == "" {
						continue
					}
					out.SRV = appendUnique(out.SRV, line)
				}
			}
		}
	}

	return out
}

func appendUnique(slice []string, v string) []string {
	for _, x := range slice {
		if x == v {
			return slice
		}
	}
	return append(slice, v)
}
