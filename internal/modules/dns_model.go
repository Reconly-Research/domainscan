package modules

import "domainscan/internal/model"

// ToDNSReport converts a DNSBundle into the JSON-facing model.
func ToDNSReport(b DNSBundle) model.DNSReport {
	mx := make([]any, 0, len(b.MX))
	for _, row := range b.MX {
		mx = append(mx, map[string]any{
			"host":       row.Host,
			"preference": row.Pref,
		})
	}
	return model.DNSReport{
		A:     append([]string(nil), b.A...),
		AAAA:  append([]string(nil), b.AAAA...),
		MX:    mx,
		NS:    append([]string(nil), b.NS...),
		TXT:   append([]string(nil), b.TXT...),
		CNAME: b.CNAME,
		SOA:   b.SOA,
		SRV:   append([]string(nil), b.SRV...),
		PTR:   append([]string(nil), b.PTR...),
		Error: b.Error,
	}
}
