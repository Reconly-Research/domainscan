package modules

import (
	"net/url"
	"sort"
	"strings"

	"domainscan/internal/model"
)

// ThirdPartyDomainsFromCrawls returns sorted unique registrable domains (eTLD+1) for all
// third-party request URLs collected during headless crawls (e.g. gstatic.com, pingdom.net).
func ThirdPartyDomainsFromCrawls(crawls []model.PageCrawl) []string {
	seen := make(map[string]struct{})
	for _, c := range crawls {
		for _, raw := range c.ThirdPartyURLs {
			addThirdPartyDomain(seen, raw)
		}
		for _, tp := range c.ThirdPartyHTTP {
			addThirdPartyDomain(seen, tp.URL)
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func addThirdPartyDomain(seen map[string]struct{}, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return
	}
	key := SiteKey(host)
	if key == "" {
		return
	}
	seen[key] = struct{}{}
}
