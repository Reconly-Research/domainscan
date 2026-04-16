package modules

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"unicode"

	"domainscan/internal/model"
)

const robotsMaxBody = 2 << 20 // 2 MiB

// FetchRobotsTxt downloads https://{domain}/robots.txt, then http:// on failure, and parses Disallow rules for User-agent: *.
func FetchRobotsTxt(ctx context.Context, domain string, client *http.Client) model.RobotsTxtReport {
	domain = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(domain), "."))
	if domain == "" {
		return model.RobotsTxtReport{Error: "empty domain"}
	}
	if client == nil {
		client = http.DefaultClient
	}

	urls := []string{
		"https://" + domain + "/robots.txt",
		"http://" + domain + "/robots.txt",
	}
	var lastErr string
	for _, rawURL := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		req.Header.Set("User-Agent", "Domainscan/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		body, err := func() ([]byte, error) {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			return io.ReadAll(io.LimitReader(resp.Body, robotsMaxBody))
		}()
		if err != nil {
			lastErr = err.Error()
			continue
		}
		star, sitemaps := parseRobotsTxt(string(body))
		return model.RobotsTxtReport{
			URL:           rawURL,
			StatusCode:    http.StatusOK,
			FetchedOK:     true,
			DisallowPaths: star,
			Sitemaps:      sitemaps,
		}
	}
	msg := lastErr
	if msg == "" {
		msg = "could not retrieve robots.txt"
	}
	return model.RobotsTxtReport{Error: msg}
}

// parseRobotsTxt returns Disallow paths for groups that include User-agent *, and Sitemap URLs.
func parseRobotsTxt(content string) (starDisallow []string, sitemaps []string) {
	content = strings.TrimPrefix(content, "\ufeff")
	lines := strings.Split(content, "\n")

	type group struct {
		agents   []string
		disallow []string
		hasRule  bool
	}
	var groups []group
	var agents []string
	var disallow []string
	hasRule := false

	flush := func() {
		if len(agents) == 0 {
			return
		}
		groups = append(groups, group{
			agents:   append([]string(nil), agents...),
			disallow: append([]string(nil), disallow...),
			hasRule:  hasRule,
		})
		agents = nil
		disallow = nil
		hasRule = false
	}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		field, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		field = strings.TrimSpace(field)
		val = strings.TrimSpace(val)
		key := strings.ToLower(field)

		switch key {
		case "user-agent":
			if hasRule {
				flush()
			}
			agents = append(agents, val)
		case "disallow":
			if len(agents) == 0 {
				continue
			}
			hasRule = true
			// Empty value means "allow all" for this rule; skip listing as a path.
			if val != "" {
				disallow = append(disallow, val)
			}
		case "allow":
			if len(agents) == 0 {
				continue
			}
			hasRule = true
		case "sitemap":
			if val != "" {
				sitemaps = append(sitemaps, val)
			}
		default:
			// Host, Crawl-delay, etc.
		}
	}
	flush()

	seen := map[string]struct{}{}
	for _, g := range groups {
		starGroup := false
		for _, a := range g.agents {
			if strings.TrimSpace(strings.ToLower(a)) == "*" {
				starGroup = true
				break
			}
		}
		if !starGroup {
			continue
		}
		for _, p := range g.disallow {
			p = normalizeDisallowPath(p)
			if p == "" {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			starDisallow = append(starDisallow, p)
		}
	}

	sort.Strings(starDisallow)

	smapSeen := map[string]struct{}{}
	var sitemapOut []string
	for _, s := range sitemaps {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := smapSeen[s]; ok {
			continue
		}
		smapSeen[s] = struct{}{}
		sitemapOut = append(sitemapOut, s)
	}
	return starDisallow, sitemapOut
}

func normalizeDisallowPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range p {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
