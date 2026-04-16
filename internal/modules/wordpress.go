package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"domainscan/internal/model"
)

var (
	wpPathPlugin = regexp.MustCompile(`(?i)/wp-content/plugins/([a-zA-Z0-9_-]+)/`)
	wpPathTheme  = regexp.MustCompile(`(?i)/wp-content/themes/([a-zA-Z0-9_-]+)/`)
	wpMarkers    = []string{
		"/wp-content/", "/wp-includes/", "/wp-json/", "wp-embed.min.js", "xmlrpc.php",
		"name=\"generator\" content=\"wordpress", "wp-login.php",
	}
)

// WordPressLikely returns true when the probe looks like WordPress.
func WordPressLikely(p model.HTTPProbe) bool {
	if p.WordPressHint != nil {
		return true
	}
	for _, t := range p.Technologies {
		if strings.Contains(strings.ToLower(t), "wordpress") {
			return true
		}
	}
	b := strings.ToLower(p.BodySample)
	for _, m := range wpMarkers {
		if strings.Contains(b, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

// EnumerateWordPress deepens discovery for a single live URL.
func EnumerateWordPress(ctx context.Context, client *http.Client, p model.HTTPProbe) model.WordPressReport {
	base := strings.TrimSpace(p.FinalURL)
	if base == "" {
		base = strings.TrimSpace(p.URL)
	}
	out := model.WordPressReport{BaseURL: base, Detected: WordPressLikely(p)}
	if !out.Detected || base == "" {
		return out
	}

	u, err := url.Parse(base)
	if err != nil {
		out.EnumerateNote = "parse base url: " + err.Error()
		return out
	}

	body := p.BodySample
	plugins := map[string]struct{}{}
	themes := map[string]struct{}{}
	addMatches := func(re *regexp.Regexp, m map[string]struct{}) {
		for _, sm := range re.FindAllStringSubmatch(body, -1) {
			if len(sm) > 1 && sm[1] != "" {
				m[strings.ToLower(sm[1])] = struct{}{}
			}
		}
	}
	addMatches(wpPathPlugin, plugins)
	addMatches(wpPathTheme, themes)
	if p.WordPressHint != nil {
		for _, x := range p.WordPressHint.Plugins {
			plugins[strings.ToLower(strings.TrimSpace(x))] = struct{}{}
		}
		for _, x := range p.WordPressHint.Themes {
			themes[strings.ToLower(strings.TrimSpace(x))] = struct{}{}
		}
	}

	// If body is thin, fetch document again for asset extraction.
	if len(body) < 2048 {
		if b, err := fetchBody(ctx, client, base); err == nil && len(b) > 0 {
			body = b
			addMatches(wpPathPlugin, plugins)
			addMatches(wpPathTheme, themes)
		}
	}

	usersURL := u.ResolveReference(&url.URL{Path: "/wp-json/wp/v2/users", RawQuery: "per_page=100"}).String()
	users, uerr := fetchWPUsers(ctx, client, usersURL)
	if uerr != nil {
		if out.EnumerateNote == "" {
			out.EnumerateNote = "users api: " + uerr.Error()
		} else {
			out.EnumerateNote += "; users api: " + uerr.Error()
		}
	} else {
		out.Users = users
	}

	out.Plugins = stringSetToSortedSlice(plugins)
	out.Themes = stringSetToSortedSlice(themes)
	return out
}

func fetchBody(ctx context.Context, client *http.Client, page string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func fetchWPUsers(ctx context.Context, client *http.Client, usersURL string) ([]model.WPUser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, usersURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	out := make([]model.WPUser, 0, len(rows))
	for _, row := range rows {
		u := model.WPUser{}
		if v, ok := row["id"].(float64); ok {
			u.ID = int(v)
		}
		if v, ok := row["slug"].(string); ok {
			u.Slug = v
		}
		if v, ok := row["name"].(string); ok {
			u.Name = v
		}
		if v, ok := row["url"].(string); ok {
			u.URL = v
		}
		if v, ok := row["link"].(string); ok {
			u.Link = v
		}
		if links, ok := row["_links"].(map[string]any); ok {
			if self, ok := links["self"].([]any); ok && len(self) > 0 {
				if m, ok := self[0].(map[string]any); ok {
					if href, ok := m["href"].(string); ok {
						u.RESTSelf = href
					}
				}
			}
		}
		out = append(out, u)
	}
	return out, nil
}

func stringSetToSortedSlice(m map[string]struct{}) []string {
	s := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			s = append(s, k)
		}
	}
	sort.Strings(s)
	return s
}
