package cloudenum

import (
	_ "embed"
	"regexp"
	"sort"
	"strings"
	"sync"
)

//go:embed data/fuzz.txt
var fuzzTxt string

var (
	mutationOnce   sync.Once
	mutationsCache []string
)

// MutationList returns embedded fuzz.txt entries (cloud_enum-style wordlist, refreshed for 2025–2028).
func MutationList() []string {
	mutationOnce.Do(func() {
		mutationsCache = parseFuzzFile(fuzzTxt)
	})
	return mutationsCache
}

func parseFuzzFile(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	seen := make(map[string]struct{}, len(lines))
	var out []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}
		out = append(out, line)
	}
	return out
}

var labelSanitizer = regexp.MustCompile(`[^a-z0-9.-]+`)

// KeywordsFromDomain derives search roots from the registrable-style apex (e.g. mhealth.ai -> mhealth).
func KeywordsFromDomain(domain string) []string {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return nil
	}
	domain = strings.TrimPrefix(domain, "www.")
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return uniqueNonEmpty([]string{cleanLabel(domain)})
	}
	sld := cleanLabel(parts[len(parts)-2])
	if sld == "" {
		return nil
	}
	out := []string{sld}
	joined := strings.Join(parts[:len(parts)-1], "")
	joined = cleanLabel(joined)
	if joined != "" && joined != sld {
		out = append(out, joined)
	}
	return uniqueNonEmpty(out)
}

func cleanLabel(s string) string {
	s = labelSanitizer.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "")
	s = strings.Trim(s, ".-")
	if len(s) > 63 {
		s = s[:63]
	}
	return s
}

// BuildCandidateNames combines bases with mutations (cloud_enum-style patterns) up to maxNames total.
func BuildCandidateNames(bases []string, mutations []string, maxNames int) []string {
	if maxNames <= 0 {
		maxNames = 200
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		if len(out) >= maxNames {
			return
		}
		s = cleanLabel(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, base := range bases {
		base = cleanLabel(base)
		if base == "" {
			continue
		}
		if len(out) >= maxNames {
			break
		}
		add(base)
		for _, m := range mutations {
			if len(out) >= maxNames {
				return sortStrings(out)
			}
			m = cleanLabel(m)
			if m == "" {
				continue
			}
			add(base + m)
			add(base + "." + m)
			add(base + "-" + m)
			add(m + base)
			add(m + "." + base)
			add(m + "-" + base)
		}
	}
	return sortStrings(out)
}

func sortStrings(s []string) []string {
	sort.Strings(s)
	return s
}

func uniqueNonEmpty(ss []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, s := range ss {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
