package modules

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/projectdiscovery/goflags"
	httpxrunner "github.com/projectdiscovery/httpx/runner"
	subrunner "github.com/projectdiscovery/subfinder/v2/pkg/runner"

	"domainscan/internal/model"
)

// PassiveSubdomains runs subfinder in passive mode and returns deduplicated hosts with sources.
func PassiveSubdomains(ctx context.Context, domain string, timeoutSec int, maxEnumMinutes int) ([]model.SubfinderFinding, error) {
	restoreLog := silenceProjectDiscoveryLogs()
	defer restoreLog()

	opts := &subrunner.Options{
		Threads:            10,
		Timeout:            timeoutSec,
		MaxEnumerationTime: maxEnumMinutes,
		Silent:             true,
		DisableUpdateCheck: true,
	}

	r, err := subrunner.NewRunner(opts)
	if err != nil {
		return nil, fmt.Errorf("subfinder: %w", err)
	}
	suppressGologgerStdout()

	sourceMap, err := r.EnumerateSingleDomainWithCtx(ctx, domain, nil)
	if err != nil {
		return nil, fmt.Errorf("subfinder enumerate: %w", err)
	}

	findings := make([]model.SubfinderFinding, 0, len(sourceMap))
	for host, srcSet := range sourceMap {
		h := strings.ToLower(strings.TrimSpace(host))
		if h == "" {
			continue
		}
		sources := make([]string, 0, len(srcSet))
		for s := range srcSet {
			if t := strings.TrimSpace(s); t != "" {
				sources = append(sources, t)
			}
		}
		sort.Strings(sources)
		findings = append(findings, model.SubfinderFinding{Host: h, Sources: sources})
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Host < findings[j].Host })
	return findings, nil
}

// HostListForHTTPX builds a de-duplicated host list: apex, optional www, then passive hosts.
func HostListForHTTPX(apex string, findings []model.SubfinderFinding) []string {
	apex = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(apex, "https://"), "http://")))
	seen := map[string]struct{}{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	add(apex)
	if apex != "" && !strings.HasPrefix(apex, "www.") {
		add("www." + apex)
	}
	for _, f := range findings {
		add(f.Host)
	}
	return out
}

// RunHTTPX probes hosts with projectdiscovery/httpx and invokes onEach for every result.
func RunHTTPX(ctx context.Context, hosts []string, perHostTimeout time.Duration, onEach func(httpxrunner.Result)) error {
	if len(hosts) == 0 {
		return nil
	}
	restoreLog := silenceProjectDiscoveryLogs()
	defer restoreLog()

	targets := goflags.StringSlice(append([]string(nil), hosts...))
	sec := int(perHostTimeout.Seconds())
	if sec < 5 {
		sec = 5
	}

	opts := httpxrunner.Options{
		DisableStdin:              true,
		DisableUpdateCheck:        true,
		Silent:                    true,
		Threads:                   40,
		Timeout:                   sec,
		Methods:                   "GET",
		FollowRedirects:           true,
		MaxRedirects:              10,
		ExtractTitle:              true,
		StatusCode:                true,
		OutputContentType:         true,
		OutputServerHeader:        true,
		OutputIP:                  true,
		TechDetect:                true,
		WordPress:                 true,
		InputTargetHost:           targets,
		MaxResponseBodySizeToRead: 3 << 20,
		OnResult: func(r httpxrunner.Result) {
			if onEach != nil {
				onEach(r)
			}
		},
	}
	if err := opts.ValidateOptions(); err != nil {
		return fmt.Errorf("httpx options: %w", err)
	}

	runner, err := httpxrunner.New(&opts)
	if err != nil {
		return fmt.Errorf("httpx new: %w", err)
	}
	suppressGologgerStdout()
	defer runner.Close()

	done := make(chan struct{})
	go func() {
		runner.RunEnumeration()
		close(done)
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}

// ProbeToModel maps httpx Result into our JSON model.
func ProbeToModel(r httpxrunner.Result) model.HTTPProbe {
	p := model.HTTPProbe{
		Input:       r.Input,
		URL:         r.URL,
		FinalURL:    r.FinalURL,
		StatusCode:  r.StatusCode,
		Title:       r.Title,
		ContentType: r.ContentType,
		WebServer:   r.WebServer,
		HostIP:      r.HostIP,
	}
	if len(r.A) > 0 {
		p.ResolvedA = append([]string(nil), r.A...)
	}
	if len(r.ChainStatusCodes) > 0 {
		p.ChainStatusCodes = append([]int(nil), r.ChainStatusCodes...)
	}
	if r.Err != nil {
		p.Error = r.Err.Error()
	} else if r.Error != "" {
		p.Error = r.Error
	}
	if len(r.Technologies) > 0 {
		p.Technologies = append([]string(nil), r.Technologies...)
	}
	if r.ResponseHeaders != nil {
		p.ResponseHeaders = flattenHeaders(r.ResponseHeaders)
	}
	body := r.ResponseBody
	if len(body) > 120_000 {
		body = body[:120_000]
	}
	p.BodySample = body
	if r.WordPress != nil && (len(r.WordPress.Plugins) > 0 || len(r.WordPress.Themes) > 0) {
		p.WordPressHint = &model.WordPressHints{
			Plugins: append([]string(nil), r.WordPress.Plugins...),
			Themes:  append([]string(nil), r.WordPress.Themes...),
		}
	}
	return p
}

func flattenHeaders(in map[string]interface{}) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		kk := strings.TrimSpace(k)
		if kk == "" {
			continue
		}
		switch t := v.(type) {
		case string:
			out[kk] = t
		case []string:
			out[kk] = strings.Join(t, ", ")
		case []interface{}:
			parts := make([]string, 0, len(t))
			for _, x := range t {
				parts = append(parts, fmt.Sprint(x))
			}
			out[kk] = strings.Join(parts, ", ")
		default:
			out[kk] = fmt.Sprint(t)
		}
	}
	return out
}
