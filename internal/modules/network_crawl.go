package modules

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"domainscan/internal/model"
)

const (
	maxNetworkURLsStored  = 4000
	maxThirdPartyProbes   = 120
	thirdPartyConcurrency = 10
)

// CrawlPageNetwork runs headless Chrome with network logging, classifies third-party URLs,
// and probes each third-party origin request with HTTP.
func CrawlPageNetwork(ctx context.Context, pageURL string, seedHost string, client *http.Client, browserTimeout time.Duration) model.PageCrawl {
	out := model.PageCrawl{PageURL: pageURL, StatusCode: 200}
	u, err := url.Parse(strings.TrimSpace(pageURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		out.Error = "invalid page url"
		out.StatusCode = 0
		return out
	}
	pageHost := HostFromURL(pageURL)
	if seedHost != "" {
		pageHost = strings.ToLower(strings.TrimSpace(seedHost))
	}

	var mu sync.Mutex
	seen := map[string]struct{}{}
	var all []string
	total := 0

	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, crawlAllocatorOptions()...)
	defer cancelAlloc()
	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()

	chromedp.ListenTarget(browserCtx, func(ev any) {
		switch ev := ev.(type) {
		case *network.EventRequestWillBeSent:
			raw := strings.TrimSpace(ev.Request.URL)
			if raw == "" || !IsHTTPURL(raw) {
				return
			}
			mu.Lock()
			total++
			if _, ok := seen[raw]; ok {
				mu.Unlock()
				return
			}
			seen[raw] = struct{}{}
			if len(all) < maxNetworkURLsStored {
				all = append(all, raw)
			}
			mu.Unlock()
		}
	})

	runCtx, cancelRun := context.WithTimeout(browserCtx, browserTimeout)
	defer cancelRun()

	err = chromedp.Run(runCtx,
		network.Enable(),
		chromedp.Navigate(pageURL),
		chromedp.Sleep(900*time.Millisecond),
		chromedp.Evaluate(`window.scrollTo(0, document.body.scrollHeight);`, nil),
		chromedp.Sleep(900*time.Millisecond),
		chromedp.Evaluate(`window.scrollTo(0, 0);`, nil),
		chromedp.Sleep(800*time.Millisecond),
	)
	if err != nil {
		out.Error = fmt.Sprintf("chromedp: %v", err)
		out.StatusCode = 0
	}

	mu.Lock()
	out.NetworkURLCount = total
	urlsCopy := append([]string(nil), all...)
	mu.Unlock()

	sort.Strings(urlsCopy)
	out.NetworkURLs = urlsCopy

	third := pickThirdPartyURLs(pageHost, urlsCopy, maxThirdPartyProbes*4)
	out.ThirdPartyURLs = third
	out.ThirdPartyHTTP = probeThirdPartyURLs(runCtx, client, third, maxThirdPartyProbes)
	return out
}

func crawlAllocatorOptions() []chromedp.ExecAllocatorOption {
	base := chromeAllocatorOptions()
	extra := []chromedp.ExecAllocatorOption{
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
		chromedp.UserAgent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"),
	}
	return append(base, extra...)
}

func pickThirdPartyURLs(pageHost string, urls []string, maxPick int) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, raw := range urls {
		h := HostFromURL(raw)
		if h == "" || SameSite(pageHost, h) {
			continue
		}
		if _, ok := seen[raw]; ok {
			continue
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
		if len(out) >= maxPick {
			break
		}
	}
	sort.Strings(out)
	return out
}

func probeThirdPartyURLs(ctx context.Context, client *http.Client, urls []string, max int) []model.ThirdPartyHTTP {
	if len(urls) == 0 {
		return nil
	}
	if len(urls) > max {
		urls = urls[:max]
	}
	type job struct {
		i int
		u string
	}
	jobs := make(chan job, len(urls))
	var wg sync.WaitGroup
	results := make([]model.ThirdPartyHTTP, len(urls))
	workerN := thirdPartyConcurrency
	if workerN > len(urls) {
		workerN = len(urls)
	}
	if workerN < 1 {
		workerN = 1
	}
	for w := 0; w < workerN; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				results[j.i] = probeOneURL(ctx, client, j.u)
			}
		}()
	}
	for i, u := range urls {
		jobs <- job{i: i, u: u}
	}
	close(jobs)
	wg.Wait()
	return results
}

func probeOneURL(ctx context.Context, client *http.Client, raw string) model.ThirdPartyHTTP {
	out := model.ThirdPartyHTTP{URL: raw}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, raw, nil)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		return probeGET(ctx, client, raw)
	}
	out.StatusCode = resp.StatusCode
	out.ResponseHeaders = headersToMap(resp.Header)
	return out
}

func probeGET(ctx context.Context, client *http.Client, raw string) model.ThirdPartyHTTP {
	out := model.ThirdPartyHTTP{URL: raw}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
	out.StatusCode = resp.StatusCode
	out.ResponseHeaders = headersToMap(resp.Header)
	return out
}

func headersToMap(h http.Header) map[string]string {
	if h == nil {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vs := range h {
		if len(vs) == 0 {
			continue
		}
		out[k] = strings.Join(vs, ", ")
	}
	return out
}
