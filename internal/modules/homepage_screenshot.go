package modules

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/chromedp/chromedp"

	"domainscan/internal/model"
)

// ApexScreenshotCandidates returns URLs to try for a homepage PNG (httpx 200 URL first, then https/http apex).
func ApexScreenshotCandidates(domain string, probes []model.HTTPProbe) []string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, p := range probes {
		h := strings.ToLower(strings.TrimSpace(p.Input))
		if h == domain || h == "www."+domain {
			if p.StatusCode == 200 {
				u := strings.TrimSpace(p.FinalURL)
				if u == "" {
					u = strings.TrimSpace(p.URL)
				}
				if u != "" {
					add(u)
				}
			}
			break
		}
	}
	add("https://" + domain + "/")
	add("http://" + domain + "/")
	return out
}

// CaptureHomepageScreenshot tries each candidate URL in headless Chrome and writes the first successful viewport PNG to imagePath.
func CaptureHomepageScreenshot(ctx context.Context, imagePath string, candidates []string, browserTimeout time.Duration) (loadedURL string, err error) {
	if len(candidates) == 0 {
		return "", fmt.Errorf("no screenshot candidates")
	}
	var lastErr error
	for _, pageURL := range candidates {
		u, perr := url.Parse(strings.TrimSpace(pageURL))
		if perr != nil || u == nil || u.Scheme == "" || u.Host == "" {
			lastErr = fmt.Errorf("invalid url %q", pageURL)
			continue
		}
		buf, cerr := captureViewportPNG(ctx, pageURL, browserTimeout)
		if cerr != nil {
			lastErr = cerr
			continue
		}
		if err := os.WriteFile(imagePath, buf, 0o644); err != nil {
			return pageURL, err
		}
		return pageURL, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("screenshot failed")
	}
	return "", lastErr
}

func captureViewportPNG(ctx context.Context, pageURL string, browserTimeout time.Duration) ([]byte, error) {
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, crawlAllocatorOptions()...)
	defer cancelAlloc()
	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()
	runCtx, cancelRun := context.WithTimeout(browserCtx, browserTimeout)
	defer cancelRun()

	var buf []byte
	err := chromedp.Run(runCtx,
		chromedp.Navigate(pageURL),
		chromedp.Sleep(2*time.Second),
		chromedp.CaptureScreenshot(&buf),
	)
	if err != nil {
		return nil, err
	}
	if len(buf) < 200 || len(buf) < 8 || string(buf[0:4]) != "\x89PNG" {
		return nil, fmt.Errorf("invalid or empty png screenshot")
	}
	return buf, nil
}
