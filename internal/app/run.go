package app

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	httpxrunner "github.com/projectdiscovery/httpx/runner"

	"domainscan/internal/cloudenum"
	"domainscan/internal/logging"
	"domainscan/internal/model"
	"domainscan/internal/modules"
	"domainscan/internal/output"
	"domainscan/internal/report"
	"domainscan/internal/tlsmeta"
	"domainscan/internal/ui"
	"domainscan/internal/util"
)

func Run(cfg model.Config, logger *logging.Logger) (model.ScanResult, output.Paths, error) {
	useTea := term.IsTerminal(int(os.Stdout.Fd()))
	progress := ui.NewProgress(useTea)
	defer progress.Done()

	domain := util.SanitizeDomain(cfg.Domain)
	if domain == "" || domain == "unknown" {
		return model.ScanResult{}, output.Paths{}, fmt.Errorf("invalid domain")
	}
	baseDir := filepath.Join(cfg.OutRoot, domain)
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return model.ScanResult{}, output.Paths{}, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout*40)
	defer cancel()

	started := time.Now()
	logger.Info("scan started", fmt.Sprintf("domain=%s out=%s", domain, baseDir))

	httpClient := &http.Client{Timeout: cfg.Timeout * 3}

	progress.Update("DNS", "Resolving A/AAAA/MX/NS/TXT and related records")
	dnsBundle := modules.RunDNS(ctx, domain, cfg.Timeout, httpClient)
	dnsReport := modules.ToDNSReport(dnsBundle)

	progress.Update("TLS", "Handshake on :443 for certificate details")
	tlsIntel := tlsmeta.Fetch(domain, cfg.Timeout)

	progress.Update("robots.txt", "Fetching and parsing apex robots.txt")
	robotsReport := modules.FetchRobotsTxt(ctx, domain, httpClient)

	progress.Update("Cloud OSINT", "Multi-cloud storage and hostname patterns (embedded fuzz wordlist)")
	cloudReport := cloudenum.Scan(ctx, httpClient, domain, 400)

	subTimeout := int(cfg.Timeout.Seconds())
	if subTimeout < 30 {
		subTimeout = 30
	}
	enumMinutes := int(cfg.Timeout.Minutes())
	if enumMinutes < 3 {
		enumMinutes = 3
	}
	if enumMinutes > 20 {
		enumMinutes = 20
	}

	progress.Update("Passive subdomains", "subfinder passive sources")
	var subs []model.SubfinderFinding
	if sf, err := modules.PassiveSubdomains(ctx, domain, subTimeout, enumMinutes); err != nil {
		logger.Error("subfinder: " + err.Error())
		subs = nil
	} else {
		subs = sf
	}

	hosts := modules.HostListForHTTPX(domain, subs)

	progress.Update("HTTPX", "Probing live web services on discovered hosts")
	var probes []model.HTTPProbe
	var probeMu sync.Mutex
	httpxCtx, httpxCancel := context.WithTimeout(ctx, cfg.Timeout*time.Duration(3+len(hosts)/8))
	defer httpxCancel()
	if err := modules.RunHTTPX(httpxCtx, hosts, cfg.Timeout, func(r httpxrunner.Result) {
		p := modules.ProbeToModel(r)
		probeMu.Lock()
		probes = append(probes, p)
		probeMu.Unlock()
	}); err != nil {
		logger.Error("httpx: " + err.Error())
	}

	techSeen := map[string]struct{}{}
	for _, p := range probes {
		for _, t := range p.Technologies {
			t = strings.TrimSpace(t)
			if t != "" {
				techSeen[t] = struct{}{}
			}
		}
	}
	stackTech := make([]string, 0, len(techSeen))
	for t := range techSeen {
		stackTech = append(stackTech, t)
	}
	sort.Strings(stackTech)

	var wpReports []model.WordPressReport
	http200 := 0
	for _, p := range probes {
		if p.StatusCode != 200 {
			continue
		}
		http200++
		if modules.WordPressLikely(p) {
			wpReports = append(wpReports, modules.EnumerateWordPress(ctx, httpClient, p))
		}
	}

	progress.Update("Homepage screenshot", "Headless PNG for PDF (apex / www)")
	shotRel := "homepage-screenshot.png"
	shotAbs := filepath.Join(baseDir, shotRel)
	shotTimeout := cfg.Timeout * 2
	if shotTimeout < 25*time.Second {
		shotTimeout = 25 * time.Second
	}
	if shotTimeout > 90*time.Second {
		shotTimeout = 90 * time.Second
	}
	shotCandidates := modules.ApexScreenshotCandidates(domain, probes)
	loadedShotURL, shotErr := modules.CaptureHomepageScreenshot(ctx, shotAbs, shotCandidates, shotTimeout)
	homeScreenshot := model.HomepageScreenshot{}
	if shotErr != nil {
		homeScreenshot.Error = shotErr.Error()
		_ = os.Remove(shotAbs)
	} else {
		homeScreenshot.CapturedOK = true
		homeScreenshot.URL = loadedShotURL
		homeScreenshot.ImagePath = shotRel
	}

	progress.Update("Headless crawl", "Network capture + third-party HTTP probes for 200 OK URLs")
	crawlTimeout := cfg.Timeout * 5
	if crawlTimeout < 50*time.Second {
		crawlTimeout = 50 * time.Second
	}
	if crawlTimeout > 3*time.Minute {
		crawlTimeout = 3 * time.Minute
	}

	var crawls []model.PageCrawl
	for _, p := range probes {
		if p.StatusCode != 200 {
			continue
		}
		page := firstNonEmpty(strings.TrimSpace(p.FinalURL), strings.TrimSpace(p.URL))
		if page == "" {
			continue
		}
		seed := modules.HostFromURL(page)
		crawls = append(crawls, modules.CrawlPageNetwork(ctx, page, seed, httpClient, crawlTimeout))
	}

	meta := model.ScanMetadata{
		ToolVersion:  model.Version,
		Domain:       domain,
		ScannedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Elapsed:      time.Since(started).String(),
		OutDir:       baseDir,
	}
	full := model.FullReport{
		Metadata:  meta,
		DNS:       dnsReport,
		TLS:       tlsIntel,
		RobotsTxt: robotsReport,
		CloudEnum: cloudReport,
		Passive: model.PassiveDiscovery{
			Subdomains: subs,
			HTTPProbes: probes,
		},
		CMS: model.CMSDiscovery{
			StackFingerprints: stackTech,
			WordPress:         wpReports,
		},
		PageCrawls:         crawls,
		HomepageScreenshot: homeScreenshot,
		ThirdParty:         modules.ThirdPartyDomainsFromCrawls(crawls),
	}

	progress.Update("Writing JSON", "report.json and summary.json")
	paths, err := output.Write(baseDir, full)
	if err != nil {
		return model.ScanResult{}, output.Paths{}, fmt.Errorf("write json: %w", err)
	}

	progress.Update("PDF report", "domainscan-report.pdf")
	pdfPath, err := report.WritePDF(full, baseDir)
	if err != nil {
		return model.ScanResult{}, output.Paths{}, fmt.Errorf("write pdf: %w", err)
	}
	paths.PDF = pdfPath

	progress.Update("Completed", fmt.Sprintf("Output saved to %s", baseDir))

	result := model.ScanResult{
		BaseDir:        baseDir,
		Metadata:       meta,
		TLS:            tlsIntel,
		SubdomainCount: len(subs),
		HTTPProbeCount: len(probes),
		HTTP200Count:   http200,
		WordPressHits:  len(wpReports),
		PageCrawlCount: len(crawls),
		Elapsed:        time.Since(started),
	}
	return result, paths, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
