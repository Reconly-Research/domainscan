// Command gensamplepdf writes assets/samples/domainscan-sample-report.pdf using synthetic data.
// Run from the domainscan module root: go run ./cmd/gensamplepdf
package main

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"

	"domainscan/internal/model"
	"domainscan/internal/report"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	root, err := moduleRoot()
	if err != nil {
		return err
	}
	samplesDir := filepath.Join(root, "assets", "samples")
	if err := os.MkdirAll(samplesDir, 0o755); err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "domainscan-sample-pdf-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	if err := writePlaceholderScreenshot(filepath.Join(tmpDir, "homepage-screenshot.png")); err != nil {
		return err
	}

	full := sampleFullReport()
	if _, err := report.WritePDF(full, tmpDir); err != nil {
		return err
	}

	src := filepath.Join(tmpDir, "domainscan-report.pdf")
	dst := filepath.Join(samplesDir, "domainscan-sample-report.pdf")
	return copyFile(src, dst)
}

func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && bytes.Contains(b, []byte("module domainscan")) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("run from the domainscan module tree (could not find go.mod with module domainscan)")
		}
		dir = parent
	}
}

func writePlaceholderScreenshot(path string) error {
	img := image.NewRGBA(image.Rect(0, 0, 64, 48))
	for y := 0; y < 48; y++ {
		for x := 0; x < 64; x++ {
			img.Set(x, y, color.RGBA{R: 30, G: 58, B: 138, A: 255})
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		return err
	}
	return f.Close()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

func sampleFullReport() model.FullReport {
	const domain = "example-corp.io"
	return model.FullReport{
		Metadata: model.ScanMetadata{
			ToolVersion:  model.Version,
			Domain:       domain,
			ScannedAtUTC: "2026-04-16T12:00:00Z",
			Elapsed:      "2m15s",
			OutDir:       "/tmp/domainscan-sample",
		},
		DNS: model.DNSReport{
			A:    []string{"203.0.113.10", "203.0.113.11"},
			AAAA: []string{"2001:db8:abcd::1"},
			NS:   []string{"ns1.example.net.", "ns2.example.net."},
			TXT: []string{
				"v=spf1 include:_spf.example.net ~all",
				"google-site-verification=demo-token",
			},
			MX: []any{
				map[string]any{"host": "mail.example-corp.io.", "preference": "10"},
				map[string]any{"host": "smtp-backup.example.net.", "preference": "20"},
			},
			SOA: "ns1.example.net. hostmaster.example.net. 2026041601 3600 600 86400 300",
		},
		TLS: model.TLSIntel{
			SubjectCommonName:  "www.example-corp.io",
			IssuerCommonName:   "R3",
			IssuerOrganization: []string{"Let's Encrypt"},
			DNSNames:           []string{"example-corp.io", "www.example-corp.io"},
			NotBeforeUTC:       "2026-03-01T00:00:00Z",
			NotAfterUTC:        "2026-05-30T23:59:59Z",
			SignatureAlgorithm: "ECDSA-SHA256",
			Version:            "TLS 1.3",
			CipherSuite:        "TLS_AES_128_GCM_SHA256",
			NegotiatedProto:    "h2",
			VerifiedChains:     1,
		},
		RobotsTxt: model.RobotsTxtReport{
			URL:           "https://example-corp.io/robots.txt",
			StatusCode:    200,
			FetchedOK:     true,
			DisallowPaths: []string{"/admin/", "/api/internal/", "/tmp/"},
			Sitemaps:      []string{"https://example-corp.io/sitemap.xml"},
		},
		CloudEnum: model.CloudEnumReport{
			Keywords:           []string{"examplecorp", "example-corp"},
			NameCandidateCount: 48,
			Findings: []model.CloudFinding{
				{Provider: "AWS", Category: "S3 bucket", Target: "examplecorp-assets.s3.amazonaws.com", Access: "public"},
				{Provider: "Azure", Category: "Blob storage", Target: "examplecorp.blob.core.windows.net", Access: "unknown"},
			},
		},
		Passive: model.PassiveDiscovery{
			Subdomains: []model.SubfinderFinding{
				{Host: "www.example-corp.io", Sources: []string{"crt", "dns"}},
				{Host: "api.example-corp.io", Sources: []string{"crt"}},
				{Host: "staging.example-corp.io", Sources: []string{"passive"}},
				{Host: "dev.example-corp.io", Sources: []string{"passive"}},
				{Host: "blog.example-corp.io", Sources: []string{"crt"}},
				{Host: "shop.example-corp.io", Sources: []string{"passive"}},
				{Host: "status.example-corp.io", Sources: []string{"dns"}},
				{Host: "cdn.example-corp.io", Sources: []string{"crt"}},
				{Host: "mail.example-corp.io", Sources: []string{"mx"}},
				{Host: "vpn.example-corp.io", Sources: []string{"passive"}},
			},
			HTTPProbes: []model.HTTPProbe{
				{Input: "api.example-corp.io", URL: "https://api.example-corp.io/", FinalURL: "https://api.example-corp.io/v1/health", StatusCode: 200, Title: "API Health", ContentType: "application/json", WebServer: "nginx", Technologies: []string{"nginx", "HSTS"}},
				{Input: "blog.example-corp.io", URL: "https://blog.example-corp.io/", StatusCode: 200, Title: "Company Blog", ContentType: "text/html; charset=utf-8", WebServer: "nginx", Technologies: []string{"WordPress", "PHP", "MySQL", "Yoast SEO"}},
				{Input: "cdn.example-corp.io", URL: "https://cdn.example-corp.io/", StatusCode: 200, ContentType: "text/html", WebServer: "cloudflare", Technologies: []string{"Cloudflare", "HTTP/3"}},
				{Input: "dev.example-corp.io", URL: "https://dev.example-corp.io/", StatusCode: 302, Title: "Dev portal", ContentType: "text/html", WebServer: "nginx", Technologies: []string{"nginx", "React"}},
				{Input: "shop.example-corp.io", URL: "https://shop.example-corp.io/", StatusCode: 200, Title: "Store", ContentType: "text/html", WebServer: "cloudflare", Technologies: []string{"Cloudflare", "jQuery", "Bootstrap"}},
				{Input: "staging.example-corp.io", URL: "https://staging.example-corp.io/", StatusCode: 200, Title: "Staging", ContentType: "text/html", WebServer: "nginx", Technologies: []string{"Next.js", "Node.js", "Vercel"}},
				{Input: "status.example-corp.io", URL: "https://status.example-corp.io/", StatusCode: 200, ContentType: "text/html", WebServer: "Netlify", Technologies: []string{"Netlify", "Google Analytics"}},
				{Input: "vpn.example-corp.io", URL: "https://vpn.example-corp.io/", StatusCode: 403, ContentType: "text/html", WebServer: "Apache", Technologies: []string{"Apache HTTP Server"}},
				{Input: "www.example-corp.io", URL: "https://www.example-corp.io/", StatusCode: 200, Title: "Example Corp", ContentType: "text/html; charset=utf-8", WebServer: "nginx", Technologies: []string{"nginx", "Google Tag Manager", "reCAPTCHA"}},
				{Input: "mail.example-corp.io", URL: "https://mail.example-corp.io/", StatusCode: 200, Title: "Webmail", ContentType: "text/html", WebServer: "nginx", Technologies: []string{"Roundcube", "PHP"}},
			},
		},
		CMS: model.CMSDiscovery{
			WordPress: []model.WordPressReport{
				{
					BaseURL:  "https://blog.example-corp.io/",
					Detected: true,
					Plugins:  []string{"contact-form-7", "yoast-seo"},
					Themes:   []string{"twentytwentyfour"},
					Users:    []model.WPUser{{Slug: "editor", Name: "Editor"}},
				},
			},
		},
		PageCrawls: []model.PageCrawl{
			{
				PageURL:         "https://www.example-corp.io/",
				StatusCode:      200,
				NetworkURLCount: 38,
				ThirdPartyURLs: []string{
					"https://www.googletagmanager.com/gtm.js?id=GTM-DEMO",
					"https://fonts.googleapis.com/css2?family=Inter",
					"https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js",
				},
				ThirdPartyHTTP: []model.ThirdPartyHTTP{
					{
						URL:        "https://api.segment.io/v1/p",
						StatusCode: 200,
						ResponseHeaders: map[string]string{
							"Content-Type": "application/json",
						},
					},
				},
			},
		},
		HomepageScreenshot: model.HomepageScreenshot{
			CapturedOK: true,
			URL:        "https://www.example-corp.io/",
			ImagePath:  "homepage-screenshot.png",
		},
		ThirdParty: []string{"googletagmanager.com", "googleapis.com", "jsdelivr.net", "segment.io"},
	}
}
