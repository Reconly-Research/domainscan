package report

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/go-pdf/fpdf"

	"domainscan/internal/model"
	"domainscan/internal/modules"
)

const pdfMargin = 12.0

func drawReportKPICards(pdf *fpdf.Fpdf, full model.FullReport) {
	n200 := 0
	for _, p := range full.Passive.HTTPProbes {
		if p.StatusCode == 200 {
			n200++
		}
	}
	nVend := len(deriveVendorRows(full))
	drawCard(pdf, 12, 36, "Passive subdomains", strconv.Itoa(len(full.Passive.Subdomains)), "")
	drawCard(pdf, 76, 36, "HTTP 200 responses", strconv.Itoa(n200), "")
	drawCard(pdf, 140, 36, "External hosts", strconv.Itoa(nVend), "")
	pdf.SetY(58)
}

func drawExecutiveSummaryBlock(pdf *fpdf.Fpdf, full model.FullReport) {
	section(pdf, "Executive Summary")
	pdf.SetFont(reportFontFamily, "", 10)
	txt := fmt.Sprintf(
		"This assessment maps DNS and TLS for %s, summarizes discovered subdomains and live HTTP responses, "+
			"classifies environments and technology fingerprints, and lists external hostnames observed during page load. "+
			"Machine-readable detail is available in report.json.",
		pdfText(full.Metadata.Domain),
	)
	pdf.MultiCell(0, 5, txt, "", "L", false)
	pdf.Ln(2)
}

func writeReportSections(pdf *fpdf.Fpdf, full model.FullReport) {
	drawInfrastructureSection(pdf, full)
	drawCertificationSection(pdf, full)
	drawRobotsSection(pdf, full)
	drawCloudEnumSection(pdf, full)
	drawAssetsSection(pdf, full)
	drawVendorsSection(pdf, full)
	if len(full.CMS.WordPress) > 0 {
		drawWordPressSection(pdf, full)
	}
}

func drawHomepageScreenshot(pdf *fpdf.Fpdf, full model.FullReport, outDir string) {
	sh := full.HomepageScreenshot
	if !sh.CapturedOK || sh.ImagePath == "" {
		return
	}
	base := filepath.Base(sh.ImagePath)
	if base == "" || base == "." || base == ".." {
		return
	}
	path := filepath.Join(outDir, base)
	if st, err := os.Stat(path); err != nil || st.Size() < 200 {
		return
	}

	pdf.AddPage()
	section(pdf, "Homepage screenshot")
	pdf.SetFont(reportFontFamily, "", 9)
	pdf.SetTextColor(17, 24, 39)
	if sh.URL != "" {
		pdf.MultiCell(0, 5, "Captured URL: "+fitText(pdf, pdfText(sh.URL), 184), "", "L", false)
		pdf.Ln(1)
	}
	opt := fpdf.ImageOptions{ImageType: "PNG", ReadDpi: false}
	pdf.ImageOptions(path, pdfMargin, pdf.GetY(), 186, 0, false, opt, 0, "")
	pdf.Ln(4)
}

func drawInfrastructureSection(pdf *fpdf.Fpdf, full model.FullReport) {
	section(pdf, "About Infrastructure")
	dns := full.DNS

	wRec := 34.0
	wVal := 152.0

	pdf.SetFont(reportFontFamily, "", 9)
	pdf.MultiCell(0, 5, "Authoritative and apex DNS data from the scan.", "", "L", false)
	pdf.Ln(1)

	navyTwoColHeader(pdf, wRec, wVal, "Record", "Value")
	addDNSRow := func(rec, val string) {
		v := pdfText(val)
		if strings.TrimSpace(v) == "" || v == "-" {
			v = "-"
		}
		pdf.CellFormat(wRec, 6, pdfText(rec), "1", 0, "L", false, 0, "")
		pdf.CellFormat(wVal, 6, fitText(pdf, v, wVal-2), "1", 1, "L", false, 0, "")
	}

	addDNSRow("A", joinOrDash(dns.A))
	addDNSRow("AAAA", joinOrDash(dns.AAAA))
	addDNSRow("NS", joinOrDash(dns.NS))
	addDNSRow("CNAME", dashEmpty(dns.CNAME))
	addDNSRow("SOA", dashEmpty(dns.SOA))

	txtSample := dns.TXT
	if len(txtSample) > 6 {
		txtSample = txtSample[:6]
	}
	if len(txtSample) == 0 {
		addDNSRow("TXT", "-")
	} else {
		for _, t := range txtSample {
			addDNSRow("TXT", t)
		}
	}

	pdf.Ln(2)
	navyTwoColHeader(pdf, 120, 66, "MX host", "Preference")
	mxRows := mxPrefRows(dns.MX)
	if len(mxRows) == 0 {
		pdf.CellFormat(186, 6, pdfText("No MX records returned."), "1", 1, "L", false, 0, "")
	} else {
		for _, r := range mxRows {
			pdf.CellFormat(120, 6, fitText(pdf, r.Host, 118), "1", 0, "L", false, 0, "")
			pdf.CellFormat(66, 6, pdfText(r.Pref), "1", 1, "C", false, 0, "")
		}
	}

	pdf.Ln(2)
	hint := strings.TrimSpace(summarizeTXTEmail(dns.TXT))
	if hint != "" {
		navyTwoColHeader(pdf, 52, 134, "Email signal", "Detail")
		for _, line := range strings.Split(hint, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			k, v := splitEmailHintLine(line)
			pdf.CellFormat(52, 6, fitText(pdf, k, 50), "1", 0, "L", false, 0, "")
			pdf.CellFormat(134, 6, fitText(pdf, v, 132), "1", 1, "L", false, 0, "")
		}
	}

	pdf.Ln(1)
	pdf.SetFont(reportFontFamily, "", 9)
	pdf.CellFormat(0, 6, fmt.Sprintf("Associated hosts (passive): %d", len(full.Passive.Subdomains)), "", 1, "L", false, 0, "")
	pdf.Ln(2)
}

func mxPrefRows(mx []any) []struct{ Host, Pref string } {
	var out []struct{ Host, Pref string }
	for _, row := range mx {
		switch m := row.(type) {
		case map[string]any:
			host := strings.TrimSpace(fmt.Sprint(m["host"]))
			if host == "" {
				continue
			}
			pref := strings.TrimSpace(fmt.Sprint(m["preference"]))
			if pref == "" {
				pref = "-"
			}
			out = append(out, struct{ Host, Pref string }{host, pref})
		default:
			out = append(out, struct{ Host, Pref string }{strings.TrimSpace(fmt.Sprint(row)), "-"})
		}
	}
	return out
}

func splitEmailHintLine(s string) (k, v string) {
	i := strings.Index(s, ": ")
	if i <= 0 {
		return "Note", s
	}
	return s[:i], s[i+2:]
}

func drawCertificationSection(pdf *fpdf.Fpdf, full model.FullReport) {
	section(pdf, "About Certification (TLS)")
	t := full.TLS
	if t.Error != "" {
		pdf.SetFont(reportFontFamily, "I", 9)
		pdf.SetTextColor(100, 116, 139)
		pdf.MultiCell(0, 5, "TLS handshake: "+pdfText(t.Error), "", "L", false)
		pdf.SetTextColor(17, 24, 39)
		pdf.Ln(2)
		return
	}
	rows := []struct{ k, v string }{
		{"Subject CN", t.SubjectCommonName},
		{"Issuer", t.IssuerCommonName},
		{"Valid not before (UTC)", t.NotBeforeUTC},
		{"Valid not after (UTC)", t.NotAfterUTC},
		{"TLS version", t.Version},
		{"Cipher suite", t.CipherSuite},
		{"ALPN / negotiated", t.NegotiatedProto},
		{"Signature algorithm", t.SignatureAlgorithm},
		{"Verified chains (best-effort)", fmt.Sprintf("%d", t.VerifiedChains)},
	}
	if len(t.DNSNames) > 0 {
		rows = append(rows, struct{ k, v string }{"SAN DNS names", joinOrDash(t.DNSNames)})
	}
	if len(t.SubjectOrganization) > 0 {
		rows = append(rows, struct{ k, v string }{"Subject org", strings.Join(t.SubjectOrganization, ", ")})
	}
	wField := 62.0
	wVal := 124.0
	navyTwoColHeader(pdf, wField, wVal, "Field", "Value")
	for _, r := range rows {
		v := strings.TrimSpace(r.v)
		if v == "" {
			v = "-"
		}
		pdf.CellFormat(wField, 6, fitText(pdf, r.k, wField-2), "1", 0, "L", false, 0, "")
		pdf.CellFormat(wVal, 6, fitText(pdf, v, wVal-2), "1", 1, "L", false, 0, "")
	}
	pdf.Ln(1)
	pdf.SetFont(reportFontFamily, "I", 8)
	pdf.SetTextColor(100, 116, 139)
	pdf.MultiCell(0, 4.5, pdfText("Leaf certificate material from a single tcp/443 handshake to the primary hostname."), "", "L", false)
	pdf.SetTextColor(17, 24, 39)
	pdf.Ln(2)
}

const pdfRobotsDisallowMaxRows = 35
const pdfRobotsSitemapMaxRows = 25

// robotsTxtPDFWorthy is true only when apex robots.txt was retrieved and there is at least one Disallow path or Sitemap to show.
func robotsTxtPDFWorthy(r model.RobotsTxtReport) bool {
	if !r.FetchedOK {
		return false
	}
	return len(r.DisallowPaths) > 0 || len(r.Sitemaps) > 0
}

func drawRobotsSection(pdf *fpdf.Fpdf, full model.FullReport) {
	r := full.RobotsTxt
	if !robotsTxtPDFWorthy(r) {
		return
	}

	section(pdf, "robots.txt")
	pdf.SetFont(reportFontFamily, "", 9)
	pdf.MultiCell(0, 5, "Disallow paths apply to the wildcard user-agent group (User-agent: *) on the apex host.", "", "L", false)
	pdf.Ln(1)

	if r.URL != "" {
		pdf.SetFont(reportFontFamily, "", 8)
		pdf.SetTextColor(71, 85, 105)
		pdf.MultiCell(0, 4, "Source: "+fitText(pdf, r.URL, 184), "", "L", false)
		pdf.SetTextColor(17, 24, 39)
		pdf.Ln(1)
	}

	paths := r.DisallowPaths
	if len(paths) > 0 {
		pdf.SetFont(reportFontFamily, "B", 9)
		pdf.SetFillColor(30, 41, 59)
		pdf.SetTextColor(255, 255, 255)
		pdf.CellFormat(186, 7, "Disallow path", "1", 1, "L", true, 0, "")
		pdf.SetTextColor(17, 24, 39)
		pdf.SetFont(reportFontFamily, "", 8)
		show := paths
		trunc := false
		if len(show) > pdfRobotsDisallowMaxRows {
			show = show[:pdfRobotsDisallowMaxRows]
			trunc = true
		}
		for _, pth := range show {
			pdf.CellFormat(186, 6, fitText(pdf, pth, 184), "1", 1, "L", false, 0, "")
		}
		if trunc {
			pdf.SetFont(reportFontFamily, "I", 8)
			pdf.SetTextColor(100, 116, 139)
			pdf.MultiCell(0, 4, pdfText(fmt.Sprintf("Showing %d of %d paths.", pdfRobotsDisallowMaxRows, len(paths))), "", "L", false)
			pdf.SetTextColor(17, 24, 39)
		}
	}

	if len(r.Sitemaps) > 0 {
		pdf.Ln(1)
		pdf.SetFont(reportFontFamily, "B", 9)
		pdf.SetFillColor(30, 41, 59)
		pdf.SetTextColor(255, 255, 255)
		pdf.CellFormat(186, 7, "Sitemap URL", "1", 1, "L", true, 0, "")
		pdf.SetTextColor(17, 24, 39)
		pdf.SetFont(reportFontFamily, "", 8)
		sm := r.Sitemaps
		truncSM := false
		if len(sm) > pdfRobotsSitemapMaxRows {
			sm = sm[:pdfRobotsSitemapMaxRows]
			truncSM = true
		}
		for _, u := range sm {
			if u == "" {
				continue
			}
			pdf.CellFormat(186, 6, fitText(pdf, u, 184), "1", 1, "L", false, 0, "")
		}
		if truncSM {
			pdf.SetFont(reportFontFamily, "I", 8)
			pdf.SetTextColor(100, 116, 139)
			pdf.MultiCell(0, 4, pdfText(fmt.Sprintf("Showing %d of %d sitemaps.", pdfRobotsSitemapMaxRows, len(r.Sitemaps))), "", "L", false)
			pdf.SetTextColor(17, 24, 39)
		}
	}

	pdf.Ln(2)
}

const pdfCloudEnumMaxRows = 35

func drawCloudEnumSection(pdf *fpdf.Fpdf, full model.FullReport) {
	c := full.CloudEnum
	if len(c.Findings) == 0 {
		return
	}

	section(pdf, "Cloud enumeration")
	pdf.SetFont(reportFontFamily, "", 8)
	pdf.SetTextColor(71, 85, 105)
	if len(c.Keywords) > 0 {
		pdf.MultiCell(0, 4, pdfText(fmt.Sprintf("Keywords: %s (%d name candidates)",
			strings.Join(c.Keywords, ", "), c.NameCandidateCount)), "", "L", false)
	} else {
		pdf.MultiCell(0, 4, pdfText(fmt.Sprintf("Name candidates: %d", c.NameCandidateCount)), "", "L", false)
	}
	pdf.SetTextColor(17, 24, 39)
	pdf.Ln(1)

	wP, wC, wA, wT := 26.0, 44.0, 22.0, 94.0
	pdf.SetFont(reportFontFamily, "B", 9)
	pdf.SetFillColor(30, 41, 59)
	pdf.SetTextColor(255, 255, 255)
	pdf.CellFormat(wP, 7, "Cloud", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wC, 7, "Resource", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wA, 7, "Access", "1", 0, "C", true, 0, "")
	pdf.CellFormat(wT, 7, "Target", "1", 1, "L", true, 0, "")
	pdf.SetTextColor(17, 24, 39)
	pdf.SetFont(reportFontFamily, "", 8)

	rows := c.Findings
	trunc := false
	if len(rows) > pdfCloudEnumMaxRows {
		rows = rows[:pdfCloudEnumMaxRows]
		trunc = true
	}
	for _, f := range rows {
		pdf.CellFormat(wP, 6, fitText(pdf, pdfText(f.Provider), wP-2), "1", 0, "L", false, 0, "")
		pdf.CellFormat(wC, 6, fitText(pdf, pdfText(f.Category), wC-2), "1", 0, "L", false, 0, "")
		pdf.CellFormat(wA, 6, fitText(pdf, pdfText(f.Access), wA-2), "1", 0, "C", false, 0, "")
		pdf.CellFormat(wT, 6, fitText(pdf, pdfText(f.Target), wT-2), "1", 1, "L", false, 0, "")
	}
	if trunc {
		pdf.Ln(0.5)
		pdf.SetFont(reportFontFamily, "I", 8)
		pdf.SetTextColor(100, 116, 139)
		pdf.MultiCell(0, 4, pdfText(fmt.Sprintf("Showing %d of %d findings.", pdfCloudEnumMaxRows, len(c.Findings))), "", "L", false)
		pdf.SetTextColor(17, 24, 39)
	}
	pdf.Ln(2)
}

func drawAssetsSection(pdf *fpdf.Fpdf, full model.FullReport) {
	section(pdf, "About Assets")
	pdf.SetFont(reportFontFamily, "", 9)
	pdf.MultiCell(0, 5, "Environment is inferred from hostnames. Type is Website vs API from Content-Type, URL patterns, and technology hints.", "", "L", false)
	pdf.Ln(1)

	drawTechnologyBadges(pdf, topTechnologies(full, 10))
	pdf.Ln(2)

	allRows := deriveAssetRows(full)
	rows := allRows
	truncated := false
	if len(rows) > 25 {
		rows = rows[:25]
		truncated = true
	}

	// Portrait table: narrow Website column keeps the sheet upright (no landscape page).
	pdf.AddPage()
	pdf.SetMargins(pdfMargin, pdfMargin, pdfMargin)
	pdf.SetFont(reportFontFamily, "B", 11)
	pdf.Cell(0, 7, "Asset inventory")
	pdf.Ln(8)

	// Total width ~174mm (within A4 portrait content area with 12mm margins).
	w := []float64{42, 26, 76, 16, 14}
	headers := []string{"Asset", "Environment", "Website (URL)", "Status", "Type"}

	pdf.SetFont(reportFontFamily, "B", 9)
	pdf.SetFillColor(30, 41, 59)
	pdf.SetTextColor(255, 255, 255)
	for i, h := range headers {
		pdf.CellFormat(w[i], 7, h, "1", 0, "L", true, 0, "")
	}
	pdf.Ln(-1)
	pdf.SetFont(reportFontFamily, "", 8)
	pdf.SetTextColor(17, 24, 39)
	for _, r := range rows {
		vals := []string{
			fitText(pdf, r.Asset, w[0]-2),
			pdfText(r.Environment),
			fitText(pdf, r.Website, w[2]-2),
			fmt.Sprintf("%d", r.StatusCode),
			r.Type,
		}
		for i, v := range vals {
			pdf.CellFormat(w[i], 6, v, "1", 0, "L", false, 0, "")
		}
		pdf.Ln(-1)
	}
	if truncated {
		pdf.Ln(1)
		pdf.SetFont(reportFontFamily, "I", 8)
		pdf.SetTextColor(100, 116, 139)
		pdf.MultiCell(0, 4, pdfText(fmt.Sprintf("Showing 25 of %d assets (sorted by hostname).", len(allRows))), "", "L", false)
		pdf.SetTextColor(17, 24, 39)
	}
	pdf.AddPage()
	pdf.SetMargins(pdfMargin, pdfMargin, pdfMargin)
}

// topTechnologies returns up to n distinct technology names by frequency across live HTTP probes (ties broken by name).
func topTechnologies(full model.FullReport, n int) []string {
	counts := map[string]int{}
	for _, p := range full.Passive.HTTPProbes {
		for _, t := range p.Technologies {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			counts[t]++
		}
	}
	type pair struct {
		name string
		c    int
	}
	list := make([]pair, 0, len(counts))
	for name, c := range counts {
		list = append(list, pair{name: name, c: c})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].c != list[j].c {
			return list[i].c > list[j].c
		}
		return strings.ToLower(list[i].name) < strings.ToLower(list[j].name)
	})
	if n > 0 && len(list) > n {
		list = list[:n]
	}
	out := make([]string, len(list))
	for i := range list {
		out[i] = list[i].name
	}
	return out
}

func drawTechnologyBadges(pdf *fpdf.Fpdf, labels []string) {
	const (
		badgePadX = 3.0
		badgePadY = 1.8
		innerH    = 4.5
		rowGap    = 3.0
		badgeGap  = 3.5
		radius    = 2.0
		maxInnerW = 72.0
	)
	pageW, _ := pdf.GetPageSize()
	maxX := pageW - pdfMargin

	if len(labels) == 0 {
		pdf.SetFont(reportFontFamily, "I", 8)
		pdf.SetTextColor(100, 116, 139)
		pdf.MultiCell(0, 5, "No technology fingerprints detected.", "", "L", false)
		pdf.SetTextColor(17, 24, 39)
		return
	}

	pdf.SetFont(reportFontFamily, "B", 8)
	pdf.SetTextColor(71, 85, 105)
	pdf.CellFormat(0, 5, "Top technologies", "", 1, "L", false, 0, "")
	pdf.Ln(2)

	pdf.SetFont(reportFontFamily, "", 8)
	x := pdfMargin
	y := pdf.GetY()
	badgeH := innerH + 2*badgePadY

	for _, raw := range labels {
		txt := fitText(pdf, raw, maxInnerW)
		tw := pdf.GetStringWidth(txt) + 2*badgePadX
		if x > pdfMargin && x+tw > maxX {
			x = pdfMargin
			y += badgeH + rowGap
		}
		pdf.SetFillColor(248, 250, 252)
		pdf.SetDrawColor(203, 213, 225)
		pdf.SetTextColor(51, 65, 85)
		pdf.RoundedRect(x, y, tw, badgeH, radius, "1234", "FD")
		pdf.SetXY(x+badgePadX, y+badgePadY)
		pdf.CellFormat(tw-2*badgePadX, innerH, txt, "", 0, "L", false, 0, "")
		x += tw + badgeGap
	}
	pdf.SetTextColor(17, 24, 39)
	pdf.SetXY(pdfMargin, y+badgeH+rowGap)
}

func drawVendorsSection(pdf *fpdf.Fpdf, full model.FullReport) {
	section(pdf, "Vendors (external hostnames)")
	pdf.SetFont(reportFontFamily, "", 9)
	pdf.MultiCell(0, 5, "Full hostname as observed in network traffic. Type: API vs Non-API (from Content-Type and URL heuristics).", "", "L", false)
	pdf.Ln(1)

	vrows := deriveVendorRows(full)
	pdf.SetFont(reportFontFamily, "B", 9)
	pdf.SetFillColor(30, 41, 59)
	pdf.SetTextColor(255, 255, 255)
	pdf.CellFormat(140, 7, "External hostname", "1", 0, "L", true, 0, "")
	pdf.CellFormat(46, 7, "Type", "1", 1, "C", true, 0, "")
	pdf.SetTextColor(17, 24, 39)
	pdf.SetFont(reportFontFamily, "", 9)
	if len(vrows) == 0 {
		pdf.CellFormat(186, 6, "No external hostnames captured.", "1", 1, "L", false, 0, "")
		pdf.Ln(2)
		return
	}
	for _, vr := range vrows {
		pdf.CellFormat(140, 6, fitText(pdf, vr.Hostname, 138), "1", 0, "L", false, 0, "")
		pdf.CellFormat(46, 6, pdfText(vr.Kind), "1", 1, "C", false, 0, "")
	}
	pdf.Ln(2)
}

func drawWordPressSection(pdf *fpdf.Fpdf, full model.FullReport) {
	section(pdf, "CMS - WordPress")
	pdf.SetFont(reportFontFamily, "B", 9)
	pdf.SetFillColor(30, 41, 59)
	pdf.SetTextColor(255, 255, 255)
	pdf.CellFormat(55, 7, "WordPress asset", "1", 0, "L", true, 0, "")
	pdf.CellFormat(85, 7, "Plugins / themes", "1", 0, "L", true, 0, "")
	pdf.CellFormat(46, 7, "Users", "1", 1, "L", true, 0, "")
	pdf.SetTextColor(17, 24, 39)
	pdf.SetFont(reportFontFamily, "", 9)
	for _, wp := range full.CMS.WordPress {
		if !wp.Detected {
			continue
		}
		pt := strings.Join(wp.Plugins, ", ")
		if len(wp.Themes) > 0 {
			if pt != "" {
				pt += " | "
			}
			pt += "themes: " + strings.Join(wp.Themes, ", ")
		}
		if pt == "" {
			pt = "-"
		}
		var users []string
		for _, u := range wp.Users {
			if u.Slug != "" {
				users = append(users, u.Slug)
			} else if u.Name != "" {
				users = append(users, u.Name)
			}
		}
		us := strings.Join(users, ", ")
		if us == "" {
			us = "-"
		}
		pdf.CellFormat(55, 6, fitText(pdf, wp.BaseURL, 53), "1", 0, "L", false, 0, "")
		pdf.CellFormat(85, 6, fitText(pdf, pt, 83), "1", 0, "L", false, 0, "")
		pdf.CellFormat(46, 6, fitText(pdf, us, 44), "1", 1, "L", false, 0, "")
	}
	pdf.Ln(2)
}

type assetRow struct {
	Asset, Environment, Website string
	StatusCode                  int
	Type                        string
}

func deriveAssetRows(full model.FullReport) []assetRow {
	primary := strings.ToLower(strings.TrimSpace(full.Metadata.Domain))
	var out []assetRow
	for _, p := range full.Passive.HTTPProbes {
		host := strings.TrimSpace(p.Input)
		if host == "" {
			host = modules.HostFromURL(firstNonEmptyStr(p.FinalURL, p.URL))
		}
		web := firstNonEmptyStr(p.FinalURL, p.URL)
		if web == "" {
			web = "https://" + host
		}
		out = append(out, assetRow{
			Asset:       host,
			Environment: classifyEnvironment(host, primary),
			Website:     web,
			StatusCode:  p.StatusCode,
			Type:        classifyAssetType(p.ContentType, web, p.Technologies),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Asset < out[j].Asset })
	return out
}

type vendorRow struct {
	Hostname, Kind, ExampleURL string
}

func deriveVendorRows(full model.FullReport) []vendorRow {
	type agg struct {
		ct       string
		example  string
		priority int
	}
	m := map[string]*agg{}
	add := func(rawURL string, ct string, pr int) {
		h := hostnameFromURL(rawURL)
		if h == "" {
			return
		}
		if sameSiteVendorSkip(full.Metadata.Domain, h) {
			return
		}
		a, ok := m[h]
		if !ok {
			m[h] = &agg{ct: ct, example: rawURL, priority: pr}
			return
		}
		if pr > a.priority {
			a.ct, a.example, a.priority = ct, rawURL, pr
		}
	}
	for _, c := range full.PageCrawls {
		for _, u := range c.ThirdPartyURLs {
			add(u, "", 1)
		}
		for _, tp := range c.ThirdPartyHTTP {
			ct := ""
			if tp.ResponseHeaders != nil {
				for k, v := range tp.ResponseHeaders {
					if strings.EqualFold(k, "Content-Type") {
						ct = v
						break
					}
				}
			}
			add(tp.URL, ct, 2)
		}
	}
	hosts := make([]string, 0, len(m))
	for h := range m {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var rows []vendorRow
	for _, h := range hosts {
		a := m[h]
		kind := classifyVendorType(a.ct, a.example)
		rows = append(rows, vendorRow{Hostname: h, Kind: kind, ExampleURL: a.example})
	}
	return rows
}
