package output

import (
	"encoding/json"
	"os"
	"path/filepath"

	"domainscan/internal/model"
)

type Paths struct {
	Report  string
	Summary string
	PDF     string
}

func Write(baseDir string, full model.FullReport) (Paths, error) {
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return Paths{}, err
	}
	reportPath := filepath.Join(baseDir, "report.json")
	summaryPath := filepath.Join(baseDir, "summary.json")

	if err := writeJSON(reportPath, full); err != nil {
		return Paths{}, err
	}
	sum := summaryFrom(full)
	if err := writeJSON(summaryPath, sum); err != nil {
		return Paths{}, err
	}
	return Paths{Report: reportPath, Summary: summaryPath}, nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

type summaryDoc struct {
	Metadata         model.ScanMetadata `json:"metadata"`
	SubdomainCount   int                `json:"subdomain_count"`
	HTTPProbeCount   int                `json:"http_probe_count"`
	HTTP200Count     int                `json:"http_200_count"`
	WordPressBundles int                `json:"wordpress_reports"`
	StackTechCount   int                `json:"stack_fingerprint_count"`
	PageCrawlCount   int                `json:"page_crawl_count"`
	ThirdPartyCount  int                `json:"third_party_domain_count"`
	ThirdParty       []string           `json:"third_party,omitempty"`
	RobotsFetched    bool               `json:"robots_txt_fetched"`
	RobotsDisallowN  int                `json:"robots_disallow_path_count"`
	CloudFindings    int                `json:"cloud_enum_finding_count"`
	TLS              struct {
		SubjectCN string `json:"subject_cn,omitempty"`
		IssuerCN  string `json:"issuer_cn,omitempty"`
		NotAfter  string `json:"not_after_utc,omitempty"`
		Error     string `json:"error,omitempty"`
	} `json:"tls"`
}

func summaryFrom(full model.FullReport) summaryDoc {
	var s summaryDoc
	s.Metadata = full.Metadata
	s.SubdomainCount = len(full.Passive.Subdomains)
	s.HTTPProbeCount = len(full.Passive.HTTPProbes)
	for _, p := range full.Passive.HTTPProbes {
		if p.StatusCode == 200 {
			s.HTTP200Count++
		}
	}
	s.WordPressBundles = len(full.CMS.WordPress)
	s.StackTechCount = len(full.CMS.StackFingerprints)
	s.PageCrawlCount = len(full.PageCrawls)
	s.ThirdParty = append([]string(nil), full.ThirdParty...)
	s.ThirdPartyCount = len(full.ThirdParty)
	s.RobotsFetched = full.RobotsTxt.FetchedOK
	s.RobotsDisallowN = len(full.RobotsTxt.DisallowPaths)
	s.CloudFindings = len(full.CloudEnum.Findings)
	s.TLS.SubjectCN = full.TLS.SubjectCommonName
	s.TLS.IssuerCN = full.TLS.IssuerCommonName
	s.TLS.NotAfter = full.TLS.NotAfterUTC
	s.TLS.Error = full.TLS.Error
	return s
}
