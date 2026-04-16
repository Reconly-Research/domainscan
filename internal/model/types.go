package model

import "time"

const Version = "0.2.0"

type Config struct {
	Domain  string
	OutRoot string
	Timeout time.Duration
	Verbose bool
	Quiet   bool
}

// TLSIntel is gathered from a live TLS handshake to the primary domain.
type TLSIntel struct {
	SubjectCommonName   string   `json:"subject_common_name,omitempty"`
	SubjectOrganization []string `json:"subject_organization,omitempty"`
	SubjectCountry      []string `json:"subject_country,omitempty"`
	IssuerCommonName    string   `json:"issuer_common_name,omitempty"`
	IssuerOrganization  []string `json:"issuer_organization,omitempty"`
	DNSNames            []string `json:"dns_names,omitempty"`
	NotBeforeUTC        string   `json:"not_before_utc,omitempty"`
	NotAfterUTC         string   `json:"not_after_utc,omitempty"`
	SignatureAlgorithm  string   `json:"signature_algorithm,omitempty"`
	Version             string   `json:"tls_version,omitempty"`
	CipherSuite         string   `json:"cipher_suite,omitempty"`
	NegotiatedProto     string   `json:"negotiated_protocol,omitempty"`
	VerifiedChains      int      `json:"verified_chains,omitempty"`
	Error               string   `json:"error,omitempty"`
}

type ScanMetadata struct {
	ToolVersion  string `json:"tool_version"`
	Domain       string `json:"domain"`
	ScannedAtUTC string `json:"scanned_at_utc"`
	Elapsed      string `json:"elapsed"`
	OutDir       string `json:"output_directory"`
}

// SubfinderFinding is one passive subdomain with source tags.
type SubfinderFinding struct {
	Host    string   `json:"host"`
	Sources []string `json:"sources,omitempty"`
}

// PassiveDiscovery holds subfinder + httpx output.
type PassiveDiscovery struct {
	Subdomains []SubfinderFinding `json:"subdomains"`
	HTTPProbes []HTTPProbe        `json:"http_probes"`
}

// HTTPProbe is a trimmed httpx result suitable for JSON.
type HTTPProbe struct {
	Input            string            `json:"input"`
	URL              string            `json:"url,omitempty"`
	FinalURL         string            `json:"final_url,omitempty"`
	StatusCode       int               `json:"status_code"`
	Title            string            `json:"title,omitempty"`
	ContentType      string            `json:"content_type,omitempty"`
	WebServer        string            `json:"webserver,omitempty"`
	HostIP           string            `json:"host_ip,omitempty"`
	ResolvedA        []string          `json:"resolved_a,omitempty"`
	ChainStatusCodes []int             `json:"chain_status_codes,omitempty"`
	Technologies     []string          `json:"technologies,omitempty"`
	ResponseHeaders  map[string]string `json:"response_headers,omitempty"`
	Error            string            `json:"error,omitempty"`
	BodySample       string            `json:"body_sample,omitempty"`
	WordPressHint    *WordPressHints   `json:"wordpress_hint,omitempty"`
}

type WordPressHints struct {
	Plugins []string `json:"plugins,omitempty"`
	Themes  []string `json:"themes,omitempty"`
}

// WordPressReport is deeper enumeration for one live URL.
type WordPressReport struct {
	BaseURL       string   `json:"base_url"`
	Detected      bool     `json:"detected"`
	Users         []WPUser `json:"users,omitempty"`
	Plugins       []string `json:"plugins,omitempty"`
	Themes        []string `json:"themes,omitempty"`
	EnumerateNote string   `json:"enumerate_note,omitempty"`
}

type WPUser struct {
	ID       int    `json:"id,omitempty"`
	Slug     string `json:"slug,omitempty"`
	Name     string `json:"name,omitempty"`
	URL      string `json:"url,omitempty"`
	Link     string `json:"link,omitempty"`
	RESTSelf string `json:"rest_self,omitempty"`
}

type CMSDiscovery struct {
	// StackFingerprints lists unique Wappalyzer-style technology names seen on any httpx probe.
	StackFingerprints []string          `json:"stack_fingerprints,omitempty"`
	WordPress         []WordPressReport `json:"wordpress,omitempty"`
}

type ThirdPartyHTTP struct {
	URL             string            `json:"url"`
	StatusCode      int               `json:"status_code"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	Error           string            `json:"error,omitempty"`
}

type PageCrawl struct {
	PageURL         string           `json:"page_url"`
	StatusCode      int              `json:"status_code"`
	NetworkURLCount int              `json:"network_url_count"`
	NetworkURLs     []string         `json:"network_urls,omitempty"`
	ThirdPartyURLs  []string         `json:"third_party_urls,omitempty"`
	ThirdPartyHTTP  []ThirdPartyHTTP `json:"third_party_http,omitempty"`
	Error           string           `json:"error,omitempty"`
}

// DNSReport mirrors modules.DNSBundle for JSON (avoids import cycles).
type DNSReport struct {
	A     []string `json:"a"`
	AAAA  []string `json:"aaaa"`
	MX    []any    `json:"mx"`
	NS    []string `json:"ns"`
	TXT   []string `json:"txt"`
	CNAME string   `json:"cname,omitempty"`
	SOA   string   `json:"soa,omitempty"`
	SRV   []string `json:"srv,omitempty"`
	PTR   []string `json:"ptr,omitempty"`
	Error string   `json:"error,omitempty"`
}

// RobotsTxtReport summarizes the apex host /robots.txt (User-agent: * Disallow rules).
type RobotsTxtReport struct {
	URL           string   `json:"url,omitempty"`
	StatusCode    int      `json:"status_code,omitempty"`
	FetchedOK     bool     `json:"fetched_ok"`
	Error         string   `json:"error,omitempty"`
	DisallowPaths []string `json:"disallow_paths,omitempty"`
	Sitemaps      []string `json:"sitemaps,omitempty"`
}

// CloudFinding is one positive signal from multi-cloud HTTP/DNS probing.
type CloudFinding struct {
	Provider string `json:"provider"`
	Category string `json:"category"`
	Target   string `json:"target"`
	Access   string `json:"access"`
	Detail   string `json:"detail,omitempty"`
}

// CloudEnumReport holds bounded AWS/Azure/GCP-style enumeration (similar goals to cloud_enum).
type CloudEnumReport struct {
	Keywords           []string       `json:"keywords,omitempty"`
	NameCandidateCount int            `json:"name_candidate_count"`
	Findings           []CloudFinding `json:"findings"`
	Notes              string         `json:"notes,omitempty"`
}

// HomepageScreenshot is a viewport PNG of the primary homepage for the PDF report.
type HomepageScreenshot struct {
	CapturedOK bool   `json:"captured_ok"`
	URL        string `json:"url,omitempty"`
	ImagePath  string `json:"image_path,omitempty"`
	Error      string `json:"error,omitempty"`
}

// FullReport is the top-level JSON written to report.json.
type FullReport struct {
	Metadata           ScanMetadata       `json:"metadata"`
	DNS                DNSReport          `json:"dns"`
	TLS                TLSIntel           `json:"tls"`
	RobotsTxt          RobotsTxtReport    `json:"robots_txt"`
	CloudEnum          CloudEnumReport    `json:"cloud_enum"`
	Passive            PassiveDiscovery   `json:"passive_discovery"`
	CMS                CMSDiscovery       `json:"cms"`
	PageCrawls         []PageCrawl        `json:"page_crawls"`
	HomepageScreenshot HomepageScreenshot `json:"homepage_screenshot"`
	// ThirdParty lists unique registrable domains (eTLD+1) seen in page_crawls third-party URLs.
	ThirdParty []string `json:"third_party"`
}

type ScanResult struct {
	BaseDir        string
	Metadata       ScanMetadata
	TLS            TLSIntel
	SubdomainCount int
	HTTPProbeCount int
	HTTP200Count   int
	WordPressHits  int
	PageCrawlCount int
	Elapsed        time.Duration
}
