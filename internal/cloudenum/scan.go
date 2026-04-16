package cloudenum

import (
	"context"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"

	"domainscan/internal/model"
)

var azureStorageName = regexp.MustCompile(`^[a-zA-Z0-9]+$`)

// Scan runs bounded HTTP/DNS checks similar in spirit to cloud_enum (AWS S3, GCS, Firebase, App Engine, Azure/AWS DNS hints).
func Scan(ctx context.Context, client *http.Client, domain string, maxNames int) model.CloudEnumReport {
	if client == nil {
		client = http.DefaultClient
	}
	if maxNames <= 0 {
		maxNames = 400
	}
	rep := model.CloudEnumReport{
		Notes: "Non-exhaustive signal (aligned with initstring/cloud_enum enum_tools where practical): S3, GCS, Firebase RTDB/Hosting, appspot, Cloud Functions 302 probe, Azure blob/file/queue/table/SCM/vault HTTP, App Service/SQL/VM DNS, awsapps DNS. Omits Azure container brute and full region lists.",
	}
	bases := KeywordsFromDomain(domain)
	if len(bases) == 0 {
		return rep
	}
	rep.Keywords = bases
	names := BuildCandidateNames(bases, MutationList(), maxNames)
	rep.NameCandidateCount = len(names)
	if len(names) == 0 {
		return rep
	}

	c2 := *client
	c2.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	noRedir := &c2

	r := Resolver()
	var mu sync.Mutex
	findings := make(map[string]model.CloudFinding)

	add := func(f model.CloudFinding) {
		f.Target = strings.TrimSpace(f.Target)
		if f.Target == "" {
			return
		}
		key := f.Provider + "|" + f.Category + "|" + f.Target
		mu.Lock()
		findings[key] = f
		mu.Unlock()
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
namesLoop:
	for _, name := range names {
		if ctx.Err() != nil {
			break namesLoop
		}
		name := name
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			for _, f := range checkAWS(ctx, client, r, name) {
				add(f)
			}
			for _, f := range checkGCP(ctx, client, noRedir, name) {
				add(f)
			}
			for _, f := range checkAzureDNS(ctx, r, name) {
				add(f)
			}
			for _, f := range checkAzureDataPlanes(ctx, client, r, name) {
				add(f)
			}
			for _, f := range checkAzureVMsDNS(ctx, r, name) {
				add(f)
			}
		}()
	}
	wg.Wait()

	out := make([]model.CloudFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Target < out[j].Target
	})
	rep.Findings = out
	return rep
}

func checkAWS(ctx context.Context, client *http.Client, r *net.Resolver, name string) []model.CloudFinding {
	var out []model.CloudFinding
	u := "https://" + name + ".s3.amazonaws.com/"
	if f := headSignal(ctx, client, u, "aws", "S3 bucket", map[int]string{
		200: "public",
		403: "protected",
	}); f != nil {
		out = append(out, *f)
	}
	if HostResolves(ctx, r, name+".awsapps.com") {
		out = append(out, model.CloudFinding{
			Provider: "aws",
			Category: "AWS Apps hostname",
			Target:   name + ".awsapps.com",
			Access:   "dns",
			Detail:   "resolves",
		})
	}
	return out
}

func checkGCP(ctx context.Context, client, noRedir *http.Client, name string) []model.CloudFinding {
	var out []model.CloudFinding
	u := "https://storage.googleapis.com/" + name
	if f := headSignal(ctx, client, u, "gcp", "Cloud Storage bucket", map[int]string{
		200: "public",
		403: "protected",
	}); f != nil {
		out = append(out, *f)
	}
	if !strings.Contains(name, ".") {
		fu := "https://" + name + ".firebaseio.com/.json"
		if f := firebaseSignal(ctx, noRedir, fu); f != nil {
			out = append(out, *f)
		}
		if f := checkFirebaseApp(ctx, noRedir, name); f != nil {
			out = append(out, *f)
		}
		au := "http://" + name + ".appspot.com/"
		if f := appspotSignal(ctx, client, au); f != nil {
			out = append(out, *f)
		}
		out = append(out, checkGCPCloudFunctions(ctx, noRedir, name)...)
	}
	return out
}

func checkAzureDNS(ctx context.Context, r *net.Resolver, name string) []model.CloudFinding {
	var out []model.CloudFinding
	if HostResolves(ctx, r, name+".azurewebsites.net") {
		out = append(out, model.CloudFinding{
			Provider: "azure",
			Category: "App Service hostname",
			Target:   name + ".azurewebsites.net",
			Access:   "dns",
			Detail:   "resolves",
		})
	}
	if HostResolves(ctx, r, name+".database.windows.net") {
		out = append(out, model.CloudFinding{
			Provider: "azure",
			Category: "SQL hostname",
			Target:   name + ".database.windows.net",
			Access:   "dns",
			Detail:   "resolves",
		})
	}
	return out
}

func headSignal(ctx context.Context, client *http.Client, rawURL, provider, category string, codeToAccess map[int]string) *model.CloudFinding {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Domainscan/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
	acc, ok := codeToAccess[resp.StatusCode]
	if !ok {
		return nil
	}
	return &model.CloudFinding{
		Provider: provider,
		Category: category,
		Target:   rawURL,
		Access:   acc,
		Detail:   "HTTP " + resp.Status,
	}
}

func firebaseSignal(ctx context.Context, client *http.Client, rawURL string) *model.CloudFinding {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Domainscan/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	switch resp.StatusCode {
	case 200:
		return &model.CloudFinding{Provider: "gcp", Category: "Firebase Realtime DB", Target: rawURL, Access: "public", Detail: "HTTP 200"}
	case 401:
		return &model.CloudFinding{Provider: "gcp", Category: "Firebase Realtime DB", Target: rawURL, Access: "protected", Detail: "HTTP 401"}
	case 402:
		return &model.CloudFinding{Provider: "gcp", Category: "Firebase Realtime DB", Target: rawURL, Access: "disabled", Detail: "HTTP 402"}
	case 423:
		return &model.CloudFinding{Provider: "gcp", Category: "Firebase Realtime DB", Target: rawURL, Access: "disabled", Detail: "HTTP 423"}
	default:
		return nil
	}
}

func appspotSignal(ctx context.Context, client *http.Client, rawURL string) *model.CloudFinding {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Domainscan/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	bs := string(body)
	switch {
	case resp.StatusCode == 404:
		return nil
	case resp.StatusCode >= 500:
		return &model.CloudFinding{Provider: "gcp", Category: "App Engine (appspot)", Target: rawURL, Access: "reachable", Detail: "HTTP " + resp.Status}
	case resp.StatusCode == 200:
		if strings.Contains(strings.ToLower(bs), "accounts.google.com") {
			return &model.CloudFinding{Provider: "gcp", Category: "App Engine (appspot)", Target: rawURL, Access: "protected", Detail: "login flow"}
		}
		return &model.CloudFinding{Provider: "gcp", Category: "App Engine (appspot)", Target: rawURL, Access: "public", Detail: "HTTP 200"}
	case resp.StatusCode == 302 || resp.StatusCode == 301:
		loc := resp.Header.Get("Location")
		if strings.Contains(strings.ToLower(loc), "accounts.google.com") {
			return &model.CloudFinding{Provider: "gcp", Category: "App Engine (appspot)", Target: rawURL, Access: "protected", Detail: "redirects to login"}
		}
		return &model.CloudFinding{Provider: "gcp", Category: "App Engine (appspot)", Target: rawURL, Access: "reachable", Detail: "HTTP " + resp.Status}
	default:
		return nil
	}
}
