package cloudenum

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"

	"domainscan/internal/model"
)

// Azure data-plane host suffixes (see cloud_enum azure_checks: blob, file, queue, table, scm, vault).
var azureDataPlaneSuffixes = []struct {
	suffix   string
	category string
}{
	{".blob.core.windows.net", "Blob storage account"},
	{".file.core.windows.net", "File storage account"},
	{".queue.core.windows.net", "Queue storage account"},
	{".table.core.windows.net", "Table storage account"},
	{".scm.azurewebsites.net", "App Service SCM host"},
	{".vault.azure.net", "Key Vault host"},
}

// azurePublicCloudRegions is a short subset of cloud_enum's azure_regions (full list is large).
var azurePublicCloudRegions = []string{
	"eastus", "eastus2", "westus2", "westeurope", "northeurope", "centralus",
}

// gcfRegions is a short subset of cloud_enum's gcp_regions for {region}-{name}.cloudfunctions.net probes.
var gcfRegions = []string{"us-central1", "us-east1", "europe-west1"}

// checkAzureDataPlanes mirrors cloud_enum storage/file/queue/table/mgmt/vault HTTP checks (DNS first, alphanumeric names only).
func checkAzureDataPlanes(ctx context.Context, client *http.Client, r *net.Resolver, name string) []model.CloudFinding {
	if !azureStorageName.MatchString(name) {
		return nil
	}
	var all []model.CloudFinding
	for _, p := range azureDataPlaneSuffixes {
		host := name + p.suffix
		all = append(all, azureDataPlaneHTTP(ctx, client, r, host, p.category)...)
	}
	return all
}

// azureDataPlaneHTTP resolves host then GETs https://host/ with the same heuristics as cloud_enum print_account_response.
func azureDataPlaneHTTP(ctx context.Context, client *http.Client, r *net.Resolver, host, category string) []model.CloudFinding {
	if !HostResolves(ctx, r, host) {
		return nil
	}
	u := "https://" + host + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Domainscan/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return []model.CloudFinding{{
			Provider: "azure",
			Category: category,
			Target:   host,
			Access:   "dns",
			Detail:   "resolves; HTTP error",
		}}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	bs := strings.ToLower(string(body))
	reason := strings.ToLower(resp.Status)

	switch {
	case resp.StatusCode == 404 || strings.Contains(bs, "the requested uri does not represent"):
		return nil
	case strings.Contains(reason, "server failed to authenticate the request") || strings.Contains(bs, "server failed to authenticate"):
		return []model.CloudFinding{{
			Provider: "azure", Category: category, Target: u, Access: "protected", Detail: "auth required",
		}}
	case strings.Contains(bs, "the specified account is disabled"):
		return []model.CloudFinding{{
			Provider: "azure", Category: category, Target: u, Access: "disabled", Detail: "disabled",
		}}
	case strings.Contains(bs, "value for one of the query") || strings.Contains(bs, "the account being accessed"):
		return []model.CloudFinding{{
			Provider: "azure", Category: category, Target: u, Access: "reachable", Detail: resp.Status,
		}}
	default:
		if resp.StatusCode != 404 {
			return []model.CloudFinding{{
				Provider: "azure", Category: category, Target: u, Access: "reachable", Detail: resp.Status,
			}}
		}
	}
	return nil
}

// checkAzureVMsDNS mirrors cloud_enum check_azure_vms (DNS only): {name}.{region}.cloudapp.azure.com
func checkAzureVMsDNS(ctx context.Context, r *net.Resolver, name string) []model.CloudFinding {
	if !azureStorageName.MatchString(name) {
		return nil
	}
	var out []model.CloudFinding
	for _, reg := range azurePublicCloudRegions {
		host := name + "." + reg + ".cloudapp.azure.com"
		if HostResolves(ctx, r, host) {
			out = append(out, model.CloudFinding{
				Provider: "azure",
				Category: "VM cloudapp hostname",
				Target:   host,
				Access:   "dns",
				Detail:   "resolves",
			})
		}
	}
	return out
}

// checkFirebaseApp mirrors cloud_enum check_fbapp: https://{name}.firebaseapp.com (no dot in name).
func checkFirebaseApp(ctx context.Context, client *http.Client, name string) *model.CloudFinding {
	if strings.Contains(name, ".") {
		return nil
	}
	u := "https://" + name + ".firebaseapp.com/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Domainscan/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode == 200 {
		return &model.CloudFinding{
			Provider: "gcp",
			Category: "Firebase Hosting (firebaseapp.com)",
			Target:   u,
			Access:   "public",
			Detail:   "HTTP 200",
		}
	}
	return nil
}

// checkGCPCloudFunctions mirrors cloud_enum phase-1 print_functions_response1: 302 on http://{region}-{name}.cloudfunctions.net/
func checkGCPCloudFunctions(ctx context.Context, client *http.Client, name string) []model.CloudFinding {
	if strings.Contains(name, ".") {
		return nil
	}
	var out []model.CloudFinding
	for _, reg := range gcfRegions {
		host := reg + "-" + name + ".cloudfunctions.net"
		u := "http://" + host + "/"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Domainscan/1.0")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		if resp.StatusCode == 302 {
			out = append(out, model.CloudFinding{
				Provider: "gcp",
				Category: "Cloud Functions (region endpoint)",
				Target:   u,
				Access:   "reachable",
				Detail:   "HTTP 302 (functions may exist)",
			})
		}
	}
	return out
}
