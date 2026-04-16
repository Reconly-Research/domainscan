package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Google DNS JSON API type codes (https://developers.google.com/speed/public-dns/docs/doh/json)
const (
	dnsTypeSOA    = 6
	dnsTypeSRV    = 33
	dnsTypeDS     = 43
	dnsTypeRRSIG  = 46
	dnsTypeDNSKEY = 48
)

type googleDNSAnswer struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

type googleDNSResponse struct {
	Status   int               `json:"Status"`
	TC       bool              `json:"TC"`
	RD       bool              `json:"RD"`
	RA       bool              `json:"RA"`
	AD       bool              `json:"AD"`
	CD       bool              `json:"CD"`
	Question []map[string]any  `json:"Question"`
	Answer   []googleDNSAnswer `json:"Answer"`
	Authority []googleDNSAnswer `json:"Authority"`
	Comment  string            `json:"Comment"`
}

// GoogleDNSResolve queries dns.google DNS-over-HTTPS JSON API.
func GoogleDNSResolve(ctx context.Context, client *http.Client, name string, dnsType int) (map[string]any, error) {
	if client == nil {
		client = http.DefaultClient
	}
	u := "https://dns.google/resolve?name=" + url.QueryEscape(name) + "&type=" + strconv.Itoa(dnsType)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh http %d", resp.StatusCode)
	}
	var msg googleDNSResponse
	if err := json.Unmarshal(body, &msg); err != nil {
		return nil, err
	}
	out := map[string]any{
		"status":     msg.Status,
		"ad":         msg.AD,
		"cd":         msg.CD,
		"comment":    msg.Comment,
		"answers":    summarizeAnswers(msg.Answer),
		"authority":  summarizeAnswers(msg.Authority),
		"raw_answer": msg.Answer,
	}
	return out, nil
}

func summarizeAnswers(ans []googleDNSAnswer) []string {
	var out []string
	for _, a := range ans {
		line := strings.TrimSpace(a.Data)
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}
