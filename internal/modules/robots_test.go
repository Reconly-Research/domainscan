package modules

import (
	"reflect"
	"testing"
)

func TestParseRobotsTxt_starGroup(t *testing.T) {
	content := `# hello
User-agent: *
Disallow: /admin
Disallow: /tmp/

User-agent: Googlebot
Disallow: /secret

User-agent: *
User-agent: OtherBot
Disallow: /shared
`
	dis, sm := parseRobotsTxt(content)
	if len(sm) != 0 {
		t.Fatalf("sitemaps: %v", sm)
	}
	want := []string{"/admin", "/shared", "/tmp/"}
	if !reflect.DeepEqual(dis, want) {
		t.Fatalf("got %v want %v", dis, want)
	}
}

func TestParseRobotsTxt_sitemap(t *testing.T) {
	content := `User-agent: *
Disallow:

Sitemap: https://ex.com/s1.xml
Sitemap: https://ex.com/s2.xml
`
	dis, sm := parseRobotsTxt(content)
	if len(dis) != 0 {
		t.Fatalf("disallow: %v", dis)
	}
	if len(sm) != 2 || sm[0] != "https://ex.com/s1.xml" {
		t.Fatalf("sitemaps: %v", sm)
	}
}
