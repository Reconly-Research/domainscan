package cloudenum

import (
	"reflect"
	"strings"
	"testing"
)

func TestMutationList_embeddedFuzz(t *testing.T) {
	m := MutationList()
	if len(m) < 100 {
		t.Fatalf("mutation list too short: %d", len(m))
	}
	okYear := false
	for _, s := range m {
		if s == "2026" || s == "2027" {
			okYear = true
			break
		}
	}
	if !okYear {
		t.Fatal("expected 2026+ years in fuzz.txt")
	}
	if !strings.Contains(strings.Join(m, " "), "bedrock") {
		t.Fatal("expected modern cloud tokens in fuzz.txt")
	}
}

func TestKeywordsFromDomain(t *testing.T) {
	got := KeywordsFromDomain("mhealth.ai")
	want := []string{"mhealth"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestBuildCandidateNames_cap(t *testing.T) {
	bases := []string{"acme"}
	muts := []string{"a", "b", "c"}
	got := BuildCandidateNames(bases, muts, 5)
	if len(got) != 5 {
		t.Fatalf("len %d want5", len(got))
	}
	seen := map[string]bool{}
	for _, s := range got {
		seen[s] = true
	}
	if !seen["acme"] {
		t.Fatalf("missing base: %v", got)
	}
}
