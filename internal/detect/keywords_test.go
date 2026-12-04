package detect

import (
	"strings"
	"testing"
)

func findValues(t *testing.T, terms []string, text string) []string {
	t.Helper()
	k, err := CompileKeywords(terms)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range k.Find(text) {
		if m.Category != CategoryKeyword || m.Confidence != High {
			t.Errorf("keyword match should be %s/high, got %s/%s", CategoryKeyword, m.Category, m.Confidence)
		}
		if raw := strings.Join(strings.Fields(text[m.Start:m.End]), " "); raw != m.Value {
			t.Errorf("offsets %d-%d give %q, value is %q", m.Start, m.End, raw, m.Value)
		}
		out = append(out, m.Value)
	}
	return out
}

// Case-insensitive and whole-word: "ACME" and "Acme," hit, "acmed" and
// "macme" do not.
func TestKeywordsWholeWordCaseInsensitive(t *testing.T) {
	got := findValues(t, []string{"acme"}, "ACME Corp, Acme, and acmed and macme and (acme)")
	if strings.Join(got, "|") != "ACME|Acme|acme" {
		t.Errorf("got %v", got)
	}
}

// A phrase matches across any whitespace, including a line break — mail
// bodies wrap phrases over two lines.
func TestKeywordsPhraseAcrossWhitespace(t *testing.T) {
	got := findValues(t, []string{"project falcon"}, "re: Project   Falcon budget\nthe project\nfalcon team\nprojectfalcon")
	if len(got) != 2 || got[0] != "Project Falcon" || got[1] != "project falcon" {
		t.Errorf("got %q", got)
	}
}

// A rejected mid-word hit must not hide an overlapping real one.
func TestKeywordsResumeAfterRejectedOverlap(t *testing.T) {
	got := findValues(t, []string{"a a"}, "xa a a")
	if len(got) != 1 || got[0] != "a a" {
		t.Errorf("got %q", got)
	}
}

// '*' inside a word matches any run of letters and digits.
func TestKeywordsWildcard(t *testing.T) {
	got := findValues(t, []string{"confiden*"}, "confidential, confidence, confide, CONFIDENTIALITY.")
	if strings.Join(got, "|") != "confidential|confidence|CONFIDENTIALITY" {
		t.Errorf("got %v", got)
	}
}

// Terms with leading/trailing punctuation need no boundary on that side;
// regex metacharacters in a term are literal; Unicode words are whole.
func TestKeywordsPunctuationAndUnicode(t *testing.T) {
	got := findValues(t, []string{"#falcon", "a.b", "café"}, "tag:#falcon #falcons a.b axb cafés café, Café")
	if strings.Join(got, "|") != "#falcon|a.b|café|Café" {
		t.Errorf("got %v", got)
	}
}

// Matches come back in position order even across terms, since the
// scanner's line locator walks them ascending.
func TestKeywordsSortedAcrossTerms(t *testing.T) {
	got := findValues(t, []string{"zebra", "apple"}, "zebra apple zebra")
	if strings.Join(got, "|") != "zebra|apple|zebra" {
		t.Errorf("got %v", got)
	}
}

func TestCompileKeywordsNormalizes(t *testing.T) {
	k, err := CompileKeywords([]string{"  Project   Falcon ", "", "project falcon", "merger"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(k.Terms(), "|"); got != "Project Falcon|merger" {
		t.Errorf("terms = %q", got)
	}
	if k, err := CompileKeywords([]string{"", "  "}); err != nil || k != nil {
		t.Errorf("blank terms should compile to nil, got %v, %v", k, err)
	}
	var nilK *Keywords
	if nilK.Find("anything") != nil || nilK.Terms() != nil {
		t.Error("nil Keywords must find nothing")
	}
	for _, bad := range []string{"*", "--", "* *"} {
		if _, err := CompileKeywords([]string{bad}); err == nil {
			t.Errorf("term %q should be rejected", bad)
		}
	}
}

// "none" selects no detector; it cannot be mixed with real categories.
func TestNormalizeCategoriesNone(t *testing.T) {
	got, err := NormalizeCategories([]string{"None"})
	if err != nil || !IsNoCategories(got) {
		t.Fatalf("none → %v, %v", got, err)
	}
	if _, err := NormalizeCategories([]string{"SSN", "none"}); err == nil {
		t.Error("none combined with SSN should be rejected")
	}
	if ms := ScanOnly("ssn 219-09-9999 ann@nvtsa.com", map[string]bool{CategoryNone: true}); len(ms) != 0 {
		t.Errorf("no detector should run under none, got %v", ms)
	}
	if IsNoCategories(nil) || IsNoCategories([]string{"SSN"}) {
		t.Error("IsNoCategories false positives")
	}
}
