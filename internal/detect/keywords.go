package detect

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CategoryKeyword is the category of a keyword or phrase hit: content the
// user asked to find by name ("Project Falcon", a customer's name, a
// specific account number) rather than PII matched by pattern. Not a
// detector, so it is absent from Categories(); keyword matches are added
// alongside detector matches by the scanner. The match is never masked:
// the user typed it themselves, and hiding it would hide which keyword
// hit.
const CategoryKeyword = "Keyword"

// CategoryNone is the one category name NormalizeCategories accepts that
// names no detector: a scan restricted to it runs no PII detection at all
// (a keyword-only search).
const CategoryNone = "none"

// Keywords is a compiled set of keywords and phrases to find in text.
//
// Matching is case-insensitive and whole-word: "acme" finds "ACME" and
// "Acme," but not "acmed". A phrase's words may be separated by any run of
// whitespace in the text, including a line break, so a phrase wrapped
// across two lines of an email still matches. A '*' inside a word stands
// for any run of letters or digits ("confiden*" finds confidential and
// confidence). A term that starts or ends with punctuation ("#falcon",
// "@acme") needs no word boundary on that side.
type Keywords struct {
	terms []keywordTerm
}

type keywordTerm struct {
	text string
	re   *regexp.Regexp
}

// CompileKeywords builds a matcher from the user's terms. Blank terms are
// dropped, whitespace inside a term is collapsed, and duplicates (ignoring
// case) collapse to the first spelling. A term with no letter or digit at
// all ("*", "--") is an error: it would match everywhere or nowhere
// usefully. Nil is returned when no term survives, and a nil *Keywords
// finds nothing.
func CompileKeywords(terms []string) (*Keywords, error) {
	var k Keywords
	seen := map[string]bool{}
	for _, t := range terms {
		t = strings.Join(strings.Fields(t), " ")
		if t == "" {
			continue
		}
		key := strings.ToLower(t)
		if seen[key] {
			continue
		}
		seen[key] = true
		if !strings.ContainsFunc(t, isWordRune) {
			return nil, fmt.Errorf("keyword %q must contain at least one letter or digit", t)
		}
		re, err := regexp.Compile(keywordPattern(t))
		if err != nil {
			return nil, fmt.Errorf("keyword %q: %w", t, err)
		}
		k.terms = append(k.terms, keywordTerm{text: t, re: re})
	}
	if len(k.terms) == 0 {
		return nil, nil
	}
	return &k, nil
}

// Terms returns the normalized terms, in input order.
func (k *Keywords) Terms() []string {
	if k == nil {
		return nil
	}
	out := make([]string, len(k.terms))
	for i, t := range k.terms {
		out[i] = t.text
	}
	return out
}

// keywordPattern renders a term as a case-insensitive regexp: literal
// words joined by \s+, with '*' inside a word matching letters and digits.
// Word boundaries are checked separately (see wordBounded) — RE2 has no
// lookaround, and \b is ASCII-only.
func keywordPattern(term string) string {
	var b strings.Builder
	b.WriteString("(?i)")
	for i, word := range strings.Fields(term) {
		if i > 0 {
			b.WriteString(`\s+`)
		}
		for j, part := range strings.Split(word, "*") {
			if j > 0 {
				b.WriteString(`[\p{L}\p{N}]*`)
			}
			b.WriteString(regexp.QuoteMeta(part))
		}
	}
	return b.String()
}

// Find returns every whole-word occurrence of every term in text, sorted
// by position. Occurrences of one term never overlap each other; two
// terms may hit the same span.
func (k *Keywords) Find(text string) []Match {
	if k == nil {
		return nil
	}
	var out []Match
	for _, t := range k.terms {
		for pos := 0; pos < len(text); {
			loc := t.re.FindStringIndex(text[pos:])
			if loc == nil {
				break
			}
			start, end := pos+loc[0], pos+loc[1]
			if wordBounded(text, start, end) {
				// The value is the text as found, case and all, but with
				// a wrapped phrase's line break and runs of spaces
				// collapsed so reports show "Project Falcon", not
				// "Project\nFalcon". Start/End still bound the raw span.
				out = append(out, Match{
					Category:   CategoryKeyword,
					Value:      strings.Join(strings.Fields(text[start:end]), " "),
					Start:      start,
					End:        end,
					Confidence: High,
				})
				pos = end
				continue
			}
			// Mid-word hit: resume one rune on, not after the match — a
			// rejected "a a" at offset 1 of "xa a a" overlaps the real
			// one at offset 3.
			_, size := utf8.DecodeRuneInString(text[start:])
			pos = start + size
		}
	}
	SortMatches(out)
	return out
}

// wordBounded reports whether the span is not glued to surrounding word
// characters: a match that begins with a letter or digit must not follow
// one, and a match that ends with one must not precede one. Unicode-aware,
// unlike regexp's ASCII \b, so "café" matches as a whole word.
func wordBounded(text string, start, end int) bool {
	if first, _ := utf8.DecodeRuneInString(text[start:end]); isWordRune(first) && start > 0 {
		if prev, _ := utf8.DecodeLastRuneInString(text[:start]); isWordRune(prev) {
			return false
		}
	}
	if last, _ := utf8.DecodeLastRuneInString(text[start:end]); isWordRune(last) && end < len(text) {
		if next, _ := utf8.DecodeRuneInString(text[end:]); isWordRune(next) {
			return false
		}
	}
	return true
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}
