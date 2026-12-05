/*
File Name:  Keyword_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// TestKeywords checks the keywords of a text.
func TestKeywords(t *testing.T) {
	tests := []struct {
		text     string
		keywords []string
	}{
		{"The test is a great Bitcoin.pdf", []string{"the", "test", "is", "a", "great", "bitcoin", "pdf"}},
		{"", nil},
		{" -._()[] ", nil},
		{"bitcoin", []string{"bitcoin"}},
		{"a a A", []string{"a", "a", "a"}},

		// upper and lower case
		{"BITCOIN Bitcoin bitcoin", []string{"bitcoin", "bitcoin", "bitcoin"}},
		{"Straße STRASSE", []string{"strasse", "strasse"}},
		{"ΟΔΟΣ οδος", []string{"οδοσ", "οδοσ"}},

		// The composed and the decomposed form of a letter are the same keyword, and the marks are removed.
		{"Pok\u00e9mon", []string{"pokemon"}},
		{"Poke\u0301mon", []string{"pokemon"}},
		{"\u00c5ngstr\u00f6m A\u030angstro\u0308m", []string{"angstrom", "angstrom"}},
		{"\u0439 \u0438\u0306", []string{"\u0438", "\u0438"}},
		{"\u304c", []string{"\u304b"}},
		{"\u0130stanbul", []string{"istanbul"}},

		// letters without a decomposition stay
		{"\u00f8 \u0142 \u0131", []string{"\u00f8", "\u0142", "\u0131"}},

		// compatibility forms
		{"\uff22\uff49\uff54\uff43\uff4f\uff49\uff4e", []string{"bitcoin"}},
		{"\ufb01le", []string{"file"}},
		{"x\u00b2 \u2460", []string{"x2", "1"}},
		{"\u00bd", []string{"1", "2"}},

		// numbers
		{"2026-12-05 v1.2", []string{"2026", "12", "05", "v1", "2"}},
		{"\u0663\u0664", []string{"\u0663\u0664"}},

		// every code point that is not a letter or a number ends a keyword
		{"snake_case-and.dots,comma;semi+plus(paren)[bracket]{brace}'quote'\"double\"/slash\\back|pipe", []string{"snake", "case", "and", "dots", "comma", "semi", "plus", "paren", "bracket", "brace", "quote", "double", "slash", "back", "pipe"}},
		{"tab\tnew\nline\u00a0space\u3000wide", []string{"tab", "new", "line", "space", "wide"}},
		{"smile\U0001F600face \u20acuro", []string{"smile", "face", "uro"}},

		// A code point that is ignored by default is removed: the soft hyphen, the zero width joiner, the Hangul filler.
		{"co\u00adop zero\u200dwidth a\u3164b", []string{"coop", "zerowidth", "ab"}},

		// a text without spaces is one keyword
		{"\u6bd4\u7279\u5e01", []string{"\u6bd4\u7279\u5e01"}},
		{"\u6bd4\u7279\u5e01.pdf", []string{"\u6bd4\u7279\u5e01", "pdf"}},

		// Hangul syllables are composed
		{"\ud55c\uae00 \u1112\u1161\u11ab\u1100\u1173\u11af", []string{"\ud55c\uae00", "\ud55c\uae00"}},

		// a byte that is not valid UTF-8 ends a keyword
		{"ab\xffcd", []string{"ab", "cd"}},
	}

	for _, test := range tests {
		if keywords := Keywords(test.text); !slices.Equal(keywords, test.keywords) {
			t.Errorf("keywords of %+q: got %+q, expected %+q", test.text, keywords, test.keywords)
		}
	}
}

// TestKeywordKey checks the key of a keyword: the blake3 hash of the keyword, UTF-8 encoded.
func TestKeywordKey(t *testing.T) {
	if key := hex.EncodeToString(KeywordKey("bitcoin")); key != "5a0e12b9e71a42e0c8972a40d9d6e9d184095b813c104ace90129b38acda919c" {
		t.Fatalf("key of the keyword bitcoin: %s", key)
	}
	if key := hex.EncodeToString(KeywordKey("pok\u00e9mon")); key != hex.EncodeToString(HashData([]byte{'p', 'o', 'k', 0xc3, 0xa9, 'm', 'o', 'n'})) {
		t.Fatalf("key of a keyword with a letter of 2 bytes: %s", key)
	}
}

// TestNFKCCasefold checks the mapping NFKC_Casefold of every code point against the Unicode data, and the Unicode version of the data in use.
// The hash is that of the mapping in the lines NFKC_CF of DerivedNormalizationProps.txt of Unicode 17.0.0, with a code point without a line mapped to itself:
// SHA-256 over the mapping of each code point from U+0000 to U+10FFFF without the surrogates, UTF-8 encoded and each followed by the byte 0xFF.
func TestNFKCCasefold(t *testing.T) {
	if unicode.Version != "17.0.0" || norm.Version != "17.0.0" || cases.UnicodeVersion != "17.0.0" {
		t.Fatalf("Unicode data of the versions %s (unicode), %s (norm), %s (cases), expected 17.0.0", unicode.Version, norm.Version, cases.UnicodeVersion)
	}

	fold := cases.Fold()
	hash := sha256.New()

	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}

		hash.Write([]byte(nfkcCasefoldRune(fold, r)))
		hash.Write([]byte{0xFF})
	}

	if sum := hex.EncodeToString(hash.Sum(nil)); sum != "93872936ce4b64bddf3a6ed5666cb1ea71f8ae812d6a6393f75cc0a0c09dd78b" {
		t.Fatalf("NFKC_Casefold mapping of all code points: hash %s", sum)
	}
}
