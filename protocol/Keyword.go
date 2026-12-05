/*
File Name:  Keyword.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The keywords of a text and the key of a keyword in DHT C (whitepaper § File Discovery).
The Unicode data is that of the unicode package of Go and of golang.org/x/text (unicode.Version, norm.Version, cases.UnicodeVersion).
*/

package protocol

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Keywords returns the keywords of the text, in the order of the text. A keyword that the text has more than once is returned each time.
// The text is mapped with the Unicode function NFKC_Casefold. The result is decomposed (NFD), every code point of general category M (mark) is removed, and the result is composed (NFC).
// Each maximal run of code points of general category L (letter) or N (number) is a keyword.
func Keywords(text string) (keywords []string) {
	// NFKC_Casefold maps each code point with the mapping NFKC_Casefold and composes the result (NFC).
	// The decomposition that follows gives the same result with and without that composition.
	fold := cases.Fold()

	var mapped strings.Builder
	for _, r := range text {
		mapped.WriteString(nfkcCasefoldRune(fold, r))
	}

	text = norm.NFC.String(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.M, r) {
			return -1
		}
		return r
	}, norm.NFD.String(mapped.String())))

	return strings.FieldsFunc(text, func(r rune) bool {
		return !unicode.In(r, unicode.L, unicode.N)
	})
}

// KeywordKey returns the key of the keyword: the blake3 hash of the keyword, UTF-8 encoded.
func KeywordKey(keyword string) (key []byte) {
	return HashData([]byte(keyword))
}

// nfkcCasefoldRune returns the mapping NFKC_Casefold of the code point: NFKC, case folding, the removal of the code points with the property Default_Ignorable_Code_Point, and NFKC.
// The result is the mapping of the Unicode data for every code point, see TestNFKCCasefold.
func nfkcCasefoldRune(fold cases.Caser, r rune) (mapped string) {
	var folded strings.Builder

	for _, r := range norm.NFKC.String(string(r)) {
		// The Cherokee letters U+13A0 to U+13F5 fold to themselves; the Caser maps them to their lower case letters.
		if r >= 0x13A0 && r <= 0x13F5 {
			folded.WriteRune(r)
		} else {
			folded.WriteString(fold.String(string(r)))
		}
	}

	return norm.NFKC.String(strings.Map(func(r rune) rune {
		if defaultIgnorable(r) {
			return -1
		}
		return r
	}, folded.String()))
}

// defaultIgnorable returns whether the code point has the Unicode property Default_Ignorable_Code_Point: the code points of
// Other_Default_Ignorable_Code_Point, of the general category Cf and of Variation_Selector, without those of Prepended_Concatenation_Mark,
// the interlinear annotation characters U+FFF9 to U+FFFB and the Egyptian hieroglyph format controls U+13430 to U+13440.
// Unicode leaves out White_Space as well, which none of these code points has in the Unicode data in use.
func defaultIgnorable(r rune) bool {
	if !unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Cf, unicode.Variation_Selector) {
		return false
	}

	return !unicode.Is(unicode.Prepended_Concatenation_Mark, r) && !(r >= 0xFFF9 && r <= 0xFFFB) && !(r >= 0x13430 && r <= 0x13440)
}
