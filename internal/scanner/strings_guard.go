package scanner

import (
	"sort"
	"strings"
)

// literalSpan is one string literal in a file: open is the index of its opening
// quote, close the index of its closing quote, or of the newline (or end of
// file) that ends an unterminated literal.
type literalSpan struct{ open, close int }

// stringGuard answers "is this match inside a string literal" for one C or C++
// file. The file is lexed once into sorted, disjoint literal spans; each match
// is a binary search.
type stringGuard struct {
	content string
	spans   []literalSpan
}

// guardsStrings reports whether the skipInStrings guard applies to lang: the
// lexer knows C and C++ only, and in any other language the flag is ignored.
func guardsStrings(lang string) bool {
	switch strings.ToLower(lang) {
	case "c", "cpp":
		return true
	}
	return false
}

func newStringGuard(content string) *stringGuard {
	return &stringGuard{content: content, spans: cStringSpans(content)}
}

// inside reports whether the match [start, end) lies in a string literal: the
// literal opens before start and closes at or after end. A match whose first
// byte is a quote is never inside (patterns that consume the opening quote).
func (g *stringGuard) inside(start, end int) bool {
	if start < 0 || start >= len(g.content) {
		return false
	}
	if c := g.content[start]; c == '"' || c == '\'' {
		return false
	}
	i := sort.Search(len(g.spans), func(i int) bool { return g.spans[i].open >= start }) - 1
	return i >= 0 && g.spans[i].close >= end
}

// keep filters FindAllStringSubmatchIndex results in place, dropping matches
// inside a string literal.
func (g *stringGuard) keep(all [][]int) [][]int {
	kept := all[:0]
	for _, idxs := range all {
		if !g.inside(idxs[0], idxs[1]) {
			kept = append(kept, idxs)
		}
	}
	return kept
}

// cStringSpans lexes a C or C++ file and returns its string literals in order.
// It skips // comments (a backslash-newline continues one) and /* */ comments,
// char literals ('x', an escaped quote, 'ab') and preprocessing numbers (so the digit
// separator in 1'000'000 opens no char literal). A "..." literal honours
// backslash escapes and backslash-newline continuation and may carry an
// encoding prefix (u8, u, U, L); a raw string R"delim(...)delim" (also u8R, uR,
// UR, LR) runs to its closing delimiter across lines. A plain literal still
// open at a newline closes there, so a lexing error never spreads past its
// line. Comments are not spans.
func cStringSpans(s string) []literalSpan {
	var out []literalSpan
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		switch {
		case c == '/' && i+1 < n && s[i+1] == '/':
			i = lineCommentEnd(s, i+2)
		case c == '/' && i+1 < n && s[i+1] == '*':
			k := strings.Index(s[i+2:], "*/")
			if k < 0 {
				return out // the comment runs to the end of the file
			}
			i += k + 4
		case c == '"':
			next, closeAt := quotedEnd(s, i, '"')
			out = append(out, literalSpan{open: i, close: closeAt})
			i = next
		case c == '\'':
			i, _ = quotedEnd(s, i, '\'')
		case c >= '0' && c <= '9':
			i = ppNumberEnd(s, i)
		case isIdentByte(c):
			j := i
			for j < n && isIdentByte(s[j]) {
				j++
			}
			if j < n && s[j] == '"' {
				switch s[i:j] {
				case "R", "u8R", "uR", "UR", "LR":
					if next, closeAt, ok := rawStringEnd(s, j); ok {
						out = append(out, literalSpan{open: j, close: closeAt})
						j = next
					}
				}
			}
			// any other prefix (u8, L, a macro name) is followed by a plain literal
			i = j
		default:
			i++
		}
	}
	return out
}

// isIdentByte reports an identifier byte; bytes of a multi-byte UTF-8 rune count.
func isIdentByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}

// lineCommentEnd returns the index of the newline ending a // comment whose
// body starts at i; a backslash before the newline continues the comment.
func lineCommentEnd(s string, i int) int {
	for j := i; j < len(s); j++ {
		if s[j] != '\n' {
			continue
		}
		k := j - 1
		if k >= i && s[k] == '\r' {
			k--
		}
		if k < i || s[k] != '\\' {
			return j
		}
	}
	return len(s)
}

// quotedEnd scans a literal opened by the quote q at s[i]. It returns the index
// to resume lexing at and the index where the literal closes: its closing
// quote, or the newline or end of file that ends it unterminated. A backslash
// escapes the next byte; a backslash-newline (also before CRLF) continues it.
func quotedEnd(s string, i int, q byte) (next, closeAt int) {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			if j+2 < len(s) && s[j+1] == '\r' && s[j+2] == '\n' {
				j += 2
			} else {
				j++
			}
		case q:
			return j + 1, j
		case '\n':
			return j, j
		}
	}
	return len(s), len(s)
}

// ppNumberEnd returns the index after the preprocessing number starting with
// the digit at s[i]: digits, letters, '.', an exponent sign after e/E/p/P, and
// a digit separator ' followed by a digit or letter.
func ppNumberEnd(s string, i int) int {
	j := i + 1
	for j < len(s) {
		c := s[j]
		switch {
		case isIdentByte(c) || c == '.':
			j++
		case (c == '+' || c == '-') && strings.IndexByte("eEpP", s[j-1]) >= 0:
			j++
		case c == '\'' && j+1 < len(s) && isIdentByte(s[j+1]):
			j += 2
		default:
			return j
		}
	}
	return j
}

// rawStringEnd scans a raw string whose quote is at s[q] (R"delim(...)delim").
// It returns the index after it, the index of its closing quote, and false when
// the delimiter is malformed or the string never closes; the quote is then
// lexed as a plain literal, which closes at the end of its line.
func rawStringEnd(s string, q int) (next, closeAt int, ok bool) {
	for p := q + 1; p < len(s) && p-q-1 <= 16; p++ {
		switch s[p] {
		case '(':
			end := ")" + s[q+1:p] + "\""
			k := strings.Index(s[p+1:], end)
			if k < 0 {
				return 0, 0, false
			}
			closeAt = p + 1 + k + len(end) - 1
			return closeAt + 1, closeAt, true
		case ' ', ')', '\\', '\t', '\v', '\f', '\r', '\n', '"':
			return 0, 0, false
		}
	}
	return 0, 0, false
}
