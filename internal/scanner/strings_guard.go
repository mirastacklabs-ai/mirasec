package scanner

import "strings"

// literalSpan is one string literal on a line: open is the index of its opening
// quote, close the index of its closing quote, or -1 when the line ends first.
type literalSpan struct{ open, close int }

// literalGuard answers "is this match inside a string literal" for one file,
// lexing each line once and reusing the spans for every match on it.
type literalGuard struct {
	lang, content string
	lines         map[int][]literalSpan
}

func newLiteralGuard(lang, content string) *literalGuard {
	return &literalGuard{lang: strings.ToLower(lang), content: content, lines: map[int][]literalSpan{}}
}

// inside reports whether the match [start, end) lies in a string literal that
// opens before start and closes on the same line at or after end. A literal that
// is still open at the end of the line may be the tail of a multi-line literal
// whose quote is the closing one, so the match is kept (reported): the guard never
// implies clean. A match whose first byte is a quote is never inside. lineStart
// and lineEnd bound the line holding start.
func (g *literalGuard) inside(lineStart, lineEnd, start, end int) bool {
	if start < lineStart || start >= len(g.content) {
		return false
	}
	switch g.content[start] {
	case '"', '\'', '`':
		return false
	}
	spans, ok := g.lines[lineStart]
	if !ok {
		spans = lexLiterals(g.lang, g.content[lineStart:lineEnd], lineStart)
		g.lines[lineStart] = spans
	}
	for _, sp := range spans {
		if sp.open < start && sp.close >= end {
			return true
		}
	}
	return false
}

// insideStringLiteral is the one-shot form of literalGuard.inside for a line
// [lineStart, lineEnd) of content.
func insideStringLiteral(lang, content string, lineStart, lineEnd, start, end int) bool {
	return newLiteralGuard(lang, content).inside(lineStart, lineEnd, start, end)
}

// cppRawString reports whether a line holds a C++ raw string opener (R", u8R",
// uR", UR", LR"): its delimiters make the line impossible to lex simply.
func cppRawString(line string) bool {
	for i := 0; i+1 < len(line); i++ {
		if line[i] != 'R' || line[i+1] != '"' {
			continue
		}
		j := i
		for _, pre := range []string{"u8", "u", "U", "L"} {
			if strings.HasSuffix(line[:j], pre) {
				j -= len(pre)
				break
			}
		}
		if j == 0 || !isIdentByte(line[j-1]) {
			return true
		}
	}
	return false
}

func isIdentByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// lexLiterals lexes one line for lang and returns its string literals (indexes
// offset by base). A "//" or "#" comment, or an unterminated "/*", ends lexing:
// nothing after it is code and no quote there opens a literal. An unknown
// language, and a C or C++ line with a raw string, yield no spans.
func lexLiterals(lang, p string, base int) []literalSpan {
	var slash, hash, singleStr, backtick, rawBacktick, rustRaw, triple bool
	switch lang {
	case "c", "cpp":
		if cppRawString(p) {
			return nil
		}
		slash = true
	case "java", "kotlin", "scala", "groovy", "csharp", "swift", "php":
		slash = true
	case "go":
		slash, backtick, rawBacktick = true, true, true
	case "rust":
		slash, rustRaw = true, true
	case "javascript", "typescript":
		slash, singleStr, backtick = true, true, true
	case "python":
		hash, singleStr, triple = true, true, true
	default:
		return nil
	}
	var out []literalSpan
	add := func(open, closeAt int) {
		if closeAt >= 0 {
			closeAt += base
		}
		out = append(out, literalSpan{open: open + base, close: closeAt})
	}
	for i := 0; i < len(p); {
		c := p[i]
		switch {
		case slash && c == '/' && i+1 < len(p) && p[i+1] == '/':
			return out
		case slash && c == '/' && i+1 < len(p) && p[i+1] == '*':
			k := strings.Index(p[i+2:], "*/")
			if k < 0 {
				return out
			}
			i += k + 4
		case hash && c == '#':
			return out
		case triple && (c == '"' || c == '\'') && strings.HasPrefix(p[i:], strings.Repeat(string(c), 3)):
			q := strings.Repeat(string(c), 3)
			k := strings.Index(p[i+3:], q)
			if k < 0 {
				add(i, -1)
				return out
			}
			add(i, i+3+k)
			i += k + 6
		case c == '"':
			if rustRaw {
				if n, ok := rustRawOpen(p, i); ok {
					end := "\"" + strings.Repeat("#", n)
					k := strings.Index(p[i+1:], end)
					if k < 0 {
						add(i, -1)
						return out
					}
					add(i, i+1+k)
					i += 1 + k + len(end)
					continue
				}
			}
			j, closed := skipQuoted(p, i, '"', true)
			if !closed {
				add(i, -1)
				return out
			}
			add(i, j-1)
			i = j
		case c == '\'' && singleStr:
			j, closed := skipQuoted(p, i, '\'', true)
			if !closed {
				add(i, -1)
				return out
			}
			add(i, j-1)
			i = j
		case c == '\'':
			// char literal ('x', '\n', '\x41'); a Rust lifetime, a C++ digit
			// separator (1'000) or an apostrophe has no closing quote within a few
			// bytes and is not a literal
			i = skipCharLiteral(p, i)
		case c == '`' && backtick:
			j, closed := skipQuoted(p, i, '`', !rawBacktick)
			if !closed {
				add(i, -1)
				return out
			}
			add(i, j-1)
			i = j
		default:
			i++
		}
	}
	return out
}

// skipQuoted scans a literal opened by the quote at p[i]; it returns the index
// after the closing quote and whether one was found. escapes: a backslash
// skips the next byte.
func skipQuoted(p string, i int, q byte, escapes bool) (int, bool) {
	for j := i + 1; j < len(p); j++ {
		switch {
		case escapes && p[j] == '\\':
			j++
		case p[j] == q:
			return j + 1, true
		}
	}
	return len(p), false
}

// skipCharLiteral returns the index after a char literal opened at p[i], or
// i+1 when the quote opens none ('a lifetime, an apostrophe, an unclosed quote).
func skipCharLiteral(p string, i int) int {
	if i+1 >= len(p) {
		return i + 1
	}
	if p[i+1] == '\\' {
		// '\n', '\'', '\\', '\x41', '\u{1F600}': up to 10 bytes to the closing quote
		for j := i + 3; j < len(p) && j <= i+11; j++ {
			if p[j] == '\'' {
				return j + 1
			}
		}
		return i + 1
	}
	// one (possibly multi-byte) rune then the closing quote
	for j := i + 2; j < len(p) && j <= i+5; j++ {
		if p[j] == '\'' {
			if j == i+2 || (p[i+1]&0xC0) == 0xC0 {
				return j + 1
			}
			return i + 1
		}
	}
	return i + 1
}

// rustRawOpen reports whether the quote at p[i] opens a Rust raw string
// (r"..", r#".."#, br"..") and returns its hash count.
func rustRawOpen(p string, i int) (int, bool) {
	j := i
	for j > 0 && p[j-1] == '#' {
		j--
	}
	if j == 0 || p[j-1] != 'r' {
		return 0, false
	}
	if j-1 > 0 {
		b := p[j-2]
		if b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z' && b != 'b') || (b >= 'A' && b <= 'Z') {
			return 0, false // an identifier ending in r, not a raw-string prefix
		}
	}
	return i - j, true
}
