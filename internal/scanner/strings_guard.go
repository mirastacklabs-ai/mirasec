package scanner

import "strings"

// insideStringLiteral reports whether the match start idx lies strictly inside
// a string literal on its line: the literal opened before idx and is not closed
// before it. It lexes the line prefix content[lineStart:idx] for lang (a string
// literal never leaves its line here: a literal that continues from an earlier
// line is not seen, so the guard errs towards reporting). A match whose first
// byte is a quote (a pattern that consumes the opening quote) is never inside.
// A "//" or "#" comment, or an unterminated "/*", ends lexing: nothing after it
// is code and no quote there opens a literal. An unknown language has no guard.
func insideStringLiteral(lang, content string, lineStart, idx int) bool {
	if idx < lineStart || idx >= len(content) {
		return false
	}
	switch content[idx] {
	case '"', '\'', '`':
		return false
	}
	l := strings.ToLower(lang)
	var slash, hash, singleStr, backtick, rawBacktick, rustRaw, triple bool
	switch l {
	case "c", "cpp", "java", "kotlin", "scala", "groovy", "csharp", "swift", "php":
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
		return false
	}
	p := content[lineStart:idx]
	for i := 0; i < len(p); {
		c := p[i]
		switch {
		case slash && c == '/' && i+1 < len(p) && p[i+1] == '/':
			return false
		case slash && c == '/' && i+1 < len(p) && p[i+1] == '*':
			k := strings.Index(p[i+2:], "*/")
			if k < 0 {
				return false // inside a block comment
			}
			i += k + 4
		case hash && c == '#':
			return false
		case triple && (c == '"' || c == '\'') && strings.HasPrefix(p[i:], strings.Repeat(string(c), 3)):
			q := strings.Repeat(string(c), 3)
			k := strings.Index(p[i+3:], q)
			if k < 0 {
				return true
			}
			i += k + 6
		case c == '"':
			if rustRaw {
				if n, ok := rustRawOpen(p, i); ok {
					end := "\"" + strings.Repeat("#", n)
					k := strings.Index(p[i+1:], end)
					if k < 0 {
						return true
					}
					i += 1 + k + len(end)
					continue
				}
			}
			j, closed := skipQuoted(p, i, '"', true)
			if !closed {
				return true
			}
			i = j
		case c == '\'' && singleStr:
			j, closed := skipQuoted(p, i, '\'', true)
			if !closed {
				return true
			}
			i = j
		case c == '\'':
			// char literal ('x', '\n', '\x41'); a Rust lifetime or an apostrophe
			// has no closing quote within a few bytes and is not a literal
			i = skipCharLiteral(p, i)
		case c == '`' && backtick:
			j, closed := skipQuoted(p, i, '`', !rawBacktick)
			if !closed {
				return true
			}
			i = j
		default:
			i++
		}
	}
	return false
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
