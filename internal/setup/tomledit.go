package setup

import (
	"errors"
	"regexp"
	"strings"
)

// ErrManualTOML means the file declares mirasec (or mcp_servers) in a form the
// textual editor does not touch (inline table, dotted keys).
var ErrManualTOML = errors.New("mcp_servers is declared in a form this tool does not edit (inline table or dotted keys)")

var (
	inlineRoot = regexp.MustCompile(`^\s*mcp_servers\s*=`)
	dottedOwn  = regexp.MustCompile(`^\s*mcp_servers\s*\.\s*("mirasec"|'mirasec'|mirasec)\s*[.=]`)
	keyOwn     = regexp.MustCompile(`^\s*("mirasec"|'mirasec'|mirasec)\s*[.=]`)
	bareKey    = regexp.MustCompile(`^[A-Za-z0-9_-]+`)
)

// parseHeader parses a TOML table header line: [a.b], [ "a" . 'b' ], [[arr]],
// with an optional trailing comment. ok is false for anything else.
func parseHeader(line string) (segs []string, ok bool) {
	l := strings.TrimSpace(line)
	if !strings.HasPrefix(l, "[") {
		return nil, false
	}
	array := strings.HasPrefix(l, "[[")
	l = l[1:]
	if array {
		l = l[1:]
	}
	for {
		l = strings.TrimLeft(l, " \t")
		var seg string
		switch {
		case strings.HasPrefix(l, `"`), strings.HasPrefix(l, "'"):
			q := l[:1]
			end := 1
			for end < len(l) && l[end] != q[0] {
				if q == `"` && l[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(l) {
				return nil, false
			}
			seg, l = l[1:end], l[end+1:]
		case bareKey.MatchString(l):
			seg = bareKey.FindString(l)
			l = l[len(seg):]
		default:
			return nil, false
		}
		segs = append(segs, seg)
		l = strings.TrimLeft(l, " \t")
		if strings.HasPrefix(l, ".") {
			l = l[1:]
			continue
		}
		break
	}
	closer := "]"
	if array {
		closer = "]]"
	}
	if !strings.HasPrefix(l, closer) {
		return nil, false
	}
	l = strings.TrimSpace(l[len(closer):])
	if l != "" && !strings.HasPrefix(l, "#") {
		return nil, false
	}
	return segs, true
}

func isOwnHeader(segs []string) bool {
	return len(segs) >= 2 && segs[0] == "mcp_servers" && segs[1] == mirasecName
}

func splitKeepEOL(s string) []string {
	var lines []string
	for len(s) > 0 {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			lines = append(lines, s)
			break
		}
		lines = append(lines, s[:i+1])
		s = s[i+1:]
	}
	return lines
}

func trimEOL(l string) string { return strings.TrimRight(l, "\r\n") }

// tomlScan locates mirasec in doc: ranges of lines [start,end) that belong to
// [mcp_servers.mirasec] tables, and whether it appears in a form we do not edit.
func tomlScan(doc string) (ranges [][2]int, other bool, err error) {
	lines := splitKeepEOL(doc)
	inMCP := false
	cur := -1
	for i, raw := range lines {
		l := trimEOL(raw)
		if inlineRoot.MatchString(l) {
			return nil, false, ErrManualTOML
		}
		segs, isHeader := parseHeader(l)
		if !isHeader && strings.HasPrefix(strings.TrimSpace(l), "[") {
			return nil, false, ErrManualTOML // fail closed: unknown header-like line
		}
		if isHeader {
			if cur >= 0 {
				ranges[cur][1] = i
				cur = -1
			}
			inMCP = len(segs) == 1 && segs[0] == "mcp_servers"
			if isOwnHeader(segs) {
				ranges = append(ranges, [2]int{i, len(lines)})
				cur = len(ranges) - 1
			}
			continue
		}
		if cur >= 0 {
			continue
		}
		if dottedOwn.MatchString(l) || (inMCP && keyOwn.MatchString(l)) {
			other = true
		}
	}
	return ranges, other, nil
}

// setTOML appends block (a complete [mcp_servers.mirasec] table, "\n" line
// endings) to doc, or with force replaces the existing mirasec tables in place.
func setTOML(doc, block string, force bool) (string, jsonState, error) {
	if strings.HasPrefix(doc, "\xef\xbb\xbf") {
		out, st, err := setTOML(doc[3:], block, force)
		if err != nil || st == stateExists {
			return out, st, err
		}
		return "\xef\xbb\xbf" + out, st, nil
	}
	ranges, other, err := tomlScan(doc)
	if err != nil {
		return "", 0, err
	}
	eol := "\n"
	if strings.Contains(doc, "\r\n") {
		eol = "\r\n"
		block = strings.ReplaceAll(block, "\n", eol)
	}
	if len(ranges) == 0 && !other {
		out := doc
		if out != "" {
			if !strings.HasSuffix(out, "\n") {
				out += eol
			}
			out += eol
		}
		return out + block, stateAdded, nil
	}
	if !force {
		return "", stateExists, nil
	}
	if other || len(ranges) == 0 {
		return "", 0, ErrManualTOML
	}
	lines := splitKeepEOL(doc)
	var out strings.Builder
	pos := 0
	for n, r := range ranges {
		out.WriteString(strings.Join(lines[pos:r[0]], ""))
		end := r[1]
		for end > r[0]+1 && strings.TrimSpace(lines[end-1]) == "" {
			end-- // keep the blank separator before the next table
		}
		if n == 0 {
			out.WriteString(block)
			if end < len(lines) && end < r[1] {
				out.WriteString(strings.Join(lines[end:r[1]], ""))
			}
		} else if end < r[1] {
			out.WriteString(strings.Join(lines[end:r[1]], ""))
		}
		pos = r[1]
	}
	out.WriteString(strings.Join(lines[pos:], ""))
	return out.String(), stateReplaced, nil
}

func hasTOMLEntry(doc string) bool {
	r, other, err := tomlScan(doc)
	return err == nil && (len(r) > 0 || other)
}
