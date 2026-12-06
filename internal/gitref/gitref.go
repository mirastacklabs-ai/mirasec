// Package gitref validates git ref names supplied by callers.
package gitref

import (
	"fmt"
	"strings"
	"unicode"
)

// ValidBranch checks a branch name against the git check-ref-format rules
// that matter for safety (stdlib only). An empty name is rejected: callers
// treat "no branch" separately.
func ValidBranch(b string) error {
	bad := func(why string) error { return fmt.Errorf("invalid branch %q: %s", b, why) }
	switch {
	case b == "" || b == "@":
		return bad("empty or reserved")
	case len(b) > 255:
		return bad("longer than 255 bytes")
	case strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/"):
		return bad("must not start with - or /")
	case strings.HasSuffix(b, "/") || strings.HasSuffix(b, ".") || strings.HasSuffix(b, ".lock"):
		return bad("bad suffix")
	case strings.Contains(b, "..") || strings.Contains(b, "@{") || strings.Contains(b, "//"):
		return bad("contains .., @{ or //")
	case strings.ContainsAny(b, "~^:?*[\\"):
		return bad("contains a forbidden character")
	}
	for _, r := range b {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return bad("contains whitespace or a control character")
		}
	}
	for _, c := range strings.Split(b, "/") {
		if strings.HasPrefix(c, ".") || strings.HasSuffix(c, ".lock") {
			return bad("component starts with . or ends with .lock")
		}
	}
	return nil
}
