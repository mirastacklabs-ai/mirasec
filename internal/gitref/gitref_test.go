package gitref

import (
	"strings"
	"testing"
)

func TestValidBranch(t *testing.T) {
	good := []string{"main", "feature/x", "release-1.2", "v1.0.0", "a/b/c", "fix_123", "é"}
	bad := []string{"", "a..b", "../../x", "-x", "--upload-pack=x", "/a", "a/", "a b", "a\tb", "a\x00b", "a\x7fb",
		"a~b", "a^b", "a:b", "a?b", "a*b", "a[b", `a\b`, "x.lock", "a/b.lock", "a@{b", "@", ".hidden", "a//b",
		"a/.b", "a.", strings.Repeat("a", 256)}
	for _, b := range good {
		if err := ValidBranch(b); err != nil {
			t.Errorf("%q rejected: %v", b, err)
		}
	}
	for _, b := range bad {
		if err := ValidBranch(b); err == nil {
			t.Errorf("%q accepted", b)
		}
	}
	if err := ValidBranch(strings.Repeat("a", 255)); err != nil {
		t.Errorf("255 chars rejected: %v", err)
	}
}
