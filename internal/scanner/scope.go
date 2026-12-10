package scanner

import (
	"path"
	"strings"
)

// Scope values reported for every source file.
const (
	ScopeMain     = "main"
	ScopeTest     = "test"
	ScopeVendored = "vendored"
)

var vendoredDirs = setOf("vendor", "vendored", "third_party", "third-party", "thirdparty",
	"3rdparty", "deps", "external", "extern", "node_modules", "bower_components")

var testDirs = setOf("__tests__", "__mocks__", "mocks", "mock", "spec", "specs",
	"fixtures", "fixture", "e2e", "bogo", "conformance", "ci")

var testTokens = setOf("test", "tests", "testing", "bench", "benches", "benchmark", "benchmarks",
	"fuzz", "fuzzing", "example", "examples", "sample", "samples", "mock", "mocks", "ci")

// testNames are whole directory names (lowercase) that mean test code. A bare
// `test` prefix is not enough: Testimonials, Testament and testssl stay main (R11).
var testNames = setOf("test", "tests", "testing", "testdata", "testutil", "testutils", "testlib",
	"testsuite", "testcases", "testhelpers", "testfixtures")

func setOf(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// Scope classifies a repo-relative slash path as "vendored", "test" or "main"
// (plan section B.4). The first applicable rule wins: vendored, then test.
func Scope(rel string) string {
	rel = strings.ReplaceAll(rel, "\\", "/")
	segs := strings.Split(rel, "/")
	dirs := segs[:len(segs)-1]
	base := segs[len(segs)-1]

	for _, d := range dirs {
		if vendoredDirs[strings.ToLower(d)] {
			return ScopeVendored
		}
	}
	for i, d := range dirs {
		if isTestDir(d) || (i == 0 && strings.EqualFold(d, "snippets")) {
			return ScopeTest
		}
	}
	if isTestFile(base) {
		return ScopeTest
	}
	return ScopeMain
}

func isTestDir(orig string) bool {
	d := strings.ToLower(orig)
	// Case-sensitive: FuzzTests, JWTKitTests, UnitTests (plural suffix) and the exact
	// names UnitTest, IntegrationTest. BackTest, SpeedTest, latest, Attest stay main.
	if (len(orig) > 5 && strings.HasSuffix(orig, "Tests")) || orig == "UnitTest" || orig == "IntegrationTest" {
		return true
	}
	if testNames[d] || testDirs[d] {
		return true
	}
	for _, tok := range strings.FieldsFunc(d, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
		if testTokens[tok] {
			return true
		}
	}
	return false
}

func isTestFile(base string) bool {
	// Case-sensitive JVM-style suffixes.
	for _, s := range []string{"Test.java", "Tests.java", "Test.kt", "Spec.scala", "Suite.scala"} {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	b := strings.ToLower(base)
	ext := strings.TrimPrefix(path.Ext(b), ".")
	stem := strings.TrimSuffix(b, "."+ext)
	if ext == "" {
		return false
	}
	switch ext {
	case "go":
		return strings.HasSuffix(stem, "_test")
	case "py":
		return b == "conftest.py" || strings.HasPrefix(stem, "test_") ||
			strings.HasSuffix(stem, "_test") || strings.HasSuffix(stem, "_tests")
	case "c", "cc", "cpp":
		return strings.HasPrefix(stem, "test_") || strings.HasSuffix(stem, "_test") ||
			strings.HasSuffix(stem, "_unittest")
	case "rs":
		// test.rs / tests.rs are the bodies of `#[cfg(test)] mod test;` modules
		return stem == "test" || stem == "tests" || strings.HasPrefix(stem, "test_") ||
			strings.HasSuffix(stem, "_test") || strings.HasSuffix(stem, "_tests")
	case "js", "jsx", "ts", "tsx", "mjs", "cjs":
		if strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec") {
			return true
		}
		return ext == "js" && strings.HasSuffix(stem, ".tests")
	}
	return false
}

// ScopeAt is Scope(rel), except that in a rust file a main match whose offset
// lies after the first `#[cfg(test)]` line that is followed (next non-blank
// line) by `mod <ident>` is "test".
func ScopeAt(rel, lang, content string, offset int) string {
	s := Scope(rel)
	if s != ScopeMain || lang != "rust" {
		return s
	}
	if start := rustTestModStart(content); start >= 0 && offset >= start {
		return ScopeTest
	}
	return s
}

// rustTestModStart returns the byte offset of the first qualifying
// `#[cfg(test)]` line, or -1.
func rustTestModStart(content string) int {
	pos := 0
	for pos < len(content) {
		end := strings.IndexByte(content[pos:], '\n')
		var line string
		next := len(content)
		if end < 0 {
			line = content[pos:]
		} else {
			line = content[pos : pos+end]
			next = pos + end + 1
		}
		if strings.TrimSpace(line) == "#[cfg(test)]" && nextNonBlankIsMod(content[next:]) {
			return pos
		}
		pos = next
	}
	return -1
}

func nextNonBlankIsMod(rest string) bool {
	for _, l := range strings.Split(rest, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, "mod ") {
			return false
		}
		id := strings.TrimSpace(l[4:])
		return id != "" && isIdentStart(id[0])
	}
	return false
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
