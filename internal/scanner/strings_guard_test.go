package scanner

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestStringGuardInside checks the file-level C/C++ guard. "|" marks the match
// start (the match is one byte, or runs to "^" when the case has one); the
// content may span lines.
func TestStringGuardInside(t *testing.T) {
	cases := []struct {
		src  string
		want bool
	}{
		// plain literals with escapes
		{`fprintf(stderr, "|RSA_new() failed")`, true},
		{`fprintf(stderr, "a \" |RSA_new()")`, true},
		{`fprintf(stderr, "a\\" |RSA_new()")`, false},
		{`x = |RSA_new();`, false},
		{`|RSA_new();`, false},
		{`puts("done"); |RSA_new();`, false},
		{`std::cout << "x" << "|EC_KEY_new"`, true},
		{`x = "a"; |RSA_new(); y = "b";`, false},
		{`puts("a" "b |RSA_new" "c");`, true},
		{`puts("é|RSA_new");`, true},
		{`puts("é"); |RSA_new();`, false},
		{"puts(\"|RSA_new\");\r\n", true},
		{"x = \"a\"; |RSA_new();\r\n", false},
		{`#include "|x.h"`, true},
		// a match that starts with a quote is never inside
		{`foo(|"RS256")`, false},
		{`x("a |"RS256")`, false},
		// the match must end at or before the closing quote
		{`x("|RSA^")`, true},
		{`x("|RSA"^)`, false},
		{`x("|RSA")^`, false},
		// the line closes a construct opened on an earlier line
		{"foo(R\"(\n  text\n)\"); |RSA_new(); log(\"x\");", false},
		{"/* see the\npath \"legacy */ |RSA_new(); f(\"x\")", false},
		{"puts(\"foo \\\nbar\"); |RSA_new(); puts(\"x\");", false},
		{"puts(\"foo \\\nbar\"); |RSA_new(); f(\"x\", \"y\");", false},
		{"puts(\"foo \\\r\nbar\"); |RSA_new(); f(\"x\", \"y\");", false},
		{"puts(\"foo \\\nbar |RSA_new()\");", true},
		// raw strings, with delimiters and prefixes, across lines
		{"s = R\"(\n|RSA_new()\n)\";", true},
		{"s = R\"(\n)\";\n|RSA_new();", false},
		{"s = R\"x(\n)\" |RSA_new()\n)x\";", true},
		{"s = R\"x(\n)\" RSA_new()\n)x\"; |RSA_new(); f(\"y\");", false},
		{`R"(a\)" ; |RSA_new();`, false},
		{`R"(x "y)" ; |RSA_new();`, false},
		{`auto s = u8R"(x |RSA_new() y)";`, true},
		{`auto s = LR"d(x |RSA_new() y)d";`, true},
		{`auto s = uR"(x)"; auto t = UR"(|y)";`, true},
		{`auto s = "xR|y";`, true},
		{`auto s = FOOR"(|x)";`, true}, // not a raw prefix: a plain literal
		{"s = R\"(never closed\n|RSA_new();", false},
		{"s = R\"a b(x)a b\"; |RSA_new();", false}, // malformed delimiter: a plain literal
		// a quote is a legal delimiter character
		{`s = R""(a "|RSA_new()" b)""; f("x");`, true},
		{`s = R""(a)" |RSA_new() b)""; f("x");`, true},
		{`s = R""(a)" b)""; |RSA_new(); f("x");`, false},
		{`s = R"x"y(a)x" |RSA_new() )x"y"; f("x");`, true},
		{`s = R"x"y(a)x" RSA_new() )x"y"; |RSA_new(); f("x");`, false},
		// encoding prefixes on plain literals
		{`auto s = u8"x |RSA";`, true},
		{`auto s = L"x |RSA"; `, true},
		{`auto s = L"x"; |RSA();`, false},
		// char literals
		{`char q = '"'; |RSA_new();`, false},
		{`char q = '"'; |RSA_new(); puts("x");`, false},
		{`char q = '\''; puts("|RSA_new");`, true},
		{`char q = '\''; |RSA_new(); puts("x");`, false},
		{`char q = '\\'; |RSA_new(); puts("x");`, false},
		{`int c = 'ab'; puts("|RSA");`, true},
		{`int c = 'ab'; |RSA(); puts("x");`, false},
		{`wchar_t c = L'"'; |RSA(); puts("x");`, false},
		// digit separators and other preprocessing numbers
		{`int n = 1'000'000; puts("|RSA_new");`, true},
		{`int n = 1'000'000; |RSA_new(); puts("x");`, false},
		{`int n = 0xFF'FF; |RSA_new(); puts("x");`, false},
		{`double d = 1.5e+3; |RSA_new(); puts("x");`, false},
		// comments are not literals, and a quote inside one opens nothing
		{`x(); // it's |RSA_new`, false},
		{"x(); // it's\n|RSA_new(); puts(\"x\");", false},
		{"x(); // it's a \\\n continued \" |RSA_new(); \"\nputs(\"x\");", false},
		{"x(); // it's a \\\r\n continued \" |RSA_new(); \"\r\nputs(\"x\");", false},
		{`x(); /* "a */ |RSA_new`, false},
		{`x(); /* it's */ puts("|RSA")`, true},
		{"/* it's \"quoted\n still \" here */ |RSA_new(); puts(\"x\");", false},
		{"/* never closed \"\n|RSA_new(); puts(\"x\");", false},
		// an unterminated literal closes at its newline
		{"puts(\"oops |RSA_new()\nx();", true},
		{"puts(\"oops\n|RSA_new(); puts(\"x\");", false},
		{"puts(\"oops |RSA_new()", true},
		{"char c = 'x\n|RSA_new(); puts(\"x\");", false},
	}
	for _, c := range cases {
		start := strings.IndexByte(c.src, '|')
		src := c.src[:start] + c.src[start+1:]
		end := start + 1
		if k := strings.IndexByte(src, '^'); k >= 0 {
			src, end = src[:k]+src[k+1:], k
		}
		g := newStringGuard(src, true)
		if got := g.inside(start, end); got != c.want {
			t.Errorf("%q: inside = %v, want %v (spans %v)", c.src, got, c.want, g.spans)
		}
	}
}

func TestCStringSpans(t *testing.T) {
	src := "a(\"x\"); // \"c\"\n/* \"d\" */ R\"q(\n\")q\" '\"' u8\"y\"\n\"open\nz"
	want := "[{2 4} {26 33} {41 43} {45 50}]"
	if got := fmt.Sprint(cStringSpans(src, true)); got != want {
		t.Fatalf("spans = %s, want %s", got, want)
	}
	// raw strings are C++ only: in C, R"( is a macro R then a plain literal
	src = "#define R \"r\"\nputs(R\"(\", x);\nRSA_new();\nputs(\")\");"
	for raw, want := range map[bool]string{false: "[{10 12} {20 22} {45 47}]", true: "[{10 12} {20 47}]"} {
		if got := fmt.Sprint(cStringSpans(src, raw)); got != want {
			t.Errorf("raw=%v: spans = %s, want %s", raw, got, want)
		}
	}
}

func TestRawStringsIn(t *testing.T) {
	cases := []struct {
		lang, path string
		want       bool
	}{
		{"cpp", "a.cc", true}, {"cpp", "a.hpp", true}, {"c", "a.h", true}, {"c", "A.H", true}, {"c", "a.c", false},
	}
	for _, c := range cases {
		if got := rawStringsIn(c.lang, c.path); got != c.want {
			t.Errorf("rawStringsIn(%q, %q) = %v, want %v", c.lang, c.path, got, c.want)
		}
	}
}

// Unclosed raw-string openers (hostile input) lex in linear time: each one
// falls back to a plain literal that closes at its newline.
func TestCStringSpansUnclosedRawOpeners(t *testing.T) {
	const n = 100_000
	var b strings.Builder
	for i := 0; i < n; i++ {
		switch i % 3 {
		case 0:
			b.WriteString("R\"(x)\n")
		case 1:
			b.WriteString("R\"ab(x)a\n")
		default:
			fmt.Fprintf(&b, "R\"d%03d(x)d%03d\n", i%1000, (i+1)%1000) // many distinct delimiters
		}
	}
	tail := b.Len()
	b.WriteString("s = R\"z(RSA)z\"; x;\n")
	src := b.String()
	start := time.Now()
	spans := cStringSpans(src, true)
	if el := time.Since(start); el > time.Second {
		t.Fatalf("lexing %d unclosed raw openers took %v", n, el)
	}
	if len(spans) != n+1 {
		t.Fatalf("spans = %d, want %d", len(spans), n+1)
	}
	for _, sp := range spans[:n] {
		if src[sp.open] != '"' || src[sp.close] != '\n' {
			t.Fatalf("span %v is not a plain literal to its newline", sp)
		}
	}
	if got, want := spans[n], (literalSpan{tail + 5, tail + 13}); got != want {
		t.Fatalf("last span = %v, want %v", got, want)
	}
}

func TestGuardsStrings(t *testing.T) {
	for lang, want := range map[string]bool{"c": true, "cpp": true, "C": true, "java": false, "go": false, "rust": false, "": false} {
		if got := guardsStrings(lang); got != want {
			t.Errorf("guardsStrings(%q) = %v, want %v", lang, got, want)
		}
	}
}
