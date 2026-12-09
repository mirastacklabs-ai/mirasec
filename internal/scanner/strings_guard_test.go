package scanner

import (
	"fmt"
	"strings"
	"testing"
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
		g := newStringGuard(src)
		if got := g.inside(start, end); got != c.want {
			t.Errorf("%q: inside = %v, want %v (spans %v)", c.src, got, c.want, g.spans)
		}
	}
}

func TestCStringSpans(t *testing.T) {
	src := "a(\"x\"); // \"c\"\n/* \"d\" */ R\"q(\n\")q\" '\"' u8\"y\"\n\"open\nz"
	want := "[{2 4} {26 33} {41 43} {45 50}]"
	if got := fmt.Sprint(cStringSpans(src)); got != want {
		t.Fatalf("spans = %s, want %s", got, want)
	}
}

func TestGuardsStrings(t *testing.T) {
	for lang, want := range map[string]bool{"c": true, "cpp": true, "C": true, "java": false, "go": false, "rust": false, "": false} {
		if got := guardsStrings(lang); got != want {
			t.Errorf("guardsStrings(%q) = %v, want %v", lang, got, want)
		}
	}
}
