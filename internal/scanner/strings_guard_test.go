package scanner

import (
	"strings"
	"testing"
)

func TestInsideStringLiteral(t *testing.T) {
	// "|" marks the match start; everything before it on the line is the prefix.
	cases := []struct {
		lang string
		line string
		want bool
	}{
		// C-family double quotes with escapes
		{"c", `fprintf(stderr, "|RSA_new() failed")`, true},
		{"c", `fprintf(stderr, "a \" |RSA_new()")`, true},
		{"c", `fprintf(stderr, "a\\" |RSA_new()")`, false},
		{"c", `x = |RSA_new();`, false},
		{"c", `puts("done"); |RSA_new();`, false},
		{"cpp", `std::cout << "x" << "|EC_KEY_new"`, true},
		// a match that starts with the quote is not inside a literal
		{"c", `foo(|"RS256")`, false},
		{"javascript", `alg: |"RS256"`, false},
		// char literals
		{"c", `char q = '"'; |RSA_new();`, false},
		{"c", `char q = '\''; puts("|RSA_new");`, true},
		{"java", `char c = '"'; |RSA_new();`, false},
		{"go", `r := '"'; s := "|RSA"`, true},
		// Rust: lifetimes are not literals, char literals are
		{"rust", `fn f<'a>(x: &'a str) { "|RSA" }`, true},
		{"rust", `fn f<'a>(x: &'a str) { |RSA_new() }`, false},
		{"rust", `let c = '"'; |rsa()`, false},
		{"rust", `let c = 'a'; "x|y"`, true},
		{"rust", `let s = r#"a "quoted" |RSA"#`, true},
		{"rust", `let s = r#"a "quoted" RSA"#; |rsa()`, false},
		// Go raw strings have no escapes
		{"go", "x := `a\\` + |RSA()", false},
		{"go", "x := `a\\|RSA`", true},
		// JS/TS: single quotes, double quotes, backticks (with escapes)
		{"javascript", `log('|RSA failed')`, true},
		{"typescript", "log(`a \\` |RSA`)", true},
		{"javascript", "log(`a`); |RSA()", false},
		// Python: both quote kinds and triple quotes
		{"python", `print('|RSA failed')`, true},
		{"python", `print("a" 'b'); |RSA()`, false},
		{"python", `s = """doc |RSA`, false}, // unclosed at end of line: keep
		{"python", `s = """doc """; |RSA()`, false},
		// comments end lexing: nothing after // or # is code, and a quote there opens nothing
		{"c", `x(); // it's |RSA_new`, false},
		{"c", `x(); /* "a */ |RSA_new`, false},
		{"c", `x(); /* it's */ puts("|RSA")`, true},
		{"python", `x = 1 # don't |RSA`, false},
		// the line CLOSES a multi-line literal or comment: the real call is kept (Q01-Q03)
		{"cpp", `)"); |RSA_new();`, false},
		{"c", `foo \` + "\n" + `bar"); |RSA_new();`, false},
		{"go", "`; |RSA_new()", false},
		{"python", `"""); |RSA_new()`, false},
		{"java", `"""; |RSA_new();`, false},
		{"c", `path "legacy */ |RSA_new();`, false},
		{"c", `x = "a"; |RSA_new(); y = "b";`, false},
		{"c", `puts("|RSA_new() failed");`, true},
		// C++ raw strings: the line is not guarded at all
		{"cpp", `R"(a\)" ; |RSA_new();`, false},
		{"cpp", `R"(x "y)" ; |RSA_new();`, false},
		{"cpp", `auto s = u8R"(x |RSA_new() y)";`, false},
		{"cpp", `auto s = LR"d(x |RSA_new() y)d";`, false},
		{"cpp", `auto s = "xR|y";`, true},
		// digit separators, multichar and prefixed literals (Q05)
		{"cpp", `int n = 1'000'000; puts("|RSA_new");`, true},
		{"cpp", `int n = 1'000'000; |RSA_new();`, false},
		{"c", `int c = 'ab'; puts("|RSA");`, true},
		{"cpp", `auto s = u8"x |RSA";`, true},
		// line-shape rows (Q09)
		{"c", "x = \"a\"; |RSA_new();\r", false},
		{"c", "puts(\"|RSA_new\");\r", true},
		{"c", `#include "|x.h"`, true},
		{"c", `puts("a" "b |RSA_new" "c");`, true},
		{"c", `puts("a" "b"); |RSA_new(); puts("c");`, false},
		{"c", `puts("é|RSA_new");`, true},
		{"c", `puts("é"); |RSA_new();`, false},
		{"c", `|RSA_new();`, false},
		// unknown language: no guard
		{"yaml", `a: "|RSA"`, false},
		{"", `a: "|RSA"`, false},
	}
	for _, c := range cases {
		idx := indexOfBar(c.line)
		content := c.line[:idx] + c.line[idx+1:]
		// a "\n" in the case is a second line: the match is on the last one
		ls := strings.LastIndexByte(content[:idx], '\n') + 1
		le := len(content)
		if k := strings.IndexByte(content[idx:], '\n'); k >= 0 {
			le = idx + k
		}
		if got := insideStringLiteral(c.lang, content, ls, le, idx, idx+1); got != c.want {
			t.Errorf("%s %q: got %v, want %v", c.lang, c.line, got, c.want)
		}
	}
}

func indexOfBar(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '|' {
			return i
		}
	}
	panic("no bar in " + s)
}

// A line that closes a multi-line literal must keep a real call after it, and a
// match inside a literal on the same line is dropped, through the real lineIndex.
func TestSkipInStringsDetect(t *testing.T) {
	src := "foo(R\"(\n  text\n)\"); RSA_new();\nputs(\"RSA_new() failed\");\nx = RSA_new();\n"
	li := newLineIndex(src)
	g := newLiteralGuard("cpp", src)
	want := map[int]bool{}
	for from := 0; ; {
		i := strings.Index(src[from:], "RSA_new")
		if i < 0 {
			break
		}
		at := from + i
		ls, le := li.lineBounds(src, at)
		want[at] = g.inside(ls, le, at, at+len("RSA_new"))
		from = at + 1
	}
	line2 := strings.Index(src, `"RSA_new`) + 1
	for at, got := range want {
		if got != (at == line2) {
			t.Errorf("offset %d: inside=%v, want %v", at, got, at == line2)
		}
	}
	if len(want) != 3 {
		t.Fatalf("matches = %d", len(want))
	}
}
