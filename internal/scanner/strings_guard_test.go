package scanner

import "testing"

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
		{"python", `s = """doc |RSA`, true},
		{"python", `s = """doc """; |RSA()`, false},
		// comments end lexing: nothing after // or # is code, and a quote there opens nothing
		{"c", `x(); // it's |RSA_new`, false},
		{"c", `x(); /* "a */ |RSA_new`, false},
		{"c", `x(); /* it's */ puts("|RSA")`, true},
		{"python", `x = 1 # don't |RSA`, false},
		// unknown language: no guard
		{"yaml", `a: "|RSA"`, false},
		{"", `a: "|RSA"`, false},
	}
	for _, c := range cases {
		idx := indexOfBar(c.line)
		content := c.line[:idx] + c.line[idx+1:]
		if got := insideStringLiteral(c.lang, content, 0, idx); got != c.want {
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
