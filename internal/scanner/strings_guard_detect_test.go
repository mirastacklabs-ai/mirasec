package scanner

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

// rsaNewSig is a C signature with skipInStrings set and one RSA_new pattern.
func rsaNewSig(lang string) store.Signature {
	s := sigWithPatterns("rsa-new", lang, `[{"type":"regex","value":"\\bRSA_new\\s*\\(","name":"RSA"}]`)
	s.RuleJSON = `{"skipInStrings":true}`
	return s
}

// detectedLines runs Detect over one file and returns the lines it reports.
func detectedLines(t *testing.T, sig store.Signature, name, src string) []int {
	t.Helper()
	var lines []int
	for _, d := range detectDir(t, []store.Signature{sig}, 1, map[string]string{name: src}) {
		lines = append(lines, d.Evidence[0].LineStart)
	}
	return lines
}

// The guard is file-level: a line that closes a multi-line raw string, block
// comment or continued string keeps a real call after it, and a call inside a
// literal (on one line or across lines) is dropped.
func TestSkipInStringsDetectMultiLine(t *testing.T) {
	cases := []struct {
		name, file, src string
		want            []int
	}{
		{"raw string tail then literal", "a.cc", "foo(R\"(\n  text\n)\"); RSA_new(); log(\"x\");\n", []int{3}},
		{"block comment tail", "a.c", "/* see the\npath \"legacy */ RSA_new(); f(\"x\")\n", []int{2}},
		{"continued string", "a.c", "puts(\"foo \\\nbar\"); RSA_new(); puts(\"x\");\n", []int{2}},
		{"continued string even quotes", "a.c", "puts(\"foo \\\nbar\"); RSA_new(); f(\"x\", \"y\");\n", []int{2}},
		{"continued string CRLF", "a.c", "puts(\"foo \\\r\nbar\"); RSA_new(); f(\"x\", \"y\");\r\n", []int{2}},
		{"text in a literal", "a.c", "printf(\"RSA_new() failed\");\n", nil},
		{"call between literals", "a.c", "x = \"a\"; RSA_new(); y = \"b\";\n", []int{1}},
		{"raw string across lines", "a.cc", "s = R\"(\nRSA_new()\n)\";\nRSA_new();\n", []int{4}},
		{"delimited raw string", "a.cc", "s = R\"x(\n)\" RSA_new()\n)x\"; RSA_new(); f(\"y\");\n", []int{3}},
		{"prefixed raw string", "a.cc", "s = u8R\"d(\n RSA_new()\n)d\"; RSA_new(); f(\"y\");\n", []int{3}},
		{"LR raw string on one line", "a.cc", "s = LR\"(RSA_new())\"; f(\"y\");\n", nil},
		{"u8 literal", "a.cc", "s = u8\"RSA_new()\"; RSA_new();\n", []int{1}},
		{"char literal quote", "a.c", "char q = '\"'; RSA_new();\n", []int{1}},
		{"char literal quote then literal", "a.c", "char q = '\"'; RSA_new(); puts(\"x\");\n", []int{1}},
		{"escaped quote char", "a.c", "c = '\\''; RSA_new(); puts(\"x\");\n", []int{1}},
		{"escaped backslash char", "a.c", "c = '\\\\'; RSA_new(); puts(\"x\");\n", []int{1}},
		{"multi-char literal", "a.c", "int c = 'ab'; RSA_new(); puts(\"x\");\n", []int{1}},
		{"digit separators", "a.cc", "int n = 1'000'000; RSA_new();\n", []int{1}},
		{"digit separators then literal", "a.cc", "int n = 1'000'000; RSA_new(); puts(\"x\");\n", []int{1}},
		{"hex digit separators", "a.cc", "int n = 0xFF'FF; RSA_new(); puts(\"x\");\n", []int{1}},
		{"digit separators then text", "a.cc", "int n = 1'000; puts(\"RSA_new()\");\n", nil},
		{"block comment with a quote", "a.c", "/* it's \"quoted\n still \" here */ RSA_new(); puts(\"x\");\n", []int{2}},
		{"continued line comment", "a.c", "x(); // it's a \\\n continued \" RSA_new(); \"\nRSA_new(); puts(\"y\");\n", []int{2, 3}},
		{"include then call", "a.c", "#include \"x.h\"\nRSA_new(); puts(\"x\");\n", []int{2}},
		{"unterminated literal", "a.c", "puts(\"oops\nRSA_new(); puts(\"x\");\n", []int{2}},
		{"unterminated literal text", "a.c", "puts(\"oops RSA_new()\nx();\n", nil},
		// raw strings are C++: in C, R"( is a macro R then a plain literal
		{"R macro in C", "a.c", "#define R \"r\"\nputs(R\"(\", x);\nRSA_new();\nputs(\")\");\n", []int{3}},
		{"raw string in C++", "a.cc", "#define R \"r\"\nputs(R\"(\", x);\nRSA_new();\nputs(\")\");\n", nil},
		{"raw string in a header", "a.h", "#define R \"r\"\nputs(R\"(\", x);\nRSA_new();\nputs(\")\");\n", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := detectedLines(t, rsaNewSig("c"), c.file, c.src)
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("lines = %v, want %v\n%s", got, c.want, c.src)
			}
		})
	}
}

// skipInStrings applies to C and C++ only: no other pack sets it, and in any
// other language the flag is ignored.
func TestSkipInStringsIgnoredOutsideC(t *testing.T) {
	sig := sigWithPatterns("rsa-new", "java", `[{"type":"regex","value":"\\bRSA_new\\s*\\(","name":"RSA"}]`)
	sig.RuleJSON = `{"skipInStrings":true}`
	got := detectedLines(t, sig, "A.java", "log(\"RSA_new() failed\");\n")
	if fmt.Sprint(got) != "[1]" {
		t.Fatalf("lines = %v, want [1]", got)
	}
}

// Dropped matches never use the per-pattern cap: more literal matches than the
// cap, then a real call, still reports the real call. Real matches over the cap
// are counted as dropped.
func TestSkipInStringsGuardBeforeCap(t *testing.T) {
	src := strings.Repeat("puts(\"RSA_new() failed\");\n", maxMatchesPerPattern+50) + "RSA_new();\n"
	got := detectedLines(t, rsaNewSig("c"), "a.c", src)
	if fmt.Sprint(got) != fmt.Sprintf("[%d]", maxMatchesPerPattern+51) {
		t.Fatalf("lines = %v, want [%d]", got, maxMatchesPerPattern+51)
	}

	src = strings.Repeat("puts(\"RSA_new() failed\");\n", 50) + strings.Repeat("RSA_new();\n", maxMatchesPerPattern+10)
	d := NewCodescanDetector(&fakeStoreForDetector{sigs: []store.Signature{rsaNewSig("c")}})
	dets, err := d.Detect(t.Context(), writeFiles(t, map[string]string{"a.c": src}))
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != maxMatchesPerPattern || dets[0].Evidence[0].LineStart != 51 {
		t.Fatalf("detections = %d (first line %d), want %d from line 51", len(dets), dets[0].Evidence[0].LineStart, maxMatchesPerPattern)
	}
	if d.WalkStats.DroppedMatches != 10 {
		t.Fatalf("DroppedMatches = %d, want 10", d.WalkStats.DroppedMatches)
	}
}
