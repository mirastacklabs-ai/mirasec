package fixturemarks

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoad_ParsesScopeHeuristicAndLists(t *testing.T) {
	root := t.TempDir()
	body := "a // mirasec:expect RSA\n" +
		"b // mirasec:expect EC scope=test\n" +
		"c # mirasec:expect RSA,EC heuristic scope=vendored\n" +
		"d /* mirasec:safe TLS-KEX-HYBRID-MLKEM */\n" +
		"e mirasec:expect\n"
	if err := os.WriteFile(filepath.Join(root, "f.go"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []Mark{
		{Path: "f.go", Line: 1, Name: "RSA"},
		{Path: "f.go", Line: 2, Name: "EC", Scope: "test"},
		{Path: "f.go", Line: 3, Name: "RSA", Scope: "vendored", Heuristic: true},
		{Path: "f.go", Line: 3, Name: "EC", Scope: "vendored", Heuristic: true},
		{Path: "f.go", Line: 4, Name: "TLS-KEX-HYBRID-MLKEM", Safe: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if v := Vulnerable(got); len(v) != 4 {
		t.Fatalf("vulnerable = %d", len(v))
	}
}
