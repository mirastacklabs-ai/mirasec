package scanner

import "testing"

func TestParseGoModuleName(t *testing.T) {
	content := "module github.com/example/project"
	if name := parseGoModuleName(content); name != "github.com/example/project" {
		t.Fatalf("unexpected module name: %s", name)
	}
}

func TestParsePythonProjectName(t *testing.T) {
	content := `[tool.poetry]
name = "my-py-lib"
version = "1.0"
`
	if name := parsePythonProjectName([]byte(content)); name != "my-py-lib" {
		t.Fatalf("unexpected python project name: %s", name)
	}
}
