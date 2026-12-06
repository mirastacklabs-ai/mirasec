package mcp

import (
	"strings"
	"testing"
)

func TestInstructionsNameTheWorkflow(t *testing.T) {
	for _, want := range []string{
		"scan_source", "scan_endpoint", "get_scan_status", "running",
		"get_quantum_readiness", "profile", "get_cbom", "outputPath",
		"coverage", "incomplete",
	} {
		if !strings.Contains(instructions, want) {
			t.Errorf("instructions do not mention %q", want)
		}
	}
	lower := strings.ToLower(instructions)
	if !strings.Contains(lower, "never") || !strings.Contains(lower, "cli") {
		t.Error("instructions must say never to fall back to the CLI")
	}
	// Workflow order: scan, then status, then readiness, then CBOM.
	prev := -1
	for _, s := range []string{"scan_source", "get_scan_status", "get_quantum_readiness", "get_cbom"} {
		i := strings.Index(instructions, s)
		if i < prev {
			t.Errorf("%q appears out of workflow order", s)
		}
		prev = i
	}
}

func TestInstructionsAreModelNeutralAndShort(t *testing.T) {
	if strings.Contains(strings.ToLower(instructions), "claude") {
		t.Error("instructions must be model-neutral (no vendor or model names)")
	}
	if n := len(instructions); n > 1200 {
		t.Errorf("instructions are %d bytes, want <= 1200", n)
	}
}

func TestInstructionsLiteralPhrases(t *testing.T) {
	for _, want := range []string{
		"Never fall back to running the mirasec CLI.",
		"Always report the coverage section of the result.",
		"report each entry in coverage.reasons as given",
		"A language with 0 crypto-relevant files is not a gap.",
	} {
		if !strings.Contains(instructions, want) {
			t.Errorf("instructions lack the phrase %q", want)
		}
	}
	if strings.Contains(instructions, "shell commands") {
		t.Error("the CLI ban must not extend to shell commands in general")
	}
}
