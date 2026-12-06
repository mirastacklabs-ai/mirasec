package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// errNotRegular marks a manifest path that is a symlink, device or other
// non-regular file; it is treated as absent.
var errNotRegular = errors.New("not a regular file")

// readManifest reads a manifest from a scanned (untrusted) tree. It refuses
// symlinks and special files and reads at most maxWalkFileSize bytes.
func readManifest(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxWalkFileSize))
}

// goDetector detects Go modules by parsing go.mod files.
type goDetector struct{}

// NewGoDetector returns a Detector that looks for Go modules.
func NewGoDetector() Detector { return &goDetector{} }

func (d *goDetector) Name() string { return "go" }

func (d *goDetector) Detect(ctx context.Context, workspace string) ([]Component, error) {
	path := filepath.Join(workspace, "go.mod")
	data, err := readManifest(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotRegular) {
			return nil, nil
		}
		return nil, err
	}
	module := parseGoModuleName(string(data))
	if module == "" {
		module = filepath.Base(workspace)
	}
	return []Component{{
		Type:     "library",
		Language: "go",
		Name:     module,
		PURL:     fmt.Sprintf("pkg:golang/%s", strings.TrimSpace(module)),
	}}, nil
}

// parseGoModuleName extracts the module path from go.mod contents.
func parseGoModuleName(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "module "))
		}
	}
	return ""
}

// pythonDetector finds Python projects via pyproject.toml or requirements.txt.
type pythonDetector struct{}

// NewPythonDetector returns a Detector that inspects Python manifests.
func NewPythonDetector() Detector { return &pythonDetector{} }

func (d *pythonDetector) Name() string { return "python" }

func (d *pythonDetector) Detect(ctx context.Context, workspace string) ([]Component, error) {
	candidates := []string{"pyproject.toml", "requirements.txt"}
	for _, file := range candidates {
		path := filepath.Join(workspace, file)
		data, err := readManifest(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotRegular) {
				continue
			}
			return nil, err
		}
		name := parsePythonProjectName(data)
		if name == "" {
			name = filepath.Base(workspace)
		}
		return []Component{{
			Type:     "library",
			Language: "python",
			Name:     sanitizeName(name),
			PURL:     fmt.Sprintf("pkg:pypi/%s", sanitizeName(name)),
		}}, nil
	}
	return nil, nil
}

// parsePythonProjectName heuristically finds the project name in TOML manifests.
func parsePythonProjectName(data []byte) string {
	lines := strings.Split(string(data), "\n")
	currentSection := ""
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			currentSection = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) < 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.Trim(strings.TrimSpace(parts[1]), `"' `)
		if key == "name" || (currentSection == "project" && key == "name") {
			return value
		}
		if strings.HasSuffix(key, ".name") {
			return value
		}
	}
	return ""
}

// sanitizeName lowercases and replaces spaces for use in PURLs.
func sanitizeName(name string) string {
	trimmed := strings.TrimSpace(name)
	return strings.ReplaceAll(strings.ToLower(trimmed), " ", "-")
}
