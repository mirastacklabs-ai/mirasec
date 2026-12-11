package scanner

import (
	"path/filepath"
	"strings"
)

// extLanguage maps a lowercase file extension to a language name. Extensions
// that are absent here are unknown: their files get only generic signatures.
var extLanguage = map[string]string{
	".go": "go", ".py": "python", ".pyi": "python", ".pyw": "python", ".java": "java",
	".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
	".c": "c", ".h": "c",
	".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".h++": "cpp",
	".ipp": "cpp", ".inl": "cpp", ".tpp": "cpp",
	".rs": "rust", ".rb": "ruby", ".swift": "swift", ".kt": "kotlin", ".kts": "kotlin",
	".scala": "scala", ".sc": "scala", ".groovy": "groovy", ".cs": "csharp", ".php": "php",
	".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell",
	// coverage-only languages (no rule packs yet)
	".m": "objective-c", ".mm": "objective-cpp", ".pl": "perl", ".pm": "perl", ".dart": "dart",
	".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".lua": "lua", ".hs": "haskell",
	".vb": "visualbasic", ".fs": "fsharp",
}

// manifestLanguage maps well-known manifest basenames (lowercase) to a language.
var manifestLanguage = map[string]string{
	"package.json": "javascript", "pyproject.toml": "python", "requirements.txt": "python", "setup.py": "python",
	"go.mod": "go", "cargo.toml": "rust", "pom.xml": "java", "build.gradle": "java", "build.gradle.kts": "java",
	"composer.json": "php",
}

// LanguageOf returns the language of a file from its extension or manifest
// basename only (never from content); "" when unknown.
func LanguageOf(rel string) string {
	name := strings.ToLower(filepath.Base(rel))
	if l, ok := manifestLanguage[name]; ok {
		return l
	}
	return extLanguage[strings.ToLower(filepath.Ext(name))]
}

// languageCompatible reports whether a signature written for sigLang applies to
// a file of fileLang. An empty signature language applies everywhere; a file of
// unknown language ("") gets only generic signatures. Families share rules:
// c and cpp, javascript and typescript, and java for kotlin, scala and groovy.
func languageCompatible(sigLang, fileLang string) bool {
	sigLang, fileLang = strings.ToLower(sigLang), strings.ToLower(fileLang)
	switch {
	case sigLang == "" || sigLang == fileLang:
		return true
	case fileLang == "":
		return sigLang == "generic"
	}
	switch sigLang {
	case "c":
		return fileLang == "cpp"
	case "cpp":
		return fileLang == "c"
	case "javascript":
		return fileLang == "typescript"
	case "typescript":
		return fileLang == "javascript"
	case "java":
		return fileLang == "kotlin" || fileLang == "scala" || fileLang == "groovy"
	}
	return false
}
