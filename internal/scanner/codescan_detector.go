package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// CodescanDetector evaluates signatures (rules) against a workspace to produce Component detections.
// It supports `regex` and `manifest` pattern types from signature `PatternsJSON`.
type CodescanDetector struct {
	store      store.Store
	NumWorkers int
	// ArtifactDir receives the file->language map (mirasec_file_languages.json).
	// It is never written into the scanned root; when empty no map is written.
	ArtifactDir string
	// IgnoreDirs and IgnoreExts extend the built-in ignore lists. They are set by
	// mirasec's own configuration, never read from the scanned tree.
	IgnoreDirs []string
	IgnoreExts []string
	// ConfiguredLanguages is the scanning.source_code_languages list of mirasec's
	// own config. It never excludes a loaded pack's language (a warning is logged).
	ConfiguredLanguages []string
	// WalkStats describes the last Detect walk.
	WalkStats WalkStats
	// Coverage says which languages the last Detect could and could not
	// check for public-key cryptography.
	Coverage Coverage
}

// NewCodescanDetector creates a new detector backed by the provided store.
func NewCodescanDetector(s store.Store) *CodescanDetector {
	d := &CodescanDetector{store: s}
	d.NumWorkers = 0 // zero means use runtime.NumCPU() default
	return d
}

var (
	prometheusPatternsCompiled = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "codescan_patterns_compiled_total",
		Help: "Total number of regex patterns successfully compiled by codescan detector",
	}, []string{"detector", "pattern_type"})
	prometheusCompileErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "codescan_compile_errors_total",
		Help: "Total number of regex compile errors encountered by codescan detector",
	}, []string{"detector", "pattern_type"})
	prometheusFilesScanned = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "codescan_files_scanned_total",
		Help: "Total number of files scanned by codescan detector",
	}, []string{"detector"})
	prometheusDetectionsFound = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "codescan_detections_found_total",
		Help: "Total number of detections produced by codescan detector",
	}, []string{"detector", "pattern_type"})
	prometheusDetectDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "codescan_detect_duration_seconds",
		Help:    "Duration of codescan Detect() runs in seconds",
		Buckets: prometheus.DefBuckets,
	}, []string{"detector"})
	prometheusDetectionsBySignature = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "codescan_detections_by_signature_total",
		Help: "Number of detections grouped by signature id",
	}, []string{"detector", "signature_id"})
)

// SetNumWorkers configures the number of worker goroutines used when scanning files.
// If set to 0 the detector will use runtime.NumCPU().
func (d *CodescanDetector) SetNumWorkers(n int) { d.NumWorkers = n }

// Detection represents a single match result.
type Detection struct {
	SignatureID string
	FilePath    string
	Line        int
	Excerpt     string
}

// missingConfiguredLanguages returns the (lowercase, sorted) languages of the
// loaded signatures that a configured language list does not name. A nil or
// empty configured list names nothing and is not an exclusion, so it yields nil.
func missingConfiguredLanguages(sigs []store.Signature, configured []string) []string {
	if len(configured) == 0 {
		return nil
	}
	have := map[string]bool{}
	for _, l := range configured {
		have[strings.ToLower(strings.TrimSpace(l))] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range sigs {
		l := strings.ToLower(strings.TrimSpace(s.Language))
		// only source-language packs count: endpoint signatures and data/markup languages never need a listing
		if l == "" || l == "endpointscan" || !IsSourceLanguage(l) || have[l] || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// shellInterpreter reports whether a shebang line names a POSIX-style shell: the
// basename of the interpreter, or of the program after `env` (skipping its
// options and VAR=value words), is sh, bash, zsh, ksh, dash or ash.
func shellInterpreter(shebang string) bool {
	f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(shebang), "#!"))
	if len(f) == 0 {
		return false
	}
	prog := f[0]
	if filepath.Base(prog) == "env" {
		prog = ""
		for _, w := range f[1:] {
			if strings.HasPrefix(w, "-") || strings.Contains(w, "=") {
				continue
			}
			prog = w
			break
		}
	}
	switch strings.ToLower(filepath.Base(prog)) {
	case "sh", "bash", "zsh", "ksh", "dash", "ash":
		return true
	}
	return false
}

// detectLanguageAdvanced attempts to identify a language using file content heuristics.
// It's a fallback used when extension-based detection is inconclusive. This is
// intentionally conservative and returns empty string when uncertain.
func detectLanguageAdvanced(path, content string) string {
	// check shebangs
	if strings.HasPrefix(content, "#!") {
		// look at the first line
		first := strings.SplitN(content, "\n", 2)[0]
		fl := strings.ToLower(first)
		if strings.Contains(fl, "python") {
			return "python"
		}
		if strings.Contains(fl, "node") || strings.Contains(fl, "nodejs") {
			return "javascript"
		}
		if shellInterpreter(first) {
			return "shell"
		}
	}

	// sample a prefix for simple heuristics
	sample := content
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	s := strings.ToLower(sample)

	// common keywords
	if regexp.MustCompile(`(?m)^\s*package\s+\w+`).MatchString(s) || strings.Contains(s, " func ") {
		return "go"
	}
	if strings.Contains(s, "import java") || strings.Contains(s, "public class") || strings.Contains(s, "system.out") {
		return "java"
	}
	if regexp.MustCompile(`(?m)^\s*def\s+\w+\(|^from\s+\w+\s+import`).MatchString(s) || strings.Contains(s, "if __name__ == \"__main__\"") {
		return "python"
	}
	if strings.Contains(s, "#include <") || strings.Contains(s, "int main(") {
		return "c"
	}
	if strings.Contains(s, "using system;") || strings.Contains(s, "namespace ") {
		return "csharp"
	}
	if strings.Contains(s, "import ") && (strings.Contains(s, " from ") || strings.Contains(s, "module.exports") || strings.Contains(s, "console.log") || strings.Contains(s, "require(")) {
		// could be javascript or typescript; use file extension otherwise — be conservative
		if strings.Contains(strings.ToLower(filepath.Ext(path)), ".ts") {
			return "typescript"
		}
		return "javascript"
	}
	if strings.Contains(s, "<?xml") || strings.Contains(s, "<project") {
		return "xml"
	}
	// detect package.json-like files by common fields
	if strings.Contains(s, "\"dependencies\"") && strings.Contains(s, "\"name\"") {
		return "javascript"
	}
	// rust: look for fn main or cargo markers
	if strings.Contains(s, "fn main(") || strings.Contains(s, "cargo") {
		return "rust"
	}
	// fallback: empty when unsure
	return ""
}

// scanFileHook is called for each file a worker scans; tests inject panics here.
var scanFileHook func(path string)

// Detect walks `root` and evaluates signatures for matches. It returns detected items as models.Detection.
// The implementation is intentionally simple: for regex patterns it searches file contents; for manifest patterns
// it tries to match file basename or content contains indicated token. This is an MVP implementation for Task 4.
func (d *CodescanDetector) Detect(ctx context.Context, root string) ([]models.Detection, error) {
	start := time.Now()
	defer func() {
		if prometheusDetectDuration != nil {
			prometheusDetectDuration.WithLabelValues("codescan").Observe(time.Since(start).Seconds())
		}
	}()
	// Fetch signatures for source code scanning languages only (exclude endpointscan)
	// First, get all signatures and filter out non-source-code languages
	var allSigs []store.Signature
	for off := 0; ; off += signaturePage {
		page, err := d.store.ListSignatures(ctx, "", signaturePage, off)
		if err != nil {
			return nil, err
		}
		allSigs = append(allSigs, page...)
		if len(page) < signaturePage {
			break
		}
	}

	// Every loaded signature runs: a language with a loaded pack is always
	// scanned. The language list of mirasec's own config (ConfiguredLanguages)
	// can only add to that, so a stale list never silently turns a pack off.
	// No file in the cwd or the scanned tree is consulted.
	sigs := allSigs
	if miss := missingConfiguredLanguages(allSigs, d.ConfiguredLanguages); len(miss) > 0 {
		logging.Logger.Warnw("scanning.source_code_languages omits languages with loaded rule packs; they are scanned anyway", "languages", miss)
	}

	// prepare compiled regex patterns per signature
	type sigPattern struct {
		sig           store.Signature
		regexps       []compiledPattern
		manifests     []string
		prefilter     []string // literal substrings; none present in a file => regex patterns skipped
		prefilterFold bool     // the signature compiles case-insensitively: match literals likewise
		skipInStrings bool     // drop a match that starts inside a string literal (signature-level skipInStrings)
	}

	var patterns []sigPattern
	for _, s := range sigs {
		sp := sigPattern{sig: s, prefilter: signaturePrefilter(s), prefilterFold: signatureCaseInsensitive(s), skipInStrings: signatureSkipInStrings(s)}
		if s.PatternsJSON != "" {
			// Try to parse PatternsJSON as a JSON array of pattern objects (recommended)
			var parsed []struct {
				SignatureId string      `json:"signatureId"`
				Type        string      `json:"type"`
				Value       interface{} `json:"value"`
				Scope       string      `json:"scope"`
				Confidence  *float64    `json:"confidence"`
				Name        string      `json:"name"`
				AssetType   string      `json:"assetType"`
				Usage       string      `json:"usage"`
				Heuristic   bool        `json:"heuristic"`
				Role        string      `json:"role"`
			}
			if err := json.Unmarshal([]byte(s.PatternsJSON), &parsed); err == nil {
				for _, p := range parsed {
					t := strings.ToLower(strings.TrimSpace(p.Type))
					// extract value as string when possible
					valStr := ""
					switch v := p.Value.(type) {
					case string:
						valStr = v
					default:
						if b, err := json.Marshal(v); err == nil {
							valStr = string(b)
						}
					}
					if t == "manifest" || t == "filename" {
						if valStr != "" {
							sp.manifests = append(sp.manifests, valStr)
						}
						continue
					}
					if t == "regex" {
						if valStr == "" {
							continue
						}
						// compile regex with optional flags driven by signature tags
						re, err := compileSignatureRegex(valStr, s)
						if err != nil {
							logging.Logger.Errorw("failed to compile regex", "signature", s.ID, "pattern", valStr, "error", err)
							prometheusCompileErrors.WithLabelValues("codescan", "regex").Inc()
							continue
						}
						if strings.TrimSpace(p.Role) == "tls-groups" && re.NumSubexp() < 1 {
							logging.Logger.Errorw("tls-groups pattern needs capture group 1 (the group list); pattern rejected", "signature", s.ID, "pattern", valStr)
							prometheusCompileErrors.WithLabelValues("codescan", "regex").Inc()
							continue
						}
						sp.regexps = append(sp.regexps, compiledPattern{re: re, id: strings.TrimSpace(p.SignatureId), name: strings.TrimSpace(p.Name), assetType: strings.TrimSpace(p.AssetType), usage: strings.ToLower(strings.TrimSpace(p.Usage)), heuristic: p.Heuristic, role: strings.TrimSpace(p.Role), confidence: patternConfidence(p.Confidence)})
						prometheusPatternsCompiled.WithLabelValues("codescan", "regex").Inc()
						continue
					}
					// Unknown/unsupported type: attempt best-effort treat as regex
					if valStr != "" {
						re, err := regexp.Compile(valStr)
						if err == nil {
							sp.regexps = append(sp.regexps, compiledPattern{re: re, id: strings.TrimSpace(p.SignatureId), name: strings.TrimSpace(p.Name), assetType: strings.TrimSpace(p.AssetType), usage: strings.ToLower(strings.TrimSpace(p.Usage)), heuristic: p.Heuristic, role: strings.TrimSpace(p.Role), confidence: patternConfidence(p.Confidence)})
							prometheusPatternsCompiled.WithLabelValues("codescan", "regex").Inc()
						} else {
							logging.Logger.Warnw("unsupported pattern type or invalid regex", "signature", s.ID, "type", p.Type, "value", valStr, "error", err)
							prometheusCompileErrors.WithLabelValues("codescan", "regex").Inc()
						}
					}
				}
			} else {
				// Fallback: legacy newline-split patterns (keeps backwards compatibility)
				logging.Logger.Debugw("patternsJson parse failed; falling back to legacy parsing", "signature", s.ID, "error", err)
				for _, line := range strings.Split(s.PatternsJSON, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					if strings.HasPrefix(line, "manifest:") {
						sp.manifests = append(sp.manifests, strings.TrimSpace(strings.TrimPrefix(line, "manifest:")))
					} else {
						re, err := regexp.Compile(line)
						if err != nil {
							logging.Logger.Errorw("failed to compile regex", "signature", s.ID, "pattern", line, "error", err)
							prometheusCompileErrors.WithLabelValues("codescan", "regex").Inc()
							continue
						}
						sp.regexps = append(sp.regexps, compiledPattern{re: re, confidence: defaultPatternConfidence})
						prometheusPatternsCompiled.WithLabelValues("codescan", "regex").Inc()
					}
				}
			}
		}
		patterns = append(patterns, sp)
	}

	// Build a map of file -> detected language (basic extension-based detection)
	fileLang := make(map[string]string)
	relOf := make(map[string]string) // absolute path -> slash-separated path relative to root
	var filePaths []string
	// Ignore lists come only from mirasec itself (IgnoreDirs/IgnoreExts) and
	// built-in defaults. The scanned tree and the process cwd are untrusted: a
	// config.yaml there must never change what is scanned.
	ws, walkErr := WalkSourceWith(root, WalkOptions{ExcludeDirs: d.IgnoreDirs, ExcludeExts: d.IgnoreExts}, func(rel string, _ fs.DirEntry) error {
		path := filepath.Join(root, rel)
		filePaths = append(filePaths, path)
		relOf[path] = filepath.ToSlash(rel)
		fileLang[path] = LanguageOf(rel)
		return nil
	})
	d.WalkStats = ws
	if walkErr != nil {
		return nil, fmt.Errorf("walk %s: %w", root, walkErr)
	}

	writeFileLang := func() {
		if d.ArtifactDir == "" {
			return
		}
		if jb, jerr := json.MarshalIndent(fileLang, "", "  "); jerr == nil {
			_ = os.WriteFile(filepath.Join(d.ArtifactDir, "mirasec_file_languages.json"), jb, 0o644)
		}
	}
	// Build file path channel and worker pool for concurrent scanning
	fileCh := make(chan string, 256)
	var mu sync.Mutex
	var fileLangMu sync.RWMutex
	var dets []orderedDetection
	var dropped atomic.Int64
	// truncation aggregates the per-file cap hits for one log line per scan
	var trunc struct {
		patterns, files int
		examples        []string // "file:signature" for every pair, sorted for the log
	}
	covCounter := newCoverageCounter()
	// add appends a detection unless 4x the per-scan cap is reached (then it is
	// counted as dropped); the cap itself is applied after the walk, main first.
	add := func(od orderedDetection) {
		mu.Lock()
		defer mu.Unlock()
		if len(dets) >= 4*maxDetectionsPerScan {
			dropped.Add(1)
			return
		}
		dets = append(dets, od)
	}

	// advanced detection: if extension-based detection didn't find a language,
	// attempt content heuristics while scanning files. We update fileLang in-place
	// and rewrite the small mapping file for inspection (best-effort).

	// worker function
	// A panic in any worker is recovered, recorded, and stops the others; Detect
	// then returns it as an error (stack to the log only).
	ctx, stopAll := context.WithCancel(ctx)
	defer stopAll()
	var panicMu sync.Mutex
	var panicErr error
	worker := func(wg *sync.WaitGroup) {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logging.Logger.Errorw("codescan worker panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				panicMu.Lock()
				if panicErr == nil {
					panicErr = fmt.Errorf("internal error: %v", r)
				}
				panicMu.Unlock()
				stopAll()
			}
		}()
		for path := range fileCh {
			// allow cancellation
			select {
			case <-ctx.Done():
				return
			default:
			}
			prometheusFilesScanned.WithLabelValues("codescan").Inc()
			if scanFileHook != nil {
				scanFileHook(path)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				fileLangMu.RLock()
				ul := fileLang[path]
				fileLangMu.RUnlock()
				covCounter.add(ul, Scope(relOf[path]), "")
				continue
			}
			content := string(b)
			// content heuristics only for files without an extension (R9): an
			// unmapped extension stays "" and gets only generic signatures
			fileLangMu.RLock()
			fl := fileLang[path]
			fileLangMu.RUnlock()
			if fl == "" && filepath.Ext(path) == "" {
				if detected := detectLanguageAdvanced(path, content); detected != "" {
					fileLangMu.Lock()
					fileLang[path] = detected
					fileLangMu.Unlock()
					logging.Logger.Infow("advanced language detection used", "file", path, "language", detected)
				} else {
					logging.Logger.Debugw("advanced language detection inconclusive", "file", path)
				}
			}
			fileLangMu.RLock()
			finalLang := fileLang[path]
			fileLangMu.RUnlock()
			covCounter.add(finalLang, Scope(relOf[path]), content)
			lineIdx := newLazyLineIndex(content) // built at the first match
			hintSeen := map[string]bool{}
			var strGuard *stringGuard // the file's C/C++ string literals, shared by every skipInStrings signature
			// regex matches are buffered per file for the TLS post-pass
			var fileBuf []orderedDetection
			var truncSigs []string // signatures whose pattern hit the cap in this file
			for _, p := range patterns {
				logging.Logger.Debugw("evaluating file against signature", "signature", p.sig.ID, "file", path)
				// language filtering: skip signatures that target a different language
				fileLangMu.RLock()
				flang := fileLang[path]
				fileLangMu.RUnlock()
				if !languageCompatible(p.sig.Language, flang) {
					logging.Logger.Debugw("skipping signature due to language mismatch", "signature", p.sig.ID, "sigLang", p.sig.Language, "fileLang", flang, "file", path)
					continue
				}
				detLang := flang
				if detLang == "" {
					detLang = p.sig.Language
				}
				// check manifests (a hit never skips the regex patterns below)
				for _, m := range p.manifests {
					if strings.EqualFold(filepath.Base(path), m) || strings.Contains(content, m) {
						line, offset := 0, 0
						snippet := m
						if idx := strings.Index(content, m); idx >= 0 {
							line, offset = lineIdx.get().pos(idx)
							snippet = lineIdx.get().lineText(content, idx)
						}
						det := models.Detection{
							ID:            uuid.Must(uuid.NewV4()),
							ScanID:        uuid.Nil,
							Language:      detLang,
							DetectorName:  "codescan",
							ComponentName: p.sig.ID,
							Evidence: []models.Evidence{{
								File:      path,
								LineStart: line,
								LineEnd:   line,
								Offset:    offset,
								Snippet:   snippet,
							}},
							Confidence: defaultPatternConfidence,
							// a manifest or filename match says a file exists; it is never an asset
							Metadata: map[string]any{"signatureId": p.sig.ID, "hint": true, "scope": Scope(relOf[path])},
						}
						add(orderedDetection{det: det, sigID: p.sig.ID, pattern: -1})
						prometheusDetectionsFound.WithLabelValues("codescan", "manifest").Inc()
						prometheusDetectionsBySignature.WithLabelValues("codescan", p.sig.ID).Inc()
						logging.Logger.Debugw("codescan manifest match", "signature", p.sig.ID, "file", path, "manifest", m)
						break
					}
				}
				if len(p.regexps) > 0 && !hasAnyLiteral(content, p.prefilter, p.prefilterFold) {
					continue
				}
				// skipInStrings (C/C++ only): the file is lexed once, on first need
				var guard *stringGuard
				if p.skipInStrings && guardsStrings(detLang) {
					if strGuard == nil {
						strGuard = newStringGuard(content, rawStringsIn(detLang, path))
					}
					guard = strGuard
				}
				// every pattern is evaluated and every match is reported
				for ri, cp := range p.regexps {
					all := cp.re.FindAllStringSubmatchIndex(content, maxMatchesPerPattern+1)
					uncapped := false
					if guard != nil {
						if len(all) > maxMatchesPerPattern {
							// literal matches are dropped before the cap counts them
							all, uncapped = cp.re.FindAllStringSubmatchIndex(content, -1), true
						}
						all = guard.keep(all)
					}
					if len(all) > maxMatchesPerPattern {
						over := len(all) - maxMatchesPerPattern
						if !uncapped {
							over = len(cp.re.FindAllStringIndex(content, -1)) - maxMatchesPerPattern
						}
						dropped.Add(int64(over))
						all = all[:maxMatchesPerPattern]
						truncSigs = append(truncSigs, p.sig.ID)
					}
					for _, idxs := range all {
						compName := ""
						// prefer the first capture group as the detected component name when present
						if len(idxs) >= 4 && idxs[2] >= 0 {
							compName = strings.Join(strings.Fields(content[idxs[2]:idxs[3]]), " ")
						}
						if compName == "" {
							compName = cp.name
						}
						quoted := false
						switch cp.role {
						case "tls-context":
							compName = tlsKexDefault // the pattern's name and capture are ignored
						case "tls-groups":
							compName = ""
							if len(idxs) >= 4 && idxs[2] >= 0 {
								// raw: classifyTLSGroups drops comments (a // comment ends at
								// its newline) and collapses whitespace itself
								compName = content[idxs[2]:idxs[3]]
								quoted = isQuotedAt(content, idxs[2], idxs[3])
							}
						}
						// no capture and no name: the match is only a hint
						hint := compName == "" && cp.role == ""
						if hint {
							// hints are never reported: keep one per signature and file
							if hintSeen[p.sig.ID] {
								continue
							}
							hintSeen[p.sig.ID] = true
							compName = p.sig.ID
						}
						if isCommentLine(detLang, lineIdx.get(), content, idxs[0]) {
							continue
						}
						line, offset := lineIdx.get().pos(idxs[0])
						det := models.Detection{
							ID:            uuid.Must(uuid.NewV4()),
							ScanID:        uuid.Nil,
							Language:      detLang,
							DetectorName:  "codescan",
							ComponentName: compName,
							Evidence: []models.Evidence{{
								File:      path,
								LineStart: line,
								LineEnd:   line,
								Offset:    offset,
								Snippet:   lineIdx.get().lineText(content, idxs[0]),
							}},
							Confidence: cp.confidence,
						}
						det.Metadata = map[string]any{"signatureId": p.sig.ID, "scope": ScopeAt(relOf[path], detLang, content, idxs[0])}
						if cp.id != "" {
							det.Metadata["patternId"] = cp.id
						}
						if cp.assetType != "" {
							det.Metadata["assetType"] = cp.assetType
						}
						if cp.usage != "" {
							det.Metadata["usage"] = cp.usage
						}
						if cp.heuristic {
							det.Metadata["heuristic"] = true
						}
						if cp.role != "" {
							det.Metadata["role"] = cp.role
						}
						if hint {
							det.Metadata["hint"] = true
						}
						if quoted {
							det.Metadata["tlsQuoted"] = true
						}
						fileBuf = append(fileBuf, orderedDetection{det: det, sigID: p.sig.ID, pattern: ri})
						prometheusDetectionsFound.WithLabelValues("codescan", "regex").Inc()
						prometheusDetectionsBySignature.WithLabelValues("codescan", p.sig.ID).Inc()
						logging.Logger.Debugw("codescan regex match", "signature", p.sig.ID, "file", path, "regex", cp.re.String(), "detected", compName, "line", line, "offset", offset)
					}
				}
			}
			if len(truncSigs) > 0 {
				// one pair per (file, signature), however many of its patterns hit the cap
				sort.Strings(truncSigs)
				truncSigs = slices.Compact(truncSigs)
				mu.Lock()
				trunc.patterns += len(truncSigs)
				trunc.files++
				for _, id := range truncSigs {
					trunc.examples = append(trunc.examples, relOf[path]+":"+id)
				}
				mu.Unlock()
			}
			for _, od := range applyTLSRoles(fileBuf, finalLang, content) {
				add(od)
			}
		}
	}

	// start workers
	numWorkers := d.NumWorkers
	if numWorkers <= 0 {
		numWorkers = runtime.NumCPU()
	}
	var wg sync.WaitGroup
	wg.Add(numWorkers)
	for i := 0; i < numWorkers; i++ {
		go worker(&wg)
	}

	// send discovered files to channel
	go func() {
		defer close(fileCh)
		for _, p := range filePaths {
			select {
			case <-ctx.Done():
				return
			case fileCh <- p:
			}
		}
	}()
	wg.Wait()

	if panicErr != nil {
		return nil, panicErr
	}
	// a cancelled job is a failed job: never return a partial result as success
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// persist the mapping once, after content heuristics have settled (best-effort)
	writeFileLang()

	// the per-scan cap keeps main first, then test, then vendored matches
	if len(dets) > maxDetectionsPerScan {
		rank := func(od orderedDetection) int {
			switch od.det.Metadata["scope"] {
			case ScopeMain:
				return 0
			case ScopeTest:
				return 1
			}
			return 2
		}
		sort.SliceStable(dets, func(i, j int) bool { return rank(dets[i]) < rank(dets[j]) })
		dropped.Add(int64(len(dets) - maxDetectionsPerScan))
		dets = dets[:maxDetectionsPerScan]
	}
	d.WalkStats.DroppedMatches = int(dropped.Load())
	d.WalkStats.TruncatedPatterns, d.WalkStats.TruncatedFiles = trunc.patterns, trunc.files
	if trunc.patterns > 0 {
		sort.Strings(trunc.examples)
		trunc.examples = slices.Compact(trunc.examples)
		logging.Logger.Warnw("codescan match limit reached",
			"patterns", trunc.patterns, "files", trunc.files, "dropped", d.WalkStats.DroppedMatches,
			"limit", maxMatchesPerPattern, "examples", trunc.examples[:min(len(trunc.examples), truncExamples)])
	}
	// coverage keys on the public-key tag of every loaded source-code signature
	d.Coverage = buildCoverage(covCounter.by, sigs, d.WalkStats.DroppedMatches)
	// A deliberate user exclusion does not make the scan incomplete, but it
	// must be visible wherever coverage is shown.
	if n := d.WalkStats.SkippedExcluded; n > 0 {
		dirs, exts, err := config.NormalizeExcludes(d.IgnoreDirs, d.IgnoreExts)
		if err != nil {
			dirs, exts = d.IgnoreDirs, d.IgnoreExts
		}
		d.Coverage.Reasons = append(d.Coverage.Reasons, fmt.Sprintf("user exclusions skipped %d files: dirs %v, exts %v", n, dirs, exts))
	}
	if len(d.WalkStats.UnmatchedExcludes) > 0 {
		logging.Logger.Warnw("codescan exclusions matched nothing", "exclusions", d.WalkStats.UnmatchedExcludes)
	}
	// workers finish in any order: sort so that equal scans give equal output
	sort.SliceStable(dets, func(i, j int) bool {
		a, b := dets[i], dets[j]
		ea, eb := a.det.Evidence[0], b.det.Evidence[0]
		if ea.File != eb.File {
			return ea.File < eb.File
		}
		if ea.LineStart != eb.LineStart {
			return ea.LineStart < eb.LineStart
		}
		if ea.Offset != eb.Offset {
			return ea.Offset < eb.Offset
		}
		if a.sigID != b.sigID {
			return a.sigID < b.sigID
		}
		return a.pattern < b.pattern
	})
	out := make([]models.Detection, len(dets))
	for i, od := range dets {
		out[i] = od.det
	}
	return out, nil
}

// signaturePage is the page size when loading signatures (all are loaded).
const signaturePage = 500

// maxMatchesPerPattern caps matches per pattern per file; the excess is counted
// in WalkStats.DroppedMatches.
const maxMatchesPerPattern = 200

// truncExamples is how many file:signature pairs the truncation log line names.
const truncExamples = 5

// maxDetectionsPerScan caps the detections of one scan (a variable so tests can
// lower it); further matches are counted in WalkStats.DroppedMatches.
var maxDetectionsPerScan = 50000

// defaultPatternConfidence applies when a pattern sets no confidence.
const defaultPatternConfidence = 0.5

// maxSnippetRunes caps an evidence snippet.
const maxSnippetRunes = 200

// compiledPattern is one compiled regex of a signature with its own attributes.
type compiledPattern struct {
	re         *regexp.Regexp
	id         string  // the pattern's own signatureId, when set
	name       string  // component name for patterns without a capture group
	assetType  string  // optional asset type (algorithm, library, ...)
	usage      string  // signature | key_exchange | encryption | hash | mac | rng | kdf
	heuristic  bool    // name-matched custom code
	role       string  // tls-context | tls-groups
	confidence float64 // 0..1
}

func patternConfidence(c *float64) float64 {
	if c == nil || *c < 0 || *c > 1 {
		return defaultPatternConfidence
	}
	return *c
}

// orderedDetection carries the sort keys of a detection.
type orderedDetection struct {
	det     models.Detection
	sigID   string
	pattern int
}

// lazyLineIndex builds a file's line index at the first match, so files
// without matches never pay for it.
type lazyLineIndex struct {
	content string
	idx     lineIndex
	built   bool
}

func newLazyLineIndex(content string) *lazyLineIndex { return &lazyLineIndex{content: content} }

func (l *lazyLineIndex) get() lineIndex {
	if !l.built {
		l.idx, l.built = newLineIndex(l.content), true
	}
	return l.idx
}

// newLineIndex indexes the newline positions of content once per file so that
// many matches in one file stay linear.
type lineIndex struct{ nl []int }

func newLineIndex(content string) lineIndex {
	var nl []int
	for i := 0; i < len(content); i++ {
		if content[i] == '\n' {
			nl = append(nl, i)
		}
	}
	return lineIndex{nl: nl}
}

// pos returns the 1-based line and column of byte index idx.
func (l lineIndex) pos(idx int) (line, col int) {
	n := sort.SearchInts(l.nl, idx) // newlines strictly before idx
	if n == 0 {
		return 1, idx + 1
	}
	return n + 1, idx - l.nl[n-1]
}

// lineText returns the trimmed source line containing byte index idx. A line
// longer than maxSnippetRunes bytes is cut to a byte window centred on idx (so
// the match start stays inside), and the result is valid UTF-8 with at most
// maxSnippetRunes runes. It never converts the whole line to runes.
func (l lineIndex) lineText(content string, idx int) string {
	start, end := l.lineBounds(content, idx)
	lo, hi := start, end
	if hi-lo > maxSnippetRunes {
		lo = max(start, idx-maxSnippetRunes/2)
		hi = min(end, lo+maxSnippetRunes)
		lo = max(start, hi-maxSnippetRunes)
	}
	return strings.TrimSpace(strings.ToValidUTF8(content[lo:hi], ""))
}

// isCommentLine reports whether the line holding idx starts (after leading
// whitespace) with a comment marker of the file's language: "//", "/*" or a
// block-comment continuation ("* ", "*/" or a lone "*") for C-like languages,
// "#" for scripting languages. Line prefixes only: trailing comments and block
// comment interiors without a leading "*" are not recognised.
func isCommentLine(lang string, l lineIndex, content string, idx int) bool {
	var slash, hash bool
	switch strings.ToLower(lang) {
	case "java", "kotlin", "scala", "groovy", "go", "c", "cpp", "rust", "javascript", "typescript", "csharp", "swift", "php":
		slash = true
	case "python", "ruby", "shell", "yaml":
		hash = true
	default:
		return false
	}
	start, end := l.lineBounds(content, idx)
	t := strings.TrimLeft(content[start:end], " \t")
	// PHP also accepts "#" comments, but "#[" opens a PHP 8 attribute.
	if slash && strings.EqualFold(lang, "php") && strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "#[") {
		return true
	}
	if hash {
		return strings.HasPrefix(t, "#")
	}
	if slash {
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") {
			return true
		}
		if strings.HasPrefix(t, "*") {
			return len(t) == 1 || t[1] == ' ' || t[1] == '\t' || t[1] == '/' || t[1] == '\r'
		}
	}
	return false
}

// lineBounds returns the byte range [start, end) of the line containing idx.
func (l lineIndex) lineBounds(content string, idx int) (start, end int) {
	n := sort.SearchInts(l.nl, idx)
	if n > 0 {
		start = l.nl[n-1] + 1
	}
	end = len(content)
	if n < len(l.nl) {
		end = l.nl[n]
	}
	return start, end
}

// compileSignatureRegex composes regex flags based on signature tags.
// If the signature includes tags like "case-insensitive" or "ci", the
// compiled regexp will include the `i` flag. If it includes "dotall" or
// "multiline" or "s", the `s` flag will be enabled so `.` matches newlines.
func compileSignatureRegex(pattern string, s store.Signature) (*regexp.Regexp, error) {
	// if pattern already includes inline flags, trust it as-is
	if strings.HasPrefix(pattern, "(?") {
		return regexp.Compile(pattern)
	}
	// Build a set of effective flags from tags and metadata. Accept explicit
	// 'flags:<list>' tags, common names like 'case-insensitive', and a
	// metadata key `flags` which may be a string like "i,s" or an array.
	flagSet := map[rune]bool{}
	// helper to add single-letter flags if valid
	addFlag := func(r rune) {
		if r == 'i' || r == 'm' || r == 's' {
			flagSet[r] = true
		}
	}

	// parse tags
	for _, t := range s.Tags {
		tt := strings.ToLower(strings.TrimSpace(t))
		if tt == "case-insensitive" || tt == "ci" || tt == "insensitive" {
			addFlag('i')
			continue
		}
		if tt == "dotall" || tt == "s" || tt == "dot" {
			addFlag('s')
			continue
		}
		if tt == "multiline" || tt == "m" {
			addFlag('m')
			continue
		}
		// support tags like "flags:i,s"
		if strings.HasPrefix(tt, "flags:") {
			vf := strings.TrimPrefix(tt, "flags:")
			for _, ch := range strings.Split(vf, ",") {
				ch = strings.TrimSpace(ch)
				if ch == "i" || ch == "m" || ch == "s" {
					addFlag(rune(ch[0]))
				}
			}
		}
	}

	// parse metadata flags if provided
	if s.Metadata != nil {
		if raw, ok := s.Metadata["flags"]; ok {
			switch v := raw.(type) {
			case string:
				for _, ch := range strings.Split(v, ",") {
					ch = strings.TrimSpace(ch)
					if ch == "i" || ch == "m" || ch == "s" {
						addFlag(rune(ch[0]))
					}
				}
			case []any:
				for _, el := range v {
					if sstr, ok := el.(string); ok {
						sstr = strings.TrimSpace(strings.ToLower(sstr))
						if sstr == "i" || sstr == "m" || sstr == "s" {
							addFlag(rune(sstr[0]))
						}
					}
				}
			}
		}
	}

	// auto-enable dotall when pattern contains a literal newline
	if strings.Contains(pattern, "\n") {
		addFlag('s')
	}

	// compose inline flag prefix (ordered i, m, s)
	var flagsBuilder strings.Builder
	for _, r := range []rune{'i', 'm', 's'} {
		if flagSet[r] {
			flagsBuilder.WriteRune(r)
		}
	}
	flags := flagsBuilder.String()
	if flags != "" {
		pattern = "(?" + flags + ")" + pattern
	}
	return regexp.Compile(pattern)
}

// signaturePrefilter returns the signature's "prefilter" literals from its rule
// document (empty when absent).
func signaturePrefilter(s store.Signature) []string {
	if s.RuleJSON == "" {
		return nil
	}
	var doc struct {
		Prefilter []string `json:"prefilter"`
	}
	if json.Unmarshal([]byte(s.RuleJSON), &doc) != nil {
		return nil
	}
	return doc.Prefilter
}

// signatureSkipInStrings reports the signature-level "skipInStrings" flag: in a
// C or C++ file, a match whose start lies inside a string literal is dropped.
func signatureSkipInStrings(s store.Signature) bool {
	if s.RuleJSON == "" {
		return false
	}
	var doc struct {
		SkipInStrings bool `json:"skipInStrings"`
	}
	if json.Unmarshal([]byte(s.RuleJSON), &doc) != nil {
		return false
	}
	return doc.SkipInStrings
}

// hasAnyLiteral reports whether content contains one of lits (ignoring case
// when fold is set); an empty list means "no filter" and is always true.
func hasAnyLiteral(content string, lits []string, fold bool) bool {
	if len(lits) == 0 {
		return true
	}
	if fold {
		content = strings.ToLower(content)
	}
	for _, l := range lits {
		if fold {
			l = strings.ToLower(l)
		}
		if l != "" && strings.Contains(content, l) {
			return true
		}
	}
	return false
}

// signatureCaseInsensitive reports whether the signature's patterns compile
// with the i flag (tags or metadata), asked of compileSignatureRegex itself so
// the two can never disagree.
func signatureCaseInsensitive(s store.Signature) bool {
	re, err := compileSignatureRegex("a", s)
	return err == nil && re.MatchString("A")
}

// isQuotedAt reports whether content[start:end] is a string literal: it starts
// with a quote or sits directly after one.
func isQuotedAt(content string, start, end int) bool {
	const quotes = "\"'`"
	if start < end && strings.IndexByte(quotes, content[start]) >= 0 {
		return true
	}
	return start > 0 && strings.IndexByte(quotes, content[start-1]) >= 0
}
