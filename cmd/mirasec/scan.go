package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/profile"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func init() {
	register("scan", command{
		Summary: "scan source code or a TLS endpoint and print a CBOM",
		Run:     runScan,
	})
}

const scanUsageFmt = `usage:
  mirasec scan source <path|git-url> [--branch B] [flags]
  mirasec scan endpoint <host:port> [--sni S] [flags]

flags (all scans):
  --format F        cbom (default, CycloneDX CBOM) or sarif (SARIF 2.1.0, source scans only)
  --out FILE        write the output to FILE instead of stdout
  --force           overwrite --out if it exists
  --profile ID      show the deadline each finding has under a jurisdiction profile (%s)
  --timeout D       give up after D (default 30m)
  --fail-on W       (source) any (default): exit 1 on a vulnerable finding in any scope; main: exit 1 only
                    for findings in main scope (test and vendored findings are still reported)
  --exclude-dir N   (source) skip directories named N at any depth; repeatable, adds to config scan.excludeDirs
  --exclude-ext E   (source) skip files ending in E (".pb.go", "txt"); repeatable, adds to config scan.excludeExts
  --data-dir DIR    database directory
  --config FILE     config file

exit codes: 0 no vulnerable findings and coverage complete, 1 vulnerable findings (any scope, or main with --fail-on main),
  2 usage error, failure or timeout, 3 no vulnerable findings but coverage incomplete
  (a language in the scan has no public-key rules, or matches were dropped: not a clean result)`

var scanUsage = fmt.Sprintf(scanUsageFmt, strings.Join(profile.IDs(), ", "))

// configInsideTree reports whether the config file lies inside the scan root.
func configInsideTree(cfgFile, root string) bool {
	if cfgFile == "" {
		return false
	}
	abs := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		if r, err := filepath.Abs(p); err == nil {
			p = r
		}
		return p
	}
	rel, err := filepath.Rel(abs(root), abs(cfgFile))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// listFlag is a repeatable string flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// parseInterspersed parses flags that may appear before or after positionals.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func isGitURL(s string) bool {
	return strings.Contains(s, "://") || strings.HasPrefix(s, "git@")
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, scanUsage)
		return 2
	}
	kind, rest := args[0], args[1:]
	if kind == "-h" || kind == "--help" {
		_, _ = fmt.Fprintln(stdout, scanUsage)
		return 0
	}
	if kind != "source" && kind != "endpoint" {
		if kind == "network" {
			_, _ = fmt.Fprintln(stderr, "mirasec: network scanning is not available in this version")
		} else {
			_, _ = fmt.Fprintf(stderr, "mirasec: unknown scan type %q\n", kind)
		}
		_, _ = fmt.Fprintln(stderr, scanUsage)
		return 2
	}

	var cf commonFlags
	fs := flag.NewFlagSet("scan "+kind, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf.bind(fs)
	format := fs.String("format", "cbom", "output format: cbom or sarif (sarif: source scans only)")
	out := fs.String("out", "", "write the output to this file instead of stdout")
	force := fs.Bool("force", false, "overwrite --out if it exists")
	timeout := fs.Duration("timeout", 30*time.Minute, "give up after this long")
	branch := fs.String("branch", "", "git branch (source scans of a git URL)")
	profID := fs.String("profile", "", "deadline profile id: "+strings.Join(profile.IDs(), ", "))
	failOn := fs.String("fail-on", "any", "exit 1 on vulnerable findings in any scope (any) or in main scope only (main); source scans")
	sni := fs.String("sni", "", "TLS server name (endpoint scans)")
	fs.Var((*listFlag)(&cf.ExcludeDirs), "exclude-dir", "skip directories with this exact, case-sensitive name (source scans, repeatable)")
	fs.Var((*listFlag)(&cf.ExcludeExts), "exclude-ext", "skip files with this extension (source scans, repeatable)")
	pos, err := parseInterspersed(fs, rest)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) != 1 {
		_, _ = fmt.Fprintf(stderr, "mirasec: scan %s needs exactly one target\n%s\n", kind, scanUsage)
		return 2
	}
	target := pos[0]
	if *format != "cbom" && *format != "sarif" {
		_, _ = fmt.Fprintf(stderr, "mirasec: unknown --format %q (want cbom or sarif)\n", *format)
		return 2
	}
	if *failOn != "any" && *failOn != "main" {
		_, _ = fmt.Fprintf(stderr, "mirasec: unknown --fail-on %q (want any or main)\n", *failOn)
		return 2
	}
	if kind != "source" && *failOn == "main" {
		_, _ = fmt.Fprintln(stderr, "mirasec: --fail-on main only applies to source scans (endpoint findings have no scope)")
		return 2
	}
	if kind != "source" && (len(cf.ExcludeDirs) > 0 || len(cf.ExcludeExts) > 0) {
		_, _ = fmt.Fprintln(stderr, "mirasec: --exclude-dir and --exclude-ext only apply to source scans")
		return 2
	}
	for _, v := range cf.ExcludeDirs {
		if strings.TrimSpace(v) == "" {
			_, _ = fmt.Fprintln(stderr, "mirasec: --exclude-dir needs a directory name")
			return 2
		}
	}
	for _, v := range cf.ExcludeExts {
		if strings.TrimSpace(v) == "" {
			_, _ = fmt.Fprintln(stderr, "mirasec: --exclude-ext needs an extension")
			return 2
		}
	}
	if _, _, err := config.NormalizeExcludes(cf.ExcludeDirs, cf.ExcludeExts); err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec: %v\n", err)
		return 2
	}
	if *format == "sarif" && kind != "source" {
		_, _ = fmt.Fprintln(stderr, "mirasec: --format sarif is only available for source scans")
		return 2
	}

	var prof *profile.Profile
	if *profID != "" {
		p, err := profile.Get(*profID)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "mirasec: %v\n", err)
			return 2
		}
		prof = &p
	}

	if *out != "" && !*force {
		if _, err := os.Stat(*out); err == nil {
			_, _ = fmt.Fprintf(stderr, "mirasec: %s exists; use --force to overwrite\n", *out)
			return 2
		}
	}
	a, err := cf.newApp(ctx, scan.DispatchInline)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec: %v\n", err)
		return 2
	}
	defer func() { _ = a.Close() }()
	if kind == "source" && !isGitURL(target) && configInsideTree(a.ConfigFile, target) {
		_, _ = fmt.Fprintf(stderr, "mirasec: warning: config file %s is inside the scanned tree; it applies to this scan, so check it is yours\n", a.ConfigFile)
		logging.Logger.Warnw("config file inside the scanned tree", "config", a.ConfigFile, "root", target)
	}

	var id uuid.UUID
	if kind == "source" {
		req := app.SourceScanRequest{Branch: *branch}
		if isGitURL(target) {
			req.GitURL = target
		} else {
			req.Path = target
		}
		id, err = a.ScanSource(ctx, req)
	} else {
		id, err = a.ScanEndpoint(ctx, target, *sni)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec: %v\n", err)
		return 2
	}

	job, err := a.Wait(ctx, id, *timeout, func(ev models.ProgressEvent) {
		if ev.Type == "scan.progress" {
			_, _ = fmt.Fprintln(stderr, progressLine(ev))
		}
	})
	if err != nil {
		a.Cancel(id)
		_, _ = fmt.Fprintf(stderr, "mirasec: %v\n", err)
		return 2
	}
	if job.Status != models.ScanStatusCompleted && job.Status != models.ScanStatusFailed {
		a.Cancel(id)
		_, _ = fmt.Fprintf(stderr, "mirasec: scan %s timed out after %s\n", id, *timeout)
		return 2
	}
	sum, err := a.Summary(ctx, id)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec: %v\n", err)
		return 2
	}
	if job.Status == models.ScanStatusFailed {
		_, _ = fmt.Fprintf(stderr, "mirasec: scan %s failed: %s\n", id, sum.Error)
		return 2
	}

	var doc []byte
	if *format == "sarif" {
		doc, err = sarifDocument(ctx, a, id, sarifRoot(target), stderr, prof, sum)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "mirasec: %v\n", err)
			return 2
		}
	} else {
		env, err := a.CBOMForScan(ctx, id)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "mirasec: %v\n", err)
			return 2
		}
		doc, err = json.MarshalIndent(env.CycloneDX, "", "  ")
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "mirasec: encode CBOM: %v\n", err)
			return 2
		}
		doc = append(doc, '\n')
	}
	if *out != "" {
		if err := writeFileAtomic(*out, doc); err != nil {
			_, _ = fmt.Fprintf(stderr, "mirasec: write %s: %v\n", *out, err)
			return 2
		}
	} else if _, err := stdout.Write(doc); err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec: write stdout: %v\n", err)
		return 2
	}
	writeSummaryProfile(stderr, sum, prof)
	if *failOn == "main" && sum.ByScope["main"] == 0 && sum.Vulnerable > 0 {
		_, _ = fmt.Fprintf(stderr, "--fail-on main: %d vulnerable finding(s) in test/vendored scope did not fail the gate\n", sum.Vulnerable)
	}
	return scanExitCode(sum, *failOn)
}

// scanExitCode maps a finished scan to the exit code. With failOn "main" only
// vulnerable findings in main scope exit 1; the rest are reported, and the
// result then follows coverage (3 when incomplete, else 0).
func scanExitCode(sum *app.ScanSummary, failOn string) int {
	vuln, result := sum.Vulnerable, sum.Result
	if failOn == "main" {
		vuln = sum.ByScope["main"]
		if vuln == 0 && sum.Vulnerable > 0 {
			result = scanner.Result(0, sum.Coverage)
		}
	}
	switch {
	case vuln > 0:
		return 1
	case result == scanner.ResultIncomplete:
		return 3
	}
	return 0
}

// writeFileAtomic writes via a temp file in the same directory, then renames.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".mirasec-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func progressLine(ev models.ProgressEvent) string {
	if m, _ := ev.Payload["message"].(string); m != "" {
		return "progress: " + m
	}
	b, _ := json.Marshal(ev.Payload)
	return "progress: " + string(b)
}

func writeSummary(w io.Writer, s *app.ScanSummary) { writeSummaryProfile(w, s, nil) }

// writeSummaryProfile writes the summary; with a profile it adds one scope line
// and a deadline per finding.
func writeSummaryProfile(w io.Writer, s *app.ScanSummary, prof *profile.Profile) {
	_, _ = fmt.Fprintf(w, "scan %s %s: %d vulnerable finding(s)", s.ScanID, strings.ToLower(s.Status), s.Vulnerable)
	if len(s.ByPriority) > 0 {
		keys := make([]string, 0, len(s.ByPriority))
		for k := range s.ByPriority {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, s.ByPriority[k]))
		}
		_, _ = fmt.Fprintf(w, " (%s)", strings.Join(parts, ", "))
	}
	if s.DroppedMatches > 0 {
		_, _ = fmt.Fprintf(w, "; %d matches dropped at the scan caps", s.DroppedMatches)
		if s.TruncatedPatterns > 0 {
			_, _ = fmt.Fprintf(w, " (%d patterns capped in %d files)", s.TruncatedPatterns, s.TruncatedFiles)
		}
	}
	_, _ = fmt.Fprintln(w)
	if s.Result != "" {
		_, _ = fmt.Fprintf(w, "result: %s\n", s.Result)
	}
	if len(s.ByScope) > 0 {
		_, _ = fmt.Fprintf(w, "by scope: main=%d test=%d vendored=%d\n", s.ByScope["main"], s.ByScope["test"], s.ByScope["vendored"])
	}
	if s.ExcludedFiles > 0 {
		_, _ = fmt.Fprintf(w, "exclusions: %d files skipped (dirs %v, exts %v)\n", s.ExcludedFiles, s.ExcludeDirs, s.ExcludeExts)
	}
	if len(s.UnmatchedExcludes) > 0 {
		_, _ = fmt.Fprintf(w, "exclusions matched nothing: %s\n", strings.Join(s.UnmatchedExcludes, ", "))
	}
	writeCoverage(w, s.Coverage)
	if prof != nil {
		_, _ = fmt.Fprintf(w, "profile %s (%s): %s\n", prof.ID, prof.Instrument, prof.Scope)
	}
	for _, f := range s.Top {
		line := fmt.Sprintf("  [%s] %s at %s: %s", f.Priority, f.Asset, f.Location, f.Reason)
		if f.RecommendedTarget != "" {
			line += " -> " + f.RecommendedTarget
		}
		if prof != nil {
			if d, inst, ok := prof.DeadlineFor(profile.Subject{Asset: f.Asset, Usage: f.Usage, Reason: f.Reason}); ok {
				line += fmt.Sprintf("; deadline: %s (%s)", d, inst)
			} else {
				line += "; no deadline in " + prof.ID
			}
		}
		if f.Heuristic {
			line += " (heuristic)"
		}
		_, _ = fmt.Fprintln(w, line)
	}
}

// writeCoverage prints the coverage block: overall, one line per source
// language, then the reasons.
func writeCoverage(w io.Writer, c *scanner.Coverage) {
	if c == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "coverage: %s\n", c.Overall)
	for _, l := range c.Languages {
		line := fmt.Sprintf("  %s  %d files  public-key rules: ", l.Language, l.Files)
		if l.PublicKeyRules {
			line += "yes  packs: " + strings.Join(l.RulePacks, ",")
		} else {
			line += "no"
		}
		_, _ = fmt.Fprintln(w, line)
	}
	for _, r := range c.Reasons {
		_, _ = fmt.Fprintf(w, "  - %s\n", r)
	}
}
