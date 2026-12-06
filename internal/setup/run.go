package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// ErrUnknownHarness is returned for an id that is not in the registry.
var ErrUnknownHarness = errors.New("unknown harness")

func jsonArray(items []string) (string, error) {
	var parts []string
	for _, s := range items {
		parts = append(parts, string(quote(s)))
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

// entryJSON builds the server entry: [type,] command, args, extras.
func entryJSON(t Target, command string, args []string) []byte {
	arr, _ := jsonArray(args)
	o := object{}
	if t.Type != "" {
		o = append(o, member{"type", quote(t.Type)})
	}
	o = append(o, member{"command", quote(command)}, member{"args", json.RawMessage(arr)})
	o = append(o, t.Extra...)
	return o.render()
}

func jsonSnippet(root []string) func(string, []string) string {
	return func(c string, a []string) string {
		t := Target{Root: root}
		return renderSnippet(t, c, a)
	}
}

func renderSnippet(t Target, c string, a []string) string {
	if t.Snippet != nil {
		return t.Snippet(c, a)
	}
	switch t.Format {
	case fmtTOML:
		return tomlBlock(c, a)
	default:
		doc, _, err := setJSON(nil, t.Root, mirasecName, entryJSON(t, c, a), false)
		if err != nil {
			return ""
		}
		return strings.TrimRight(string(doc), "\n")
	}
}

func tomlBlock(c string, a []string) string {
	arr, _ := jsonArray(a)
	return "[mcp_servers.mirasec]\ncommand = " + string(quote(c)) + "\nargs = " + arr + "\nstartup_timeout_sec = 60\ntool_timeout_sec = 120\n"
}

func readIfExists(path string) ([]byte, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	return b, err == nil, err
}

type outcome string

const (
	outConfigured outcome = "configured"
	outAlready    outcome = "already configured"
	outWould      outcome = "would configure"
	outManual     outcome = "manual"
	outSkipped    outcome = "skipped"
	outError      outcome = "error"
)

func printManual(out io.Writer, id, reason string, t Target, c string, a []string) {
	_, _ = fmt.Fprintf(out, "%s: manual - %s\n", id, reason)
	if t.Path != "" {
		_, _ = fmt.Fprintf(out, "  config file: %s\n", t.Path)
	}
	if s := renderSnippet(t, c, a); s != "" {
		_, _ = fmt.Fprintf(out, "  add this:\n%s\n", indent(s, "    "))
	}
}

func indent(s, p string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = p + l
	}
	return strings.Join(lines, "\n")
}

// configureMCP registers mirasec in one harness's config file.
func configureMCP(id string, t Target, opt Options, goos string, out io.Writer) (outcome, error) {
	c, a := opt.command(goos)
	if t.Unsupported != "" {
		return outSkipped, fmt.Errorf("%s: %s", id, t.Unsupported)
	}
	if t.Manual != "" {
		printManual(out, id, t.Manual, t, c, a)
		return outManual, nil
	}
	old, existed, err := readIfExists(t.Path)
	if err != nil {
		return outError, fmt.Errorf("%s: %w", id, err)
	}
	var next []byte
	switch t.Format {
	case fmtTOML:
		doc, st, terr := setTOML(string(old), tomlBlock(c, a), opt.Force)
		if errors.Is(terr, ErrManualTOML) {
			printManual(out, id, terr.Error(), t, c, a)
			return outManual, nil
		}
		if terr != nil {
			return outError, fmt.Errorf("%s: %w", id, terr)
		}
		if st == stateExists {
			_, _ = fmt.Fprintf(out, "%s: already configured (%s); use --force to replace it\n", id, t.Path)
			return outAlready, nil
		}
		next = []byte(doc)
	default:
		doc, st, jerr := setJSON(old, t.Root, mirasecName, entryJSON(t, c, a), opt.Force)
		if errors.Is(jerr, ErrNotStrictJSON) {
			printManual(out, id, t.Path+" contains comments, trailing commas or invalid JSON, so it was not edited", t, c, a)
			return outManual, nil
		}
		if jerr != nil {
			return outError, fmt.Errorf("%s: %s: %w", id, t.Path, jerr)
		}
		if st == stateExists {
			_, _ = fmt.Fprintf(out, "%s: already configured (%s); use --force to replace it\n", id, t.Path)
			return outAlready, nil
		}
		next = doc
	}
	if existed && bytes.Equal(next, old) {
		_, _ = fmt.Fprintf(out, "%s: already configured (%s)\n", id, t.Path)
		return outAlready, nil
	}
	if opt.DryRun {
		from := t.Path
		if !existed {
			from = "/dev/null"
		}
		_, _ = fmt.Fprintf(out, "%s: would configure %s\n%s", id, t.Path, unifiedDiff(from, t.Path, string(old), string(next)))
		return outWould, nil
	}
	bak, err := writeFile(t.Path, next, 0o600, 0o700, t.Dir, old, existed)
	if err != nil {
		return outError, fmt.Errorf("%s: %w", id, err)
	}
	if bak != "" {
		_, _ = fmt.Fprintf(out, "%s: configured %s (backup: %s)\n", id, t.Path, bak)
	} else {
		_, _ = fmt.Fprintf(out, "%s: configured %s\n", id, t.Path)
	}
	return outConfigured, nil
}

// installSkills copies the embedded skills into dir. Existing identical files
// are left alone; locally modified ones are kept unless force is set.
func installSkills(skills fs.FS, dir string, opt Options, env Env, out io.Writer) error {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	var files []string
	err := fs.WalkDir(skills, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, f := range files {
		data, err := fs.ReadFile(skills, f)
		if err != nil {
			return err
		}
		dest := joinPath(dir, f)
		cur, existed, err := readIfExists(dest)
		if err != nil {
			return err
		}
		switch {
		case existed && bytes.Equal(cur, data):
			_, _ = fmt.Fprintf(out, "skills: unchanged %s\n", dest)
		case existed && !opt.Force:
			_, _ = fmt.Fprintf(out, "skills: skipped (modified locally) %s differs from the bundled version (use --force to replace)\n", dest)
		case opt.DryRun:
			_, _ = fmt.Fprintf(out, "skills: would install %s\n", dest)
		default:
			verb := "installed"
			if existed {
				bak := joinPath(env.cacheDir(), "mirasec", "skill-backups", stamp, f)
				if _, err := writeFileOpt(bak, cur, 0o600, 0o700, "", nil, false, false); err != nil {
					return fmt.Errorf("backing up %s: %w", dest, err)
				}
				verb = "updated (previous version saved in " + bak + ")"
			}
			if _, err := writeFileOpt(dest, data, 0o644, 0o755, "", cur, existed, false); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "skills: %s %s\n", verb, dest)
		}
	}
	return nil
}

func applyOne(env Env, skills fs.FS, id string, opt Options, out io.Writer, doneDirs map[string]bool) (outcome, error) {
	h, err := find(id)
	if err != nil {
		return outError, err
	}
	res, err := configureMCP(id, h.target(env, opt.Scope), opt, env.GOOS, out)
	if err != nil {
		return res, err
	}
	if !opt.NoSkills && res != outSkipped {
		if dir := h.skills(env, opt.Scope); dir != "" && !doneDirs[dir] {
			doneDirs[dir] = true
			if id == "claude-code" {
				_, _ = fmt.Fprintln(out, "note: the mirasec Claude Code plugin ships these skills too; skip them with --no-skills if you use it")
			}
			if err := installSkills(skills, dir, opt, env, out); err != nil {
				return res, fmt.Errorf("%s: skills: %w", id, err)
			}
		}
	}
	return res, nil
}

func detected(t Target) bool {
	for _, p := range t.Detect {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// Apply configures one harness (id) or every installed auto harness ("all").
func Apply(env Env, skills fs.FS, id string, opt Options, out io.Writer) error {
	if opt.Scope == "" {
		opt.Scope = ScopeUser
	}
	if opt.Launcher == "" {
		opt.Launcher = LauncherNPX
	}
	if opt.Launcher == LauncherBinary && opt.Executable == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		opt.Executable = exe
	}
	done := map[string]bool{}
	if id != "all" {
		_, err := applyOne(env, skills, id, opt, out, done)
		return err
	}
	type row struct{ id, result string }
	var rows []row
	var failed []string
	handled := map[string]outcome{} // config path -> result, for harnesses sharing one file
	for _, h := range harnesses {
		t := h.target(env, opt.Scope)
		switch {
		case t.Unsupported != "":
			rows = append(rows, row{h.id, "n/a for this scope"})
		case t.Manual != "":
			rows = append(rows, row{h.id, "manual only: run `mirasec setup " + h.id + "`"})
		case !detected(t):
			rows = append(rows, row{h.id, "not detected"})
		case handled[t.Path] != "":
			rows = append(rows, row{h.id, string(handled[t.Path]) + " (shared " + t.Path + ")"})
		default:
			res, err := applyOne(env, skills, h.id, opt, out, done)
			handled[t.Path] = res
			if err != nil {
				failed = append(failed, err.Error())
				rows = append(rows, row{h.id, "error"})
				continue
			}
			rows = append(rows, row{h.id, string(res)})
		}
	}
	_, _ = fmt.Fprintln(out)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "HARNESS\tRESULT")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%s\t%s\n", r.id, r.result)
	}
	_ = tw.Flush()
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "; "))
	}
	return nil
}

// configured reports whether mirasec is registered ("yes"/"no"/"?").
func configured(t Target) string {
	if t.Path == "" || t.Unsupported != "" || t.Format == fmtYAML || t.Format == fmtCommand {
		return "?"
	}
	b, ok, err := readIfExists(t.Path)
	if err != nil {
		return "?"
	}
	if !ok {
		return "no"
	}
	if t.Format == fmtTOML {
		return yesNo(hasTOMLEntry(string(b)))
	}
	has, err := hasJSONEntry(b, t.Root, mirasecName)
	if err != nil {
		return "?"
	}
	return yesNo(has)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// List prints every harness with its mode, config path and configured state.
func List(env Env, opt Options, out io.Writer) error {
	if opt.Scope == "" {
		opt.Scope = ScopeUser
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "HARNESS\tMODE\tCONFIGURED\tSKILLS DIR\tCONFIG")
	for _, h := range harnesses {
		t := h.target(env, opt.Scope)
		mode := "auto"
		switch {
		case t.Unsupported != "":
			mode = "n/a"
		case t.Manual != "":
			mode = "manual"
		}
		sd := h.skills(env, opt.Scope)
		if sd == "" {
			sd = "-"
		}
		p := t.Path
		if p == "" {
			p = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", h.id, mode, configured(t), sd, p)
	}
	return tw.Flush()
}
