package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
)

// wantCmd is the expected MCP launcher on the running OS (cmd /c npx on Windows).
func wantCmd() (string, []string) { return Options{}.command(runtime.GOOS) }

// testEnv builds an Env rooted in temp dirs and points every home-related
// variable at it so nothing can reach the real home directory.
func testEnv(t *testing.T) Env {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cwd := filepath.Join(root, "proj")
	for _, d := range []string{home, cwd} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("COPILOT_HOME", "")
	return Env{GOOS: runtime.GOOS, CacheDir: filepath.Join(root, "cache"), Home: home, AppData: filepath.Join(home, "AppData", "Roaming"),
		XDGConfig: filepath.Join(home, ".config"), Cwd: cwd}
}

func testSkills() fstest.MapFS {
	return fstest.MapFS{
		"quantum-scan/SKILL.md":      {Data: []byte("---\nname: quantum-scan\ndescription: x\n---\nscan\n")},
		"quantum-remediate/SKILL.md": {Data: []byte("---\nname: quantum-remediate\ndescription: y\n---\nfix\n")},
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

func apply(t *testing.T, env Env, id string, opt Options) (string, error) {
	t.Helper()
	var out bytes.Buffer
	if opt.Scope == "" {
		opt.Scope = ScopeUser
	}
	if opt.Launcher == "" {
		opt.Launcher = LauncherNPX
	}
	err := Apply(env, testSkills(), id, opt, &out)
	return out.String(), err
}

// ---- JSON editor ----

func TestSetJSON_FreshAndPreservesOrder(t *testing.T) {
	entry := []byte(`{"command":"npx"}`)
	out, st, err := setJSON(nil, []string{"mcpServers"}, "mirasec", entry, false)
	if err != nil || st != stateAdded {
		t.Fatalf("fresh: %v %v", st, err)
	}
	want := "{\n  \"mcpServers\": {\n    \"mirasec\": {\n      \"command\": \"npx\"\n    }\n  }\n}\n"
	if string(out) != want {
		t.Fatalf("got:\n%s", out)
	}
	doc := `{"zeta":1,"mcpServers":{"b":{"x":1.0},"a":{"big":12345678901234567890}},"alpha":[3,1,2]}`
	out, st, err = setJSON([]byte(doc), []string{"mcpServers"}, "mirasec", entry, false)
	if err != nil || st != stateAdded {
		t.Fatal(st, err)
	}
	s := string(out)
	iz, im, ia := strings.Index(s, `"zeta"`), strings.Index(s, `"mcpServers"`), strings.Index(s, `"alpha"`)
	ib, ia2, imi := strings.Index(s, `"b"`), strings.Index(s, `"a"`), strings.Index(s, `"mirasec"`)
	if iz >= im || im >= ia || ib >= ia2 || ia2 >= imi {
		t.Fatalf("order not preserved:\n%s", s)
	}
	if !strings.Contains(s, "12345678901234567890") || !strings.Contains(s, "1.0") {
		t.Fatalf("number literals changed:\n%s", s)
	}
}

func TestSetJSON_ExistsAndForce(t *testing.T) {
	doc := `{"mcpServers":{"mirasec":{"command":"old"},"other":{"command":"o"}}}`
	_, st, err := setJSON([]byte(doc), []string{"mcpServers"}, "mirasec", []byte(`{"command":"npx"}`), false)
	if err != nil || st != stateExists {
		t.Fatalf("exists: %v %v", st, err)
	}
	out, st, err := setJSON([]byte(doc), []string{"mcpServers"}, "mirasec", []byte(`{"command":"npx"}`), true)
	if err != nil || st != stateReplaced {
		t.Fatalf("force: %v %v", st, err)
	}
	if strings.Contains(string(out), "old") || !strings.Contains(string(out), `"other"`) {
		t.Fatalf("force result:\n%s", out)
	}
	if strings.Index(string(out), `"mirasec"`) > strings.Index(string(out), `"other"`) {
		t.Fatal("replace moved the entry")
	}
}

func TestSetJSON_Refusals(t *testing.T) {
	entry := []byte(`{"command":"npx"}`)
	for name, doc := range map[string]string{
		"line comment":   "{\n// hi\n\"a\":1}",
		"block comment":  `{/* x */"a":1}`,
		"trailing comma": `{"a":1,}`,
	} {
		_, _, err := setJSON([]byte(doc), []string{"mcpServers"}, "mirasec", entry, false)
		if !errors.Is(err, ErrNotStrictJSON) {
			t.Errorf("%s: want ErrNotStrictJSON, got %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"array root":    `[1]`,
		"root not obj":  `{"mcpServers":[1]}`,
		"duplicate key": `{"a":1,"a":2}`,
	} {
		if _, _, err := setJSON([]byte(doc), []string{"mcpServers"}, "mirasec", entry, false); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestSetJSON_NestedRootCreated(t *testing.T) {
	out, _, err := setJSON([]byte(`{"x":1}`), []string{"mcp", "servers"}, "mirasec", []byte(`{}`), false)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Mcp struct {
			Servers map[string]any `json:"servers"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal(out, &v); err != nil || v.Mcp.Servers["mirasec"] == nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// ---- per-harness behaviour ----

func TestApply_AutoHarnessesWriteExpectedPaths(t *testing.T) {
	want := map[string]struct {
		rel  string
		root string
	}{
		"cursor": {".cursor/mcp.json", "mcpServers"},
		"gemini": {".gemini/settings.json", "mcpServers"},
		"vscode": {".copilot/mcp-config.json", "mcpServers"},
		"kiro":   {".kiro/settings/mcp.json", "mcpServers"},
		"junie":  {".junie/mcp/mcp.json", "mcpServers"},
	}
	for id, w := range want {
		t.Run(id, func(t *testing.T) {
			env := testEnv(t)
			if _, err := apply(t, env, id, Options{NoSkills: true}); err != nil {
				t.Fatal(err)
			}
			var v map[string]map[string]map[string]any
			if err := json.Unmarshal([]byte(read(t, filepath.Join(env.Home, w.rel))), &v); err != nil {
				t.Fatal(err)
			}
			e := v[w.root]["mirasec"]
			if wc, _ := wantCmd(); e == nil || e["command"] != wc {
				t.Fatalf("entry: %v", e)
			}
			switch id {
			case "gemini":
				if e["timeout"] != float64(600000) {
					t.Errorf("gemini timeout: %v", e["timeout"])
				}
			case "vscode":
				if e["type"] != "stdio" {
					t.Errorf("vscode type: %v", e["type"])
				}
			}
		})
	}
}

func TestApply_CursorGoldenFresh(t *testing.T) {
	env := testEnv(t)
	if _, err := apply(t, env, "cursor", Options{NoSkills: true}); err != nil {
		t.Fatal(err)
	}
	wc, wa := wantCmd()
	args, _ := json.MarshalIndent(wa, "      ", "  ")
	want := "{\n  \"mcpServers\": {\n    \"mirasec\": {\n      \"command\": \"" + wc + "\",\n      \"args\": " + string(args) + "\n    }\n  }\n}\n"
	if got := read(t, filepath.Join(env.Home, ".cursor", "mcp.json")); got != want {
		t.Fatalf("got:\n%s", got)
	}
	if exists(filepath.Join(env.Home, ".cursor", "mcp.json.mirasec.bak")) {
		t.Fatal("backup made for a file that did not exist")
	}
}

func TestApply_PreservesOtherServersBacksUp(t *testing.T) {
	env := testEnv(t)
	p := filepath.Join(env.Home, ".cursor", "mcp.json")
	orig := `{"mcpServers":{"zzz":{"command":"z"},"aaa":{"command":"a"}},"other":true}`
	write(t, p, orig)
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	out, err := apply(t, env, "cursor", Options{NoSkills: true})
	if err != nil {
		t.Fatal(err)
	}
	got := read(t, p)
	if strings.Index(got, `"zzz"`) >= strings.Index(got, `"aaa"`) || strings.Index(got, `"aaa"`) >= strings.Index(got, `"mirasec"`) {
		t.Fatalf("order/entries:\n%s", got)
	}
	if read(t, p+".mirasec.bak") != orig {
		t.Fatal("backup differs from the original")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o640 {
			t.Errorf("mode changed: %v", st.Mode().Perm())
		}
	}
	if !strings.Contains(out, "configured") {
		t.Errorf("output: %s", out)
	}
	// second run: nothing written, no second backup
	out, err = apply(t, env, "cursor", Options{NoSkills: true})
	if err != nil || !strings.Contains(out, "already configured") {
		t.Fatalf("second run: %v %s", err, out)
	}
	if exists(p + ".mirasec.bak.1") {
		t.Error("idempotent run made another backup")
	}
	if read(t, p) != got {
		t.Error("idempotent run rewrote the file")
	}
}

func TestApply_BackupNeverOverwritten(t *testing.T) {
	env := testEnv(t)
	p := filepath.Join(env.Home, ".cursor", "mcp.json")
	write(t, p, `{"mcpServers":{"a":{"command":"a"}}}`)
	write(t, p+".mirasec.bak", "precious")
	if _, err := apply(t, env, "cursor", Options{NoSkills: true}); err != nil {
		t.Fatal(err)
	}
	if read(t, p+".mirasec.bak") != "precious" {
		t.Fatal("existing backup overwritten")
	}
	if !exists(p + ".mirasec.bak.1") {
		t.Fatal("no new backup")
	}
}

func TestApply_ForceReplacesOnlyMirasec(t *testing.T) {
	env := testEnv(t)
	p := filepath.Join(env.Home, ".cursor", "mcp.json")
	write(t, p, `{"mcpServers":{"mirasec":{"command":"stale"},"keep":{"command":"k"}}}`)
	out, err := apply(t, env, "cursor", Options{NoSkills: true})
	if err != nil || !strings.Contains(out, "already configured") || strings.Contains(read(t, p), "npx") {
		t.Fatalf("without force must not touch: %v %s", err, out)
	}
	if _, err := apply(t, env, "cursor", Options{NoSkills: true, Force: true}); err != nil {
		t.Fatal(err)
	}
	got := read(t, p)
	if strings.Contains(got, "stale") || !strings.Contains(got, `"keep"`) || !strings.Contains(got, "npx") {
		t.Fatalf("force:\n%s", got)
	}
}

func TestApply_DryRunWritesNothing(t *testing.T) {
	env := testEnv(t)
	out, err := apply(t, env, "cursor", Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(env.Home, ".cursor")) || exists(filepath.Join(env.Home, ".agents")) {
		t.Fatal("dry run created files")
	}
	if !strings.Contains(out, "+++ ") || !strings.Contains(out, "+    \"mirasec\": {") {
		t.Fatalf("no diff in output:\n%s", out)
	}
	// existing file: diff shows only additions, file untouched
	p := filepath.Join(env.Home, ".cursor", "mcp.json")
	write(t, p, `{"mcpServers":{"a":{"command":"a"}}}`)
	out, _ = apply(t, env, "cursor", Options{DryRun: true, NoSkills: true})
	if read(t, p) != `{"mcpServers":{"a":{"command":"a"}}}` || exists(p+".mirasec.bak") {
		t.Fatal("dry run modified the file")
	}
	if !strings.Contains(out, "--- ") {
		t.Fatalf("diff:\n%s", out)
	}
}

func TestApply_JSONCRefusedManual(t *testing.T) {
	env := testEnv(t)
	p := filepath.Join(env.Home, ".cursor", "mcp.json")
	orig := "{\n  // my servers\n  \"mcpServers\": {}\n}\n"
	write(t, p, orig)
	out, err := apply(t, env, "cursor", Options{NoSkills: true})
	if err != nil {
		t.Fatal(err)
	}
	if read(t, p) != orig || exists(p+".mirasec.bak") {
		t.Fatal("JSONC file was touched")
	}
	if !strings.Contains(out, "manual") || !strings.Contains(out, p) || !strings.Contains(out, `"mirasec"`) {
		t.Fatalf("manual output:\n%s", out)
	}
}

func TestApply_ManualHarnessesWriteNoConfig(t *testing.T) {
	for _, id := range []string{"opencode", "goose", "zed", "cline", "amp", "windsurf"} {
		t.Run(id, func(t *testing.T) {
			env := testEnv(t)
			out, err := apply(t, env, id, Options{NoSkills: true})
			if err != nil || !strings.Contains(out, "manual") {
				t.Fatalf("%v\n%s", err, out)
			}
			entries, _ := os.ReadDir(env.Home)
			if len(entries) != 0 {
				t.Fatalf("manual mode wrote files: %v", entries)
			}
		})
	}
}

func TestApply_ClaudeCodeUserIsManualProjectIsAuto(t *testing.T) {
	env := testEnv(t)
	out, err := apply(t, env, "claude-code", Options{NoSkills: true})
	if err != nil || !strings.Contains(out, "manual") || !strings.Contains(out, "claude mcp add") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := apply(t, env, "claude-code", Options{NoSkills: true, Scope: ScopeProject}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, filepath.Join(env.Cwd, ".mcp.json")), `"mirasec"`) {
		t.Fatal("project .mcp.json not written")
	}
}

func TestApply_ProjectScopeCursor(t *testing.T) {
	env := testEnv(t)
	if _, err := apply(t, env, "cursor", Options{NoSkills: true, Scope: ScopeProject}); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(env.Cwd, ".cursor", "mcp.json")) || exists(filepath.Join(env.Home, ".cursor")) {
		t.Fatal("project scope wrote to the wrong place")
	}
}

func TestApply_LauncherBinary(t *testing.T) {
	env := testEnv(t)
	if _, err := apply(t, env, "cursor", Options{NoSkills: true, Launcher: LauncherBinary, Executable: "/opt/bin/mirasec"}); err != nil {
		t.Fatal(err)
	}
	var v struct {
		M map[string]struct {
			Command string
			Args    []string
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(env.Home, ".cursor", "mcp.json"))), &v); err != nil {
		t.Fatal(err)
	}
	e := v.M["mirasec"]
	if e.Command != "/opt/bin/mirasec" || len(e.Args) != 1 || e.Args[0] != "mcp" {
		t.Fatalf("%+v", e)
	}
}

func TestApply_SymlinkedConfigKeepsLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	env := testEnv(t)
	real := filepath.Join(env.Home, "dotfiles", "mcp.json")
	write(t, real, `{"mcpServers":{"a":{"command":"a"}}}`)
	link := filepath.Join(env.Home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(t, env, "cursor", Options{NoSkills: true}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced by a regular file")
	}
	if !strings.Contains(read(t, real), `"mirasec"`) {
		t.Fatal("link target not updated")
	}
}

// ---- Codex TOML ----

func codexPath(env Env) string { return filepath.Join(env.Home, ".codex", "config.toml") }

func TestCodex_FreshAppend(t *testing.T) {
	env := testEnv(t)
	if _, err := apply(t, env, "codex", Options{NoSkills: true}); err != nil {
		t.Fatal(err)
	}
	wc, wa := wantCmd()
	want := "[mcp_servers.mirasec]\ncommand = \"" + wc + "\"\nargs = [\"" + strings.Join(wa, "\", \"") + "\"]\nstartup_timeout_sec = 60\ntool_timeout_sec = 120\n"
	if got := read(t, codexPath(env)); got != want {
		t.Fatalf("got:\n%s", got)
	}
}

func TestCodex_AppendKeepsExisting(t *testing.T) {
	env := testEnv(t)
	orig := "model = \"o3\" # keep\n\n[mcp_servers.other]\ncommand = \"x\"\n"
	write(t, codexPath(env), orig)
	if _, err := apply(t, env, "codex", Options{NoSkills: true}); err != nil {
		t.Fatal(err)
	}
	got := read(t, codexPath(env))
	if !strings.HasPrefix(got, orig+"\n[mcp_servers.mirasec]\n") {
		t.Fatalf("got:\n%s", got)
	}
	if read(t, codexPath(env)+".mirasec.bak") != orig {
		t.Fatal("backup")
	}
	out, _ := apply(t, env, "codex", Options{NoSkills: true})
	if !strings.Contains(out, "already configured") || read(t, codexPath(env)) != got {
		t.Fatalf("second run: %s", out)
	}
}

func TestCodex_ForceReplacesOnlyOwnTable(t *testing.T) {
	env := testEnv(t)
	orig := "[mcp_servers.mirasec]\ncommand = \"old\"\nargs = [\n  \"a\",\n]\n[mcp_servers.mirasec.env]\nK = \"v\"\n\n[mcp_servers.after]\ncommand = \"z\"\n"
	write(t, codexPath(env), orig)
	if _, err := apply(t, env, "codex", Options{NoSkills: true, Force: true}); err != nil {
		t.Fatal(err)
	}
	got := read(t, codexPath(env))
	if strings.Contains(got, "old") || strings.Contains(got, "K = ") || !strings.Contains(got, "[mcp_servers.after]\ncommand = \"z\"") || !strings.Contains(got, "npx") {
		t.Fatalf("got:\n%s", got)
	}
}

func TestCodex_InlineOrDottedFormIsManual(t *testing.T) {
	for _, orig := range []string{"mcp_servers = { a = { command = \"x\" } }\n", "mcp_servers.mirasec.command = \"x\"\n"} {
		env := testEnv(t)
		write(t, codexPath(env), orig)
		out, err := apply(t, env, "codex", Options{NoSkills: true, Force: true})
		if err != nil || !strings.Contains(out, "manual") || read(t, codexPath(env)) != orig {
			t.Fatalf("%q: %v\n%s", orig, err, out)
		}
	}
}

func TestCodex_CRLFPreserved(t *testing.T) {
	env := testEnv(t)
	write(t, codexPath(env), "model = \"o3\"\r\n")
	if _, err := apply(t, env, "codex", Options{NoSkills: true}); err != nil {
		t.Fatal(err)
	}
	got := read(t, codexPath(env))
	if strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\n") {
		t.Fatalf("mixed line endings: %q", got)
	}
}

// ---- paths ----

func TestClaudeDesktopPathPerOS(t *testing.T) {
	cases := []struct {
		env    Env
		path   string
		manual bool
	}{
		{Env{GOOS: "darwin", Home: "/Users/u"}, filepath.Join("/Users/u", "Library", "Application Support", "Claude", "claude_desktop_config.json"), false},
		{Env{GOOS: "windows", Home: `C:\Users\u`, AppData: `C:\Users\u\AppData\Roaming`}, filepath.Join(`C:\Users\u\AppData\Roaming`, "Claude", "claude_desktop_config.json"), true},
		{Env{GOOS: "linux", Home: "/home/u"}, "", true},
	}
	for _, c := range cases {
		tg, err := resolveTarget("claude-desktop", c.env, ScopeUser)
		if err != nil {
			t.Fatal(err)
		}
		if tg.Path != c.path || (tg.Manual != "") != c.manual {
			t.Errorf("%s: path %q manual %q", c.env.GOOS, tg.Path, tg.Manual)
		}
	}
	tg, _ := resolveTarget("vscode", Env{GOOS: "windows", Home: `C:\Users\u`, Getenv: func(k string) string {
		if k == "COPILOT_HOME" {
			return `D:\cp`
		}
		return ""
	}}, ScopeUser)
	if tg.Path != filepath.Join(`D:\cp`, "mcp-config.json") {
		t.Errorf("COPILOT_HOME ignored: %q", tg.Path)
	}
}

func TestAmpSkillsDirUsesXDG(t *testing.T) {
	d := skillsDir("amp", Env{GOOS: "linux", Home: "/h", XDGConfig: "/x"}, ScopeUser)
	if d != filepath.Join("/x", "agents", "skills") {
		t.Fatal(d)
	}
}

// ---- skills ----

func TestSkills_InstallSkipModifiedForce(t *testing.T) {
	env := testEnv(t)
	dir := filepath.Join(env.Home, ".agents", "skills")
	out, err := apply(t, env, "codex", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(dir, "quantum-scan", "SKILL.md")) == "" || !strings.Contains(out, "installed") {
		t.Fatalf("not installed:\n%s", out)
	}
	out, _ = apply(t, env, "codex", Options{})
	if !strings.Contains(out, "unchanged") {
		t.Fatalf("identical skill not skipped:\n%s", out)
	}
	mod := filepath.Join(dir, "quantum-scan", "SKILL.md")
	write(t, mod, "my edits\n")
	out, _ = apply(t, env, "codex", Options{})
	if read(t, mod) != "my edits\n" || !strings.Contains(out, "differs from the bundled version (use --force to replace)") {
		t.Fatalf("modified skill not kept:\n%s", out)
	}
	if _, err := apply(t, env, "codex", Options{Force: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, mod), "name: quantum-scan") {
		t.Fatal("force did not restore")
	}
	if exists(mod + ".mirasec.bak") {
		t.Fatal("skill backup must not live inside the skills dir")
	}
	var found bool
	_ = filepath.WalkDir(filepath.Join(env.CacheDir, "mirasec", "skill-backups"), func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() && filepath.Base(p) == "SKILL.md" && filepath.Base(filepath.Dir(p)) == "quantum-scan" {
			found = read(t, p) == "my edits\n"
		}
		return nil
	})
	if !found {
		t.Fatal("force did not back up the modified skill into the cache dir")
	}
}

func TestSkills_DirPerHarnessAndNone(t *testing.T) {
	env := testEnv(t)
	for id, rel := range map[string]string{
		"claude-code": ".claude/skills", "cline": ".cline/skills", "cursor": ".cursor/skills", "kiro": ".kiro/skills",
		"gemini": ".agents/skills", "opencode": ".agents/skills",
	} {
		if got := skillsDir(id, env, ScopeUser); got != filepath.Join(env.Home, filepath.FromSlash(rel)) {
			t.Errorf("%s: %q", id, got)
		}
	}
	if skillsDir("claude-desktop", env, ScopeUser) != "" {
		t.Error("claude-desktop has no skills dir")
	}
}

func TestAll_OnlyTouchesExistingHarnessDirsAndDedupesSkills(t *testing.T) {
	env := testEnv(t)
	for _, d := range []string{".codex", ".gemini"} {
		if err := os.MkdirAll(filepath.Join(env.Home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out, err := apply(t, env, "all", Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{".cursor", ".kiro", ".junie", ".copilot", ".claude"} {
		if exists(filepath.Join(env.Home, d)) {
			t.Errorf("all created %s", d)
		}
	}
	if !exists(codexPath(env)) || !exists(filepath.Join(env.Home, ".gemini", "settings.json")) {
		t.Fatal("existing harnesses not configured")
	}
	if n := strings.Count(filepath.ToSlash(out), "quantum-scan/SKILL.md"); n != 1 {
		t.Fatalf("skills installed %d times (want once):\n%s", n, out)
	}
}

func TestList_ShowsEveryHarnessWithModeAndConfigured(t *testing.T) {
	env := testEnv(t)
	if _, err := apply(t, env, "cursor", Options{NoSkills: true}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := List(env, Options{Scope: ScopeUser}, &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, id := range HarnessIDs() {
		if !strings.Contains(s, id) {
			t.Errorf("list misses %s", id)
		}
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "cursor") && (!strings.Contains(line, "auto") || !strings.Contains(line, "yes")) {
			t.Errorf("cursor line: %q", line)
		}
		if strings.HasPrefix(line, "opencode") && !strings.Contains(line, "manual") {
			t.Errorf("opencode line: %q", line)
		}
	}
}

func TestApply_UnknownHarness(t *testing.T) {
	if _, err := apply(t, testEnv(t), "nope", Options{}); err == nil {
		t.Fatal("want error")
	}
}

func TestDiff_Unified(t *testing.T) {
	d := unifiedDiff("a", "b", "x\ny\nz\n", "x\nY\nz\n")
	for _, w := range []string{"--- a", "+++ b", "-y", "+Y", " x"} {
		if !strings.Contains(d, w) {
			t.Errorf("missing %q in:\n%s", w, d)
		}
	}
	if unifiedDiff("a", "b", "same\n", "same\n") != "" {
		t.Error("identical must give an empty diff")
	}
}

// ---- fix round 1 ----

func TestTOML_QuotedHeaderForms(t *testing.T) {
	for _, hdr := range []string{"[mcp_servers.'mirasec']", "['mcp_servers'.\"mirasec\"]", "[ mcp_servers.mirasec ]", "[\"mcp_servers\".mirasec] # c"} {
		doc := hdr + "\ncommand = \"old\"\n\n[other]\nx = 1\n"
		if _, st, err := setTOML(doc, tomlBlock("npx", []string{"-y"}), false); err != nil || st != stateExists {
			t.Errorf("%s: want exists, got %v %v", hdr, st, err)
		}
		out, st, err := setTOML(doc, tomlBlock("npx", []string{"-y"}), true)
		if err != nil || st != stateReplaced || strings.Contains(out, "old") || !strings.Contains(out, "[other]\nx = 1\n") {
			t.Errorf("%s: force: %v %v\n%s", hdr, st, err, out)
		}
	}
}

func TestTOML_UnrecognisedHeaderFailsClosed(t *testing.T) {
	doc := "[mcp_servers.mirasec]\ncommand = \"x\"\n[weird header!]\ny = 1\n"
	for _, force := range []bool{false, true} {
		if _, _, err := setTOML(doc, "[mcp_servers.mirasec]\n", force); !errors.Is(err, ErrManualTOML) {
			t.Errorf("force=%v: want ErrManualTOML, got %v", force, err)
		}
	}
	if _, _, err := setTOML("[[tool.x]]\na = 1\n", "[mcp_servers.mirasec]\n", false); err != nil {
		t.Errorf("array of tables must be recognised: %v", err)
	}
}

func TestTOML_BOMPreserved(t *testing.T) {
	out, st, err := setTOML("\xef\xbb\xbfmodel = \"o3\"\n", "[mcp_servers.mirasec]\n", false)
	if err != nil || st != stateAdded || !strings.HasPrefix(out, "\xef\xbb\xbfmodel") || strings.Count(out, "\xef\xbb\xbf") != 1 {
		t.Fatalf("%v %v %q", st, err, out)
	}
	// a header on line 1 behind a BOM is still recognised
	if _, st, err := setTOML("\xef\xbb\xbf[mcp_servers.mirasec]\n", "x", false); err != nil || st != stateExists {
		t.Fatalf("bom header: %v %v", st, err)
	}
}

func TestVSCodeProjectDetectsOnlyVSCodeOrMCPJSON(t *testing.T) {
	env := testEnv(t)
	tg, _ := resolveTarget("vscode", env, ScopeProject)
	for _, d := range tg.Detect {
		if strings.HasSuffix(d, ".github") {
			t.Fatal(".github must not trigger detection")
		}
	}
}

func TestSharedProjectMCPJSON_OneEntryShapeAndDedupedInAll(t *testing.T) {
	env := testEnv(t)
	if err := os.MkdirAll(filepath.Join(env.Cwd, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(env.Cwd, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := apply(t, env, "all", Options{NoSkills: true, Scope: ScopeProject})
	if err != nil {
		t.Fatal(err)
	}
	got := read(t, filepath.Join(env.Cwd, ".mcp.json"))
	if !strings.Contains(got, `"type": "stdio"`) || strings.Contains(got, `"tools"`) {
		t.Fatalf("shared entry shape:\n%s", got)
	}
	if exists(filepath.Join(env.Cwd, ".mcp.json.mirasec.bak")) {
		t.Fatal("second harness rewrote the shared file")
	}
	for _, id := range []string{"claude-code", "vscode"} {
		if !regexp.MustCompile(`(?m)^` + id + `\s+configured`).MatchString(out) {
			t.Errorf("%s not reported configured:\n%s", id, out)
		}
	}
}

func TestWindowsNpxUsesCmdC(t *testing.T) {
	env := testEnv(t)
	env.GOOS = "windows"
	if _, err := apply(t, env, "cursor", Options{NoSkills: true}); err != nil {
		t.Fatal(err)
	}
	var v struct {
		M map[string]struct {
			Command string
			Args    []string
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(env.Home, ".cursor", "mcp.json"))), &v); err != nil {
		t.Fatal(err)
	}
	e := v.M["mirasec"]
	if e.Command != "cmd" || strings.Join(e.Args, " ") != "/c npx -y mirasec mcp" {
		t.Fatalf("%+v", e)
	}
	env2 := testEnv(t)
	env2.GOOS = "windows"
	if _, err := apply(t, env2, "cursor", Options{NoSkills: true, Launcher: LauncherBinary, Executable: `C:\m.exe`}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, filepath.Join(env2.Home, ".cursor", "mcp.json")), `"command": "C:\\m.exe"`) {
		t.Fatal("binary launcher must be unchanged on windows")
	}
}

func TestWriteFile_AbortsWhenFileChangedMeanwhile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	write(t, p, "v1")
	prev := []byte("v1")
	write(t, p, "someone else edited")
	if _, err := writeFile(p, []byte("new"), 0o600, 0o700, "", prev, true); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("want a changed-meanwhile error, got %v", err)
	}
	if read(t, p) != "someone else edited" {
		t.Fatal("file overwritten")
	}
}
