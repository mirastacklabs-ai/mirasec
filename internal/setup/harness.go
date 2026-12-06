package setup

import (
	"fmt"
	"path/filepath"
	"strings"
)

type format int

const (
	fmtJSON format = iota
	fmtTOML
	fmtYAML
	fmtCommand
)

// Target is where and how mirasec is registered in one harness for one scope.
type Target struct {
	Path        string   // config file (shown even in manual mode when known)
	Format      format   // how the entry is written
	Root        []string // JSON key path holding the servers map
	Type        string   // "type" member of the entry ("stdio" for VS Code)
	Extra       []member // members appended after command/args
	Dir         string   // harness's own config dir: parents are only created inside it
	Detect      []string // any existing path means the harness is installed (for `setup all`)
	Manual      string   // non-empty: never written; the reason
	Unsupported string   // non-empty: this scope does not exist for the harness
	Snippet     func(command string, args []string) string
}

type harness struct {
	id, name string
	target   func(Env, Scope) Target
	skills   func(Env, Scope) string // skills directory ("" = none)
}

const mirasecName = "mirasec"

func raw(s string) []byte { return []byte(s) }

func jsonTarget(path, dir string, extra ...member) Target {
	return Target{Path: path, Format: fmtJSON, Root: []string{"mcpServers"}, Dir: dir, Detect: []string{dir}, Extra: extra}
}

func userOrProject(e Env, sc Scope, user, project string) string {
	if sc == ScopeProject {
		return joinPath(e.Cwd, project)
	}
	return joinPath(e.Home, user)
}

func dotDirTarget(e Env, sc Scope, dotdir string, rel ...string) Target {
	base := joinPath(e.Home, dotdir)
	if sc == ScopeProject {
		base = joinPath(e.Cwd, dotdir)
	}
	return jsonTarget(joinPath(append([]string{base}, rel...)...), base)
}

func agentsSkills(e Env, sc Scope) string {
	return userOrProject(e, sc, ".agents/skills", ".agents/skills")
}

func dotSkills(dotdir string) func(Env, Scope) string {
	return func(e Env, sc Scope) string { return userOrProject(e, sc, dotdir+"/skills", dotdir+"/skills") }
}

var harnesses = []harness{
	{"claude-code", "Claude Code", func(e Env, sc Scope) Target {
		if sc == ScopeProject {
			t := jsonTarget(joinPath(e.Cwd, ".mcp.json"), e.Cwd)
			t.Type = "stdio" // one shape shared with vscode's project .mcp.json
			t.Detect = []string{joinPath(e.Cwd, ".claude"), joinPath(e.Cwd, ".mcp.json")}
			return t
		}
		t := jsonTarget(joinPath(e.Home, ".claude.json"), joinPath(e.Home, ".claude"))
		t.Manual = "Claude Code keeps user-scope servers in ~/.claude.json, which the claude CLI manages; use its command (or the mirasec plugin)"
		t.Snippet = func(c string, a []string) string {
			return "claude mcp add --transport stdio --scope user mirasec -- " + c + " " + strings.Join(a, " ")
		}
		return t
	}, dotSkills(".claude")},
	{"codex", "Codex", func(e Env, sc Scope) Target {
		base := userOrProject(e, sc, ".codex", ".codex")
		return Target{Path: joinPath(base, "config.toml"), Format: fmtTOML, Dir: base, Detect: []string{base}}
	}, agentsSkills},
	{"opencode", "OpenCode", func(e Env, sc Scope) Target {
		p := joinPath(e.xdg(), "opencode", "opencode.json")
		if sc == ScopeProject {
			p = joinPath(e.Cwd, "opencode.json")
		}
		return Target{Path: p, Format: fmtCommand, Manual: "the config shape differs between OpenCode versions and the file is usually JSONC; edit it by hand",
			Snippet: func(c string, a []string) string {
				cmd, _ := jsonArray(append([]string{c}, a...))
				return "OpenCode V2 (opencode.json):\n{\n  \"mcp\": {\n    \"servers\": {\n      \"mirasec\": { \"type\": \"local\", \"command\": " + cmd + ", \"protocol\": \"legacy\" }\n    }\n  }\n}\n" +
					"OpenCode V1: put the \"mirasec\" entry directly under \"mcp\" (no \"servers\" level)."
			}}
	}, agentsSkills},
	{"vscode", "VS Code (GitHub Copilot)", func(e Env, sc Scope) Target {
		if sc == ScopeProject {
			t := jsonTarget(joinPath(e.Cwd, ".mcp.json"), e.Cwd)
			t.Type = "stdio"
			t.Detect = []string{joinPath(e.Cwd, ".vscode"), joinPath(e.Cwd, ".mcp.json")}
			return t
		}
		home := e.getenv("COPILOT_HOME")
		if home == "" {
			home = joinPath(e.Home, ".copilot")
		}
		t := jsonTarget(joinPath(home, "mcp-config.json"), home, member{"tools", raw(`["*"]`)})
		t.Type = "stdio"
		return t
	}, agentsSkills},
	{"cursor", "Cursor", func(e Env, sc Scope) Target { return dotDirTarget(e, sc, ".cursor", "mcp.json") }, func(e Env, sc Scope) string {
		return userOrProject(e, sc, ".cursor/skills", ".agents/skills")
	}},
	{"gemini", "Gemini CLI", func(e Env, sc Scope) Target {
		t := dotDirTarget(e, sc, ".gemini", "settings.json")
		t.Extra = []member{{"timeout", raw("600000")}}
		return t
	}, agentsSkills},
	{"windsurf", "Windsurf", func(e Env, sc Scope) Target {
		p := joinPath(e.Home, ".codeium", "windsurf", "mcp_config.json")
		if sc == ScopeProject {
			p = joinPath(e.Cwd, ".devin", "mcp_config.json")
		}
		t := jsonTarget(p, filepath.Dir(p))
		t.Manual = "Windsurf's config location is split between the editor (~/.codeium/windsurf/mcp_config.json) and the Devin-managed ~/.config/devin/mcp_config.json (project: .devin/mcp_config.json); pick the one your install reads"
		return t
	}, agentsSkills},
	{"claude-desktop", "Claude Desktop", func(e Env, sc Scope) Target {
		if sc == ScopeProject {
			return Target{Unsupported: "Claude Desktop has no project scope"}
		}
		var dir string
		manual := ""
		switch e.GOOS {
		case "darwin":
			dir = joinPath(e.Home, "Library", "Application Support", "Claude")
		case "windows":
			dir = joinPath(e.AppData, "Claude")
			manual = "the Windows config path is unconfirmed; open Settings > Developer > Edit Config to find it"
		default:
			manual = "Claude Desktop has no official Linux build; use Claude Code or another harness"
		}
		if dir == "" {
			return Target{Format: fmtCommand, Manual: manual, Snippet: jsonSnippet([]string{"mcpServers"})}
		}
		t := jsonTarget(joinPath(dir, "claude_desktop_config.json"), dir)
		t.Manual = manual
		return t
	}, func(Env, Scope) string { return "" }},
	{"zed", "Zed", func(e Env, sc Scope) Target {
		p := joinPath(e.xdg(), "zed", "settings.json")
		if e.GOOS == "windows" {
			p = joinPath(e.AppData, "Zed", "settings.json")
		}
		if sc == ScopeProject {
			p = joinPath(e.Cwd, ".zed", "settings.json")
		}
		t := jsonTarget(p, filepath.Dir(p), member{"env", raw("{}")})
		t.Root = []string{"context_servers"}
		t.Manual = "Zed's settings.json is JSONC (comments) and holds all your settings; merge the entry by hand"
		return t
	}, agentsSkills},
	{"cline", "Cline", func(e Env, sc Scope) Target {
		p := joinPath(e.Home, ".cline", "data", "settings", "cline_mcp_settings.json")
		t := jsonTarget(p, filepath.Dir(p), member{"disabled", raw("false")})
		t.Manual = "the IDE extension's config path is unconfirmed (MCP Servers > Configure opens it); the path shown is the Cline CLI's"
		return t
	}, dotSkills(".cline")},
	{"goose", "Goose", func(e Env, sc Scope) Target {
		return Target{Path: joinPath(e.xdg(), "goose", "config.yaml"), Format: fmtYAML, Manual: "Goose's config is YAML, which this tool does not edit",
			Snippet: func(c string, a []string) string {
				arr, _ := jsonArray(a)
				return "extensions:\n  mirasec: { type: stdio, name: mirasec, enabled: true, cmd: " + c + ", args: " + arr + ", timeout: 300 }"
			}}
	}, agentsSkills},
	{"amp", "Amp", func(e Env, sc Scope) Target {
		p := joinPath(e.xdg(), "amp", "settings.json")
		if sc == ScopeProject {
			p = joinPath(e.Cwd, ".amp", "settings.json")
		}
		t := jsonTarget(p, filepath.Dir(p))
		t.Root = nil
		t.Manual = "Amp's settings may be settings.json or settings.jsonc and the key is the flat \"amp.mcpServers\"; merge the entry by hand"
		t.Snippet = func(c string, a []string) string {
			arr, _ := jsonArray(a)
			return "{\n  \"amp.mcpServers\": {\n    \"mirasec\": { \"command\": " + string(quote(c)) + ", \"args\": " + arr + " }\n  }\n}"
		}
		return t
	}, ampSkills},
	{"kiro", "Kiro", func(e Env, sc Scope) Target {
		base := userOrProject(e, sc, ".kiro", ".kiro")
		return jsonTarget(joinPath(base, "settings", "mcp.json"), base)
	}, dotSkills(".kiro")},
	{"roo", "Roo Code", func(e Env, sc Scope) Target {
		if sc == ScopeProject {
			return jsonTarget(joinPath(e.Cwd, ".roo", "mcp.json"), joinPath(e.Cwd, ".roo"))
		}
		return Target{Format: fmtCommand, Manual: "Roo Code's global mcp_settings.json lives in the extension's storage (path unconfirmed); use --scope project or edit it via the Roo UI",
			Snippet: jsonSnippet([]string{"mcpServers"})}
	}, agentsSkills},
	{"junie", "JetBrains Junie", func(e Env, sc Scope) Target {
		base := userOrProject(e, sc, ".junie", ".junie")
		return jsonTarget(joinPath(base, "mcp", "mcp.json"), base)
	}, agentsSkills},
}

func ampSkills(e Env, sc Scope) string {
	if sc == ScopeProject {
		return joinPath(e.Cwd, ".agents", "skills")
	}
	return joinPath(e.xdg(), "agents", "skills")
}

// HarnessIDs lists every supported harness id in display order.
func HarnessIDs() []string {
	ids := make([]string, len(harnesses))
	for i, h := range harnesses {
		ids[i] = h.id
	}
	return ids
}

func find(id string) (harness, error) {
	for _, h := range harnesses {
		if h.id == id {
			return h, nil
		}
	}
	return harness{}, fmt.Errorf("%w %q (try: mirasec setup list)", ErrUnknownHarness, id)
}

func resolveTarget(id string, e Env, sc Scope) (Target, error) {
	h, err := find(id)
	if err != nil {
		return Target{}, err
	}
	return h.target(e, sc), nil
}

func skillsDir(id string, e Env, sc Scope) string {
	h, err := find(id)
	if err != nil {
		return ""
	}
	return h.skills(e, sc)
}
