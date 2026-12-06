package setup

import (
	"os"
	"runtime"
)

// Scope selects between a user-wide and a per-project configuration.
type Scope string

// Supported scopes.
const (
	ScopeUser    Scope = "user"
	ScopeProject Scope = "project"
)

// Launcher selects how a harness starts the server.
type Launcher string

// Supported launchers.
const (
	LauncherNPX    Launcher = "npx"    // npx -y mirasec mcp
	LauncherBinary Launcher = "binary" // <absolute path of this binary> mcp
)

// Env is everything path resolution reads from the machine. Tests build it by
// hand so no code path touches the real home directory.
type Env struct {
	GOOS      string
	Home      string // user home (HOME / USERPROFILE)
	AppData   string // %APPDATA% on Windows
	XDGConfig string // $XDG_CONFIG_HOME, or empty
	Cwd       string // project root for --scope project
	CacheDir  string // user cache dir (skill backups); falls back to ~/.cache
	Getenv    func(string) string
}

// NewEnv reads the real environment.
func NewEnv() (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return Env{}, err
	}
	cache, _ := os.UserCacheDir()
	return Env{GOOS: runtime.GOOS, CacheDir: cache, Home: home, AppData: os.Getenv("APPDATA"),
		XDGConfig: os.Getenv("XDG_CONFIG_HOME"), Cwd: cwd, Getenv: os.Getenv}, nil
}

func (e Env) getenv(k string) string {
	if e.Getenv == nil {
		return ""
	}
	return e.Getenv(k)
}

// xdg returns the XDG config dir (default ~/.config).
func (e Env) xdg() string {
	if e.XDGConfig != "" {
		return e.XDGConfig
	}
	return joinPath(e.Home, ".config")
}

// Options are the flags of `mirasec setup`.
type Options struct {
	Scope      Scope
	DryRun     bool
	NoSkills   bool
	Force      bool
	Launcher   Launcher
	Executable string // absolute path used by LauncherBinary
}

// command is the server command line. On Windows npx is a .cmd shim that GUI
// harnesses cannot spawn directly, so it runs through cmd /c.
func (o Options) command(goos string) (string, []string) {
	if o.Launcher == LauncherBinary {
		return o.Executable, []string{"mcp"}
	}
	if goos == "windows" {
		return "cmd", []string{"/c", "npx", "-y", "mirasec", "mcp"}
	}
	return "npx", []string{"-y", "mirasec", "mcp"}
}

func (e Env) cacheDir() string {
	if e.CacheDir != "" {
		return e.CacheDir
	}
	return joinPath(e.Home, ".cache")
}
