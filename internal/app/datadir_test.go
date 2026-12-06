package app

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveDataDir_Precedence(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "xdg"))
	t.Setenv("LocalAppData", filepath.Join(root, "local"))
	cacheBase, err := os.UserCacheDir()
	if err != nil {
		t.Skipf("no user cache dir: %v", err)
	}
	flagDir := filepath.Join(root, "flag")
	envDir := filepath.Join(root, "env")
	plugDir := filepath.Join(root, "plugin")

	cases := []struct {
		name, flag, env, plug, want string
	}{
		{"flag beats all", flagDir, envDir, plugDir, flagDir},
		{"env beats plugin", "", envDir, plugDir, envDir},
		{"plugin beats cache", "", "", plugDir, plugDir},
		{"cache fallback", "", "", "", filepath.Join(cacheBase, "mirasec")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MIRASEC_DATA_DIR", tc.env)
			t.Setenv("CLAUDE_PLUGIN_DATA", tc.plug)
			got, err := ResolveDataDir(tc.flag)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			fi, err := os.Stat(got)
			if err != nil || !fi.IsDir() {
				t.Fatalf("dir not created: %v", err)
			}
			if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
				t.Fatalf("mode %v, want 0700", fi.Mode().Perm())
			}
		})
	}
}
