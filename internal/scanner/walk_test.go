package scanner

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func writeFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func collect(t *testing.T, root string) ([]string, WalkStats) {
	t.Helper()
	var seen []string
	st, err := WalkSource(root, func(rel string, d fs.DirEntry) error {
		seen = append(seen, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return seen, st
}

func TestWalkSource_SkipsVendoredDirs(t *testing.T) {
	root := t.TempDir()
	rsa := []byte("rsa.GenerateKey(rand.Reader, 2048)")
	writeFile(t, filepath.Join(root, "node_modules", "x", "a.go"), rsa)
	writeFile(t, filepath.Join(root, "vendor", "b.go"), rsa)
	writeFile(t, filepath.Join(root, "main.go"), rsa)
	seen, st := collect(t, root)
	if len(seen) != 1 || seen[0] != "main.go" {
		t.Fatalf("seen = %v", seen)
	}
	if st.SkippedDirs != 2 || st.Files != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestWalkSource_DoesNotFollowSymlinkOutsideRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret.go"), []byte("rsa.GenerateKey"))
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "ok.go"), []byte("package x"))
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	seen, st := collect(t, root)
	if len(seen) != 1 || seen[0] != "ok.go" {
		t.Fatalf("seen = %v", seen)
	}
	if st.SkippedSymlinks != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestWalkSource_SymlinkLoop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "ok.go"), []byte("package x"))
	if err := os.Symlink(".", filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = collect(t, root)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("walk did not terminate on symlink loop")
	}
}

func TestWalkSource_SkipsLargeAndUnreadable(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "big.bin"), make([]byte, 3<<20))
	writeFile(t, filepath.Join(root, "ok.go"), []byte("package x"))
	unreadable := runtime.GOOS != "windows" && os.Geteuid() != 0
	if unreadable {
		p := filepath.Join(root, "locked.go")
		writeFile(t, p, []byte("package y"))
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
	}
	seen, st := collect(t, root)
	if st.SkippedLarge != 1 {
		t.Fatalf("stats = %+v", st)
	}
	if unreadable && st.SkippedUnreadable != 1 {
		t.Fatalf("stats = %+v", st)
	}
	if len(seen) != 1 {
		t.Fatalf("seen = %v", seen)
	}
}
