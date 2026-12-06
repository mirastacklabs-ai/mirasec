package setup

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func joinPath(elem ...string) string { return filepath.Join(elem...) }

// backupPath returns a free <path>.mirasec.bak[.N]; an existing backup is never overwritten.
func backupPath(path string) string {
	p := path + ".mirasec.bak"
	for i := 1; ; i++ {
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			return p
		}
		p = fmt.Sprintf("%s.mirasec.bak.%d", path, i)
	}
}

func within(dir, root string) bool {
	if root == "" {
		return true
	}
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(dir))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// writeFile writes data to path. If path is a symlink, the link target is
// written (the link survives). An existing file is first copied to a backup
// (returned). The write itself is temp file + rename in the target's directory,
// keeping the original mode (newMode for a new file). Missing parent
// directories are created with dirMode, but only inside root (the harness's own
// config dir; "" = anywhere under the path).
func writeFile(path string, data []byte, newMode, dirMode fs.FileMode, root string, prev []byte, hadPrev bool) (string, error) {
	return writeFileOpt(path, data, newMode, dirMode, root, prev, hadPrev, true)
}

// writeFileOpt is writeFile with the in-place backup switchable (skills are
// backed up to the cache dir instead, never next to the user's files).
func writeFileOpt(path string, data []byte, newMode, dirMode fs.FileMode, root string, prev []byte, hadPrev, doBackup bool) (backup string, err error) {
	if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
		real, rerr := filepath.EvalSymlinks(path)
		if rerr != nil {
			return "", fmt.Errorf("%s is a broken symlink: %w", path, rerr)
		}
		path = real
	}
	dir := filepath.Dir(path)
	if _, serr := os.Stat(dir); errors.Is(serr, fs.ErrNotExist) {
		if !within(dir, root) {
			return "", fmt.Errorf("refusing to create %s outside %s", dir, root)
		}
		if err := os.MkdirAll(dir, dirMode); err != nil {
			return "", err
		}
	}
	mode := newMode
	if fi, serr := os.Stat(path); serr == nil {
		mode = fi.Mode().Perm()
		if !hadPrev {
			return "", fmt.Errorf("%s appeared while setup was running; nothing written", path)
		}
		if doBackup {
			backup = backupPath(path)
			if err := os.WriteFile(backup, prev, mode); err != nil {
				return "", fmt.Errorf("backup failed, nothing written: %w", err)
			}
		}
	}
	tmp, err := os.CreateTemp(dir, ".mirasec-*.tmp")
	if err != nil {
		return backup, err
	}
	name := tmp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return backup, err
	}
	if err := tmp.Chmod(mode); err != nil && !strings.Contains(strings.ToLower(err.Error()), "not supported") {
		_ = tmp.Close()
		cleanup()
		return backup, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return backup, err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return backup, err
	}
	// the file must still be what we read and backed up
	now, nerr := os.ReadFile(path)
	if hadPrev && (nerr != nil || !bytes.Equal(now, prev)) || !hadPrev && nerr == nil {
		cleanup()
		return backup, fmt.Errorf("%s changed while setup was running; nothing written (the backup is untouched)", path)
	}
	if err := os.Rename(name, path); err != nil {
		cleanup()
		return backup, err
	}
	return backup, nil
}
