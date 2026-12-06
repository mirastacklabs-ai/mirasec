package cbom

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	gg "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

const fixtureCryptoApp = "../../../testdata/fixtures/cryptoapp"

// newSeededStore returns a SQLite store with the shipped signatures loaded and
// a pending scan job for scanID.
func newSeededStore(t *testing.T, scanID uuid.UUID) store.Store {
	t.Helper()
	st, err := store.NewSQLiteStore(config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := signatures.SeedSignatures(ctx, st, os.DirFS("../../../signatures"), "."); err != nil {
		t.Fatalf("seed signatures: %v", err)
	}
	job := models.ScanJob{ID: scanID, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}
	if err := st.CreateScanJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	return st
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		defer func() { _ = out.Close() }()
		_, err = io.Copy(out, in)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func treeDigest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, _ := d.Info()
		rel, _ := filepath.Rel(root, p)
		lines = append(lines, fmt.Sprintf("%s|%d|%d", rel, info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	sort.Strings(lines)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(lines, "\n"))))
}

func runLocal(t *testing.T, st store.Store, scanID uuid.UUID, path string) (*CBOMEngine, map[string]any) {
	t.Helper()
	eng := New(st, nil, "").(*CBOMEngine)
	_, err := eng.ProcessScan(context.Background(), map[string]any{"path": path, "scanId": scanID.String(), "projectIdentifier": "p"})
	if err != nil {
		t.Fatalf("ProcessScan: %v", err)
	}
	env, err := st.GetCBOM(context.Background(), scanID)
	if err != nil || env == nil {
		t.Fatalf("GetCBOM: %v %v", env, err)
	}
	return eng, env.CycloneDX
}

func bomProps(bom map[string]any) map[string]string {
	out := map[string]string{}
	md, _ := bom["metadata"].(map[string]any)
	props, _ := md["properties"].([]any)
	for _, p := range props {
		m := p.(map[string]any)
		out[m["name"].(string)] = m["value"].(string)
	}
	return out
}

func TestEngine_LocalPath_ProducesCBOMWithoutClone(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-1")
	st := newSeededStore(t, scanID)
	root, _ := filepath.Abs(fixtureCryptoApp)
	_, bom := runLocal(t, st, scanID, root)
	if bom["specVersion"] != "1.6" {
		t.Fatalf("specVersion = %v", bom["specVersion"])
	}
	props := bomProps(bom)
	if _, leaked := props["mirasec:source.path"]; leaked {
		t.Fatalf("absolute source path leaked into the BOM: %v", props)
	}
	if got := props["mirasec:source.name"]; got != filepath.Base(root) {
		t.Fatalf("source.name = %q want %q", got, filepath.Base(root))
	}
	if props["mirasec:walk.files"] == "" || props["mirasec:walk.skippedLarge"] == "" || props["mirasec:walk.skippedDirs"] == "" {
		t.Fatalf("walk stats missing from BOM properties: %v", props)
	}
	var langs map[string]any
	_ = json.Unmarshal([]byte(props["mirasec:file-languages"]), &langs)
	if len(langs) > 0 {
		for k := range langs {
			if filepath.IsAbs(k) || strings.Contains(k, root) {
				t.Fatalf("file-language key not relative to the scan root: %q", k)
			}
		}
	}
	qf, err := st.ListQuantumFindings(context.Background(), scanID, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	vuln := false
	for _, f := range qf {
		if f.Vulnerable {
			vuln = true
		}
	}
	if !vuln {
		for _, f := range qf {
			t.Logf("finding %+v", f)
		}
		as, _ := st.ListCryptoAssets(context.Background(), scanID, 1000, 0)
		for _, a := range as {
			t.Logf("asset %s %s %v", a.Name, a.AssetType, a.Metadata)
		}
		t.Fatalf("expected a vulnerable quantum finding, got %d findings", len(qf))
	}
	assets, _ := st.ListCryptoAssets(context.Background(), scanID, 1000, 0)
	if len(assets) == 0 {
		t.Fatal("expected crypto assets")
	}
	for _, a := range assets {
		for _, ev := range a.Evidence {
			if ev.File != "" && (filepath.IsAbs(ev.File) || strings.Contains(ev.File, "..")) {
				t.Fatalf("evidence path not relative to root: %q", ev.File)
			}
		}
	}
	if _, ok := props["mirasec:file-languages"]; !ok {
		t.Fatal("expected file-language mapping in BOM")
	}
	job, _ := st.GetScanJob(context.Background(), scanID)
	if job == nil || job.Metadata["walkStats"] == nil {
		t.Fatalf("expected walkStats in job metadata, got %+v", job)
	}
}

func TestEngine_LocalPath_LeavesFolderUnchanged(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-2")
	st := newSeededStore(t, scanID)
	root := t.TempDir()
	copyTree(t, fixtureCryptoApp, root)
	before := treeDigest(t, root)
	runLocal(t, st, scanID, root)
	if after := treeDigest(t, root); after != before {
		t.Fatalf("folder changed by scan: %s != %s", before, after)
	}
	if _, err := os.Stat(filepath.Join(root, "mirasec_file_languages.json")); err == nil {
		t.Fatal("language map written into scanned root")
	}
}

func TestEngine_LocalPath_RecordsGitCommit(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-3")
	st := newSeededStore(t, scanID)
	root := t.TempDir()
	copyTree(t, fixtureCryptoApp, root)
	r, err := gg.PlainInit(root, false)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := r.Worktree()
	if _, err := w.Add("main.go"); err != nil {
		t.Fatal(err)
	}
	h, err := w.Commit("init", &gg.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
	if err != nil {
		t.Fatal(err)
	}
	_, bom := runLocal(t, st, scanID, root)
	if got := bomProps(bom)["mirasec:source.commit"]; got != h.String() {
		t.Fatalf("source.commit = %q want %q", got, h.String())
	}
}

func TestEngine_LocalPath_JavaCaptureNameIsClassified(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-java")
	st := newSeededStore(t, scanID)
	root, _ := filepath.Abs(fixtureCryptoApp)
	runLocal(t, st, scanID, root)
	ctx := context.Background()
	assets, _ := st.ListCryptoAssets(ctx, scanID, 1000, 0)
	qf, _ := st.ListQuantumFindings(ctx, scanID, 1000, 0)
	vulnByAsset := map[uuid.UUID]bool{}
	for _, f := range qf {
		vulnByAsset[f.AssetID] = f.Vulnerable
	}
	// file -> expected asset name
	want := map[string]string{"KeyGen.java": "RSA", "Wrap.java": "RSA/ECB/PKCS1PADDING"}
	for file, name := range want {
		found := false
		for _, a := range assets {
			for _, ev := range a.Evidence {
				if filepath.Base(ev.File) == file && a.Name == name {
					found = true
					if !vulnByAsset[a.ID] {
						t.Errorf("%s asset %q not vulnerable", file, name)
					}
				}
			}
		}
		if !found {
			for _, a := range assets {
				t.Logf("asset %q %v", a.Name, a.Evidence)
			}
			t.Errorf("no asset %q from %s", name, file)
		}
	}
}

func TestEngine_LocalPath_SymlinkRootIsScanned(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-symroot")
	st := newSeededStore(t, scanID)
	link := filepath.Join(t.TempDir(), "link")
	abs, _ := filepath.Abs(fixtureCryptoApp)
	if err := os.Symlink(abs, link); err != nil {
		t.Skip("symlinks unavailable")
	}
	runLocal(t, st, scanID, link)
	assets, _ := st.ListCryptoAssets(context.Background(), scanID, 1000, 0)
	if len(assets) == 0 {
		t.Fatal("symlinked root produced no assets")
	}
}

func TestEngine_LocalPath_UnreadableRootFailsAndCleansArtifacts(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("root can read anything; chmod 0 does not make a directory unreadable on Windows")
	}
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-unreadable")
	st := newSeededStore(t, scanID)
	root := t.TempDir()
	copyTree(t, fixtureCryptoApp, root)
	if err := os.Chmod(root, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o755) })
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	eng := New(st, nil, "").(*CBOMEngine)
	_, err := eng.ProcessScan(context.Background(), map[string]any{"path": root, "scanId": scanID.String(), "projectIdentifier": "p"})
	if err == nil {
		t.Fatal("expected ProcessScan to fail for an unreadable root")
	}
	left, _ := os.ReadDir(tmp)
	if len(left) != 0 {
		t.Fatalf("artifact dir left behind after error: %v", left)
	}
}

func TestCodescanDetect_MissingRootReturnsError(t *testing.T) {
	st := newSeededStore(t, uuid.NewV5(uuid.NamespaceDNS, "missing-root"))
	cd := scanner.NewCodescanDetector(st)
	cd.ArtifactDir = t.TempDir()
	if _, err := cd.Detect(context.Background(), filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("expected Detect to propagate the walk error")
	}
}

type failingSigStore struct{ store.Store }

func (failingSigStore) ListSignatures(context.Context, string, int, int) ([]store.Signature, error) {
	return nil, fmt.Errorf("boom")
}

func TestEngine_LocalPath_ArtifactDirRemovedAfterError(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-err")
	st := newSeededStore(t, scanID)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	eng := New(failingSigStore{st}, nil, "").(*CBOMEngine)
	root, _ := filepath.Abs(fixtureCryptoApp)
	if _, err := eng.ProcessScan(context.Background(), map[string]any{"path": root, "scanId": scanID.String(), "projectIdentifier": "p"}); err == nil {
		t.Fatal("expected ProcessScan to fail")
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("artifact dir left behind after error: %v", left)
	}
}
