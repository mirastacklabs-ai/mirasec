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
	"github.com/mirastacklabs-ai/mirasec/internal/fixturemarks"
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
	if _, old := props["mirasec:file-languages"]; old {
		t.Fatal("mirasec:file-languages must be replaced by mirasec:languages")
	}
	var langs map[string]int
	if err := json.Unmarshal([]byte(props["mirasec:languages"]), &langs); err != nil {
		t.Fatalf("mirasec:languages: %v (%q)", err, props["mirasec:languages"])
	}
	if want := (map[string]int{"go": 2, "java": 3, "python": 1}); fmt.Sprint(langs) != fmt.Sprint(want) {
		t.Fatalf("mirasec:languages = %v, want %v", langs, want)
	}
	if props["mirasec:walk.truncatedMatches"] != "0" {
		t.Fatalf("mirasec:walk.truncatedMatches = %q", props["mirasec:walk.truncatedMatches"])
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

func TestEngine_LocalPath_ComponentsAreAlgorithmsWithOccurrences(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-comps")
	st := newSeededStore(t, scanID)
	root, _ := filepath.Abs(fixtureCryptoApp)
	_, bom := runLocal(t, st, scanID, root)
	sigs, err := st.ListSignatures(context.Background(), "", 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	sigIDs := map[string]bool{}
	for _, s := range sigs {
		sigIDs[strings.ToLower(s.ID)] = true
	}
	comps, _ := bom["components"].([]any)
	if len(comps) == 0 {
		t.Fatal("no components")
	}
	withOcc, manifest := 0, 0
	for _, c := range comps {
		m := c.(map[string]any)
		name, _ := m["name"].(string)
		if m["purl"] == "pkg:golang/example.com/cryptoapp" && m["bom-ref"] != nil {
			manifest++
		}
		if strings.ContainsAny(name, "( \t") || sigIDs[strings.ToLower(name)] {
			t.Errorf("component named like a signature or call site: %q", name)
		}
		if _, has := m["description"]; has {
			t.Errorf("component %q has a description", name)
		}
		if ev, ok := m["evidence"].(map[string]any); ok && len(ev["occurrences"].([]any)) > 0 {
			withOcc++
		}
	}
	if withOcc == 0 {
		t.Fatal("no component carries evidence.occurrences")
	}
	if manifest != 1 {
		t.Fatalf("go.mod component with purl and bom-ref: %d, want 1", manifest)
	}
}

const fixtureJVMCrypto = "../../../testdata/fixtures/jvmcrypto"

// Every marked site of the JVM fixture is an occurrence of a
// cryptographic-asset component named after its algorithm; no noise components.
func TestEngine_JVMCrypto_OccurrencesCoverEverySite(t *testing.T) {
	marks, err := fixturemarks.Load(fixtureJVMCrypto)
	if err != nil || len(marks) == 0 {
		t.Fatalf("markers: %d, %v", len(marks), err)
	}
	scanID := uuid.NewV5(uuid.NamespaceDNS, "jvm-1")
	st := newSeededStore(t, scanID)
	root, _ := filepath.Abs(fixtureJVMCrypto)
	_, bom := runLocal(t, st, scanID, root)

	// the exact multiset of (algorithm, file, line) over all occurrences must
	// equal the markers: no misses, no extras, no duplicates
	var have []string
	comps, _ := bom["components"].([]any)
	for _, c := range comps {
		m := c.(map[string]any)
		name, _ := m["name"].(string)
		switch strings.ToLower(name) {
		case "pqc-hints", "manifest-gradle-gav", "bouncycastle-algorithms":
			t.Errorf("noise component %q", name)
		}
		if strings.Contains(name, "(") {
			t.Errorf("component named after a call site: %q", name)
		}
		if m["type"] != "cryptographic-asset" {
			continue
		}
		ev, _ := m["evidence"].(map[string]any)
		occs, _ := ev["occurrences"].([]any)
		for _, o := range occs {
			om := o.(map[string]any)
			have = append(have, fmt.Sprintf("%s %s:%d", strings.ToUpper(name), om["location"], int(om["line"].(float64))))
		}
	}
	var want []string
	for _, mk := range marks {
		want = append(want, fmt.Sprintf("%s %s:%d", strings.ToUpper(mk.Name), mk.Path, mk.Line))
	}
	sort.Strings(have)
	sort.Strings(want)
	if strings.Join(have, "\n") != strings.Join(want, "\n") {
		t.Fatalf("occurrences differ.\n got:\n%s\nwant:\n%s", strings.Join(have, "\n"), strings.Join(want, "\n"))
	}
}

func TestEngine_UserExclusionsShowInBOMProperties(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "local-excl")
	st := newSeededStore(t, scanID)
	root, _ := filepath.Abs(fixtureCryptoApp)
	eng := New(st, nil, "", WithIgnores([]string{"ghost"}, []string{".java"})).(*CBOMEngine)
	if _, err := eng.ProcessScan(context.Background(), map[string]any{"path": root, "scanId": scanID.String(), "projectIdentifier": "p"}); err != nil {
		t.Fatal(err)
	}
	env, _ := st.GetCBOM(context.Background(), scanID)
	props := bomProps(env.CycloneDX)
	if props["mirasec:walk.skippedExcluded"] != "3" || props["mirasec:scan.excludeDirs"] != `["ghost"]` || props["mirasec:scan.excludeExts"] != `[".java"]` {
		t.Fatalf("exclusion props = %v", props)
	}
	if props["mirasec:walk.truncatedPatterns"] != "0" || props["mirasec:walk.truncatedFiles"] != "0" || props["mirasec:walk.skippedBuiltin"] != "0" {
		t.Fatalf("truncation props = %v", props)
	}
	// no user lists: the list properties are absent, the count stays 0
	scanID2 := uuid.NewV5(uuid.NamespaceDNS, "local-noexcl")
	_, bom := runLocal(t, newSeededStore(t, scanID2), scanID2, root)
	p2 := bomProps(bom)
	if _, ok := p2["mirasec:scan.excludeDirs"]; ok || p2["mirasec:walk.skippedExcluded"] != "0" {
		t.Fatalf("props = %v", p2)
	}
}
