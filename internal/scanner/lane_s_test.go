package scanner

import (
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func walkWith(t *testing.T, root string, o WalkOptions) ([]string, WalkStats) {
	t.Helper()
	var seen []string
	st, err := WalkSourceWith(root, o, func(rel string, _ fs.DirEntry) error {
		seen = append(seen, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(seen)
	return seen, st
}

func TestWalkSourceWith_ExcludeDirsAndExts(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"main.go":                 "package x",
		"gen/a.go":                "package x",
		"src/gen/b.go":            "package x",
		"src/e.txt":               "x",
		"src/d.go":                "package x",
		"node_modules/n.go":       "package x",
		".github/workflows/w.yml": "x",
	})
	seen, st := walkWith(t, root, WalkOptions{ExcludeDirs: []string{"gen"}, ExcludeExts: []string{".TXT"}})
	want := "main.go,src/d.go"
	if got := strings.Join(seen, ","); got != want {
		t.Fatalf("seen = %s, want %s", got, want)
	}
	// node_modules, .github and the two gen dirs
	if st.SkippedDirs != 4 || st.Files != 2 || st.SkippedExcluded != 1 {
		t.Fatalf("stats = %+v", st)
	}

	seen, st = walkWith(t, root, WalkOptions{ExcludeExts: []string{"go"}})
	if strings.Join(seen, ",") != "src/e.txt" || st.Files != 1 || st.SkippedExcluded != 4 {
		t.Fatalf("ext exclude: seen %v stats %+v", seen, st)
	}
}

func TestWalkSource_BuiltinDirsUnified(t *testing.T) {
	// the union of the old walk list and the old detector list
	for _, d := range []string{".git", "node_modules", "dist", "build", "target", ".venv", "venv", "__pycache__", ".gradle", ".idea", ".github", ".gitlab"} {
		if !builtinSkipDirs[d] {
			t.Errorf("%s missing from the built-in skip dirs", d)
		}
	}
	if len(builtinSkipDirs) != 12 {
		t.Errorf("built-in skip dirs = %d, want 12", len(builtinSkipDirs))
	}
}

func javaRSA() map[string]string {
	return map[string]string{
		"a/Main.java":     `KeyPairGenerator.getInstance("RSA");`,
		"gen/Gen.java":    `KeyPairGenerator.getInstance("RSA");`,
		"a/Ext.generated": `KeyPairGenerator.getInstance("RSA");`,
	}
}

func rsaJavaSig() store.Signature {
	return jcaSig("rsa-java", 0.8, `KeyPairGenerator\.getInstance\("(RSA)"\)`)
}

func TestDetector_ExcludeDirsAndExtsAreNotScannedOrCounted(t *testing.T) {
	root := writeFiles(t, javaRSA())
	d := NewCodescanDetector(&fakeStoreForDetector{sigs: []store.Signature{rsaJavaSig()}})
	dets, err := d.Detect(t.Context(), root)
	if err != nil || len(dets) != 2 {
		t.Fatalf("baseline: %d detections, err %v", len(dets), err)
	}
	baseFiles := d.Coverage.Languages

	d = NewCodescanDetector(&fakeStoreForDetector{sigs: []store.Signature{rsaJavaSig()}})
	d.IgnoreDirs = []string{"gen"}
	d.IgnoreExts = []string{"generated"}
	dets, err = d.Detect(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 1 || dets[0].Evidence[0].File != filepath.Join(root, "a", "Main.java") {
		t.Fatalf("detections = %+v", dets)
	}
	if d.WalkStats.Files != 1 || d.WalkStats.SkippedDirs != 1 || d.WalkStats.SkippedExcluded != 1 {
		t.Fatalf("walk stats = %+v", d.WalkStats)
	}
	var javaFiles, baseJava int
	for _, l := range d.Coverage.Languages {
		if l.Language == "java" {
			javaFiles = l.Files
		}
	}
	for _, l := range baseFiles {
		if l.Language == "java" {
			baseJava = l.Files
		}
	}
	if javaFiles != 1 || baseJava != 2 {
		t.Fatalf("java files counted for coverage: %d (excluded run) vs %d (baseline)", javaFiles, baseJava)
	}
}

func TestDetector_TruncationAggregates(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	old := logging.Logger
	logging.Logger = zap.New(core).Sugar()
	defer func() { logging.Logger = old }()

	line := "KeyPairGenerator.getInstance(\"RSA\");\n"
	files := map[string]string{}
	for _, n := range []string{"A.java", "B.java", "C.java", "D.java", "E.java", "F.java", "G.java"} {
		files[n] = strings.Repeat(line, maxMatchesPerPattern+3)
	}
	files["ok.java"] = line
	d := NewCodescanDetector(&fakeStoreForDetector{sigs: []store.Signature{rsaJavaSig()}})
	if _, err := d.Detect(t.Context(), writeFiles(t, files)); err != nil {
		t.Fatal(err)
	}
	ws := d.WalkStats
	if ws.TruncatedPatterns != 7 || ws.TruncatedFiles != 7 || ws.DroppedMatches != 21 {
		t.Fatalf("stats = %+v", ws)
	}
	var trunc []string
	for _, e := range logs.All() {
		if strings.Contains(e.Message, "match limit") {
			trunc = append(trunc, e.Message)
		}
	}
	if len(trunc) != 1 {
		t.Fatalf("truncation log lines = %d (%v), want exactly 1 aggregate line", len(trunc), trunc)
	}
	ctx := logs.All()[len(logs.All())-1].ContextMap()
	if ctx["patterns"] != int64(7) || ctx["files"] != int64(7) || ctx["dropped"] != int64(21) {
		t.Fatalf("log fields = %v", ctx)
	}
	ex, _ := ctx["examples"].([]any)
	if len(ex) != 5 || !strings.HasSuffix(ex[0].(string), "A.java:rsa-java") {
		t.Fatalf("examples = %v", ctx["examples"])
	}
}

func TestDetector_NoTruncationNoLog(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	old := logging.Logger
	logging.Logger = zap.New(core).Sugar()
	defer func() { logging.Logger = old }()
	d := NewCodescanDetector(&fakeStoreForDetector{sigs: []store.Signature{rsaJavaSig()}})
	if _, err := d.Detect(t.Context(), writeFiles(t, map[string]string{"A.java": `KeyPairGenerator.getInstance("RSA");`})); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 0 || d.WalkStats.TruncatedPatterns != 0 {
		t.Fatalf("unexpected truncation output: %v %+v", logs.All(), d.WalkStats)
	}
}

func TestLazyLineIndex(t *testing.T) {
	content := "a\nbb\nccc\n"
	l := newLazyLineIndex(content)
	if l.built {
		t.Fatal("index built before first use")
	}
	line, col := l.get().pos(5)
	if !l.built || line != 3 || col != 1 {
		t.Fatalf("built=%v pos=(%d,%d)", l.built, line, col)
	}
	if l.get().lineText(content, 3) != "bb" {
		t.Fatal("lineText")
	}
}
