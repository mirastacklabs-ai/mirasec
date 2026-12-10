package scanner

import (
	"path/filepath"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

func TestLanguageOf(t *testing.T) {
	cases := map[string]string{
		"a/x.cpp": "cpp", "x.h": "c", "x.hh": "cpp", "x.hxx": "cpp", "x.h++": "cpp", "x.ipp": "cpp", "x.inl": "cpp", "x.tpp": "cpp",
		"x.mjs": "javascript", "x.cjs": "javascript", "x.mts": "typescript", "x.cts": "typescript",
		"x.pyi": "python", "x.pyw": "python", "x.m": "objective-c", "x.mm": "objective-cpp", "x.pl": "perl",
		"x.dart": "dart", "x.exs": "elixir", "x.erl": "erlang", "x.lua": "lua", "x.hs": "haskell", "x.vb": "visualbasic", "x.fs": "fsharp",
		"x.sh": "shell", "a/b.BASH": "shell", "x.zsh": "shell", "x.ksh": "shell",
		"x.proto": "", "x.bzl": "", "x.json": "", "package.json": "javascript", "Cargo.toml": "rust", "X.CPP": "cpp",
	}
	for in, want := range cases {
		if got := LanguageOf(in); got != want {
			t.Errorf("LanguageOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func langSig(id, lang string) store.Signature {
	return store.Signature{ID: id, Language: lang, PatternsJSON: `[{"type":"regex","value":"\\bOSSL_CALL\\(([A-Z]+)\\)"}]`}
}

func TestDetector_LanguageCases(t *testing.T) {
	call := "OSSL_CALL(RSA)\n"
	files := map[string]string{
		"a/ns.cpp":    "namespace x {}\n" + call, // extension wins over content heuristics
		"a/h.h":       call,
		"a/cc.cc":     call,
		"a/t.ts":      call,
		"a/p.proto":   "package x;\n" + call,
		"a/data.json": call,
		"a/script":    "#!/usr/bin/env python3\n" + call,
	}
	byLang := func(lang string) map[string]string {
		got := map[string]string{}
		for _, d := range detectDir(t, []store.Signature{langSig("s", lang)}, 2, files) {
			got[filepath.Base(d.Evidence[0].File)] = d.Language
		}
		return got
	}
	c := byLang("c")
	if c["h.h"] != "c" || c["cc.cc"] != "cpp" || c["ns.cpp"] != "cpp" {
		t.Errorf("c rules: %v", c)
	}
	if len(c) != 3 {
		t.Errorf("c rules matched unexpected files: %v", c)
	}
	if ts := byLang("javascript"); ts["t.ts"] != "typescript" || len(ts) != 1 {
		t.Errorf("javascript rules: %v", ts)
	}
	if g := byLang("go"); len(g) != 0 {
		t.Errorf(".proto/.json must get no go rule: %v", g)
	}
	if j := byLang("java"); len(j) != 0 {
		t.Errorf(".json must get no java rule: %v", j)
	}
	if p := byLang("python"); p["script"] != "python" || len(p) != 1 {
		t.Errorf("shebang script: %v", p)
	}
	gen := byLang("generic")
	if gen["p.proto"] != "generic" || gen["data.json"] != "generic" || len(gen) != 2 {
		t.Errorf("generic rules reach unknown-language files only: %v", gen)
	}
}

func TestDetectLanguageAdvanced_ShebangInterpreter(t *testing.T) {
	for first, want := range map[string]string{
		"#!/bin/sh": "shell", "#!/bin/bash -e": "shell", "#!/usr/bin/env bash": "shell", "#!/usr/bin/env -S bash -eu": "shell",
		"#!/usr/bin/env FOO=1 zsh": "shell", "#!/usr/bin/ksh": "shell", "#!/bin/dash": "shell", "#!/usr/local/bin/ash": "shell",
		"#!/usr/bin/env python3": "python", "#!/usr/bin/env node": "javascript",
		"#!/usr/bin/env fish": "", "#!/usr/bin/pwsh": "", "#!/usr/bin/env pwsh": "", "#!/usr/bin/perl": "", "#!/usr/bin/ruby": "",
		"#!/opt/shiny/run": "", "#!/usr/bin/env ssh-agent": "",
	} {
		if got := detectLanguageAdvanced("x", first+"\nxyz\n"); got != want {
			t.Errorf("%q: %q, want %q", first, got, want)
		}
	}
}
