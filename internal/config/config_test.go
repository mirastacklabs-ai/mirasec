package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad_AppliesEnvironmentOverrides(t *testing.T) {
	tmpDir := t.TempDir()
	yml := `
server:
  name: test
  port: 8020
storage:
  driver: sqlite
  sqlite:
    path: "data/mirasec.db"
    wal_mode: true
    max_open_conns: 1
    conn_max_lifetime_seconds: 0
  job_queue:
    workers: 0
    poll_interval_ms: 500
    claim_lease_seconds: 300
    batch_size: 100
  mariadb:
    dsn: ""
signatures:
  base_dir: "signatures/codescan"
quantum:
  policy_path: ""
scanning:
  offensive_tests: false
  source_code_languages: []
scanner:
  chunkPrefixForLargeCidrs: 24
  dynamicChunkingEnabled: true
`
	path := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(path, []byte(yml), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("MIRASEC_STORAGE_DRIVER", "mariadb")
	t.Setenv("MIRASEC_SQLITE_PATH", "/tmp/test.db")
	t.Setenv("MIRASEC_SQLITE_WAL_MODE", "false")
	t.Setenv("MIRASEC_SQLITE_MAX_OPEN_CONNS", "4")
	t.Setenv("MIRASEC_MARIADB_DSN", "user:pass@tcp(localhost:3306)/db")
	t.Setenv("MIRASEC_JOB_QUEUE_WORKERS", "3")
	t.Setenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS", "250")
	t.Setenv("MIRASEC_JOB_QUEUE_CLAIM_LEASE_SECONDS", "600")
	t.Setenv("MIRASEC_JOB_QUEUE_BATCH_SIZE", "50")
	t.Setenv("MIRASEC_SIGNATURES_BASE_DIR", "sig/dir")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Storage.Driver != "mariadb" {
		t.Errorf("Driver = %q, want mariadb", cfg.Storage.Driver)
	}
	if cfg.Storage.SQLite.Path != "/tmp/test.db" {
		t.Errorf("SQLite.Path = %q, want /tmp/test.db", cfg.Storage.SQLite.Path)
	}
	if cfg.Storage.SQLite.WALMode {
		t.Error("SQLite.WALMode = true, want false")
	}
	if cfg.Storage.SQLite.MaxOpenConns != 4 {
		t.Errorf("SQLite.MaxOpenConns = %d, want 4", cfg.Storage.SQLite.MaxOpenConns)
	}
	if cfg.Storage.MariaDB.DSN != "user:pass@tcp(localhost:3306)/db" {
		t.Errorf("MariaDB.DSN = %q", cfg.Storage.MariaDB.DSN)
	}
	if cfg.Storage.JobQueue.Workers != 3 {
		t.Errorf("JobQueue.Workers = %d, want 3", cfg.Storage.JobQueue.Workers)
	}
	if cfg.Storage.JobQueue.PollIntervalMS != 250 {
		t.Errorf("JobQueue.PollIntervalMS = %d, want 250", cfg.Storage.JobQueue.PollIntervalMS)
	}
	if cfg.Storage.JobQueue.ClaimLeaseSeconds != 600 {
		t.Errorf("JobQueue.ClaimLeaseSeconds = %d, want 600", cfg.Storage.JobQueue.ClaimLeaseSeconds)
	}
	if cfg.Storage.JobQueue.BatchSize != 50 {
		t.Errorf("JobQueue.BatchSize = %d, want 50", cfg.Storage.JobQueue.BatchSize)
	}
	if cfg.Signatures.BaseDir != "sig/dir" {
		t.Errorf("Signatures.BaseDir = %q", cfg.Signatures.BaseDir)
	}
}

func TestLoad_InvalidBoolOverrideReturnsError(t *testing.T) {
	tmpDir := t.TempDir()
	yml := `
server:
  name: test
  port: 8020
storage:
  driver: sqlite
  sqlite:
    path: "data/mirasec.db"
    wal_mode: true
  mariadb:
    dsn: ""
signatures:
  base_dir: ""
quantum:
  policy_path: ""
scanning:
  offensive_tests: false
  source_code_languages: []
scanner:
  chunkPrefixForLargeCidrs: 24
  dynamicChunkingEnabled: true
`
	path := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(path, []byte(yml), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("MIRASEC_SQLITE_WAL_MODE", "notabool")
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid bool override")
	}
	if !contains(err.Error(), "invalid MIRASEC_SQLITE_WAL_MODE") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsHelper(s, substr))
}

func containsHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestJobQueueConfig_Defaults(t *testing.T) {
	j := JobQueueConfig{}
	if j.PollInterval() != 500*time.Millisecond {
		t.Errorf("PollInterval = %v, want 500ms", j.PollInterval())
	}
	if j.ClaimLease() != 300*time.Second {
		t.Errorf("ClaimLease = %v, want 300s", j.ClaimLease())
	}
	if j.EffectiveBatchSize() != 100 {
		t.Errorf("EffectiveBatchSize = %d, want 100", j.EffectiveBatchSize())
	}
}

func TestSQLiteConfig_Defaults(t *testing.T) {
	s := SQLiteConfig{}
	if s.EffectiveMaxOpenConns() != 1 {
		t.Errorf("EffectiveMaxOpenConns = %d, want 1", s.EffectiveMaxOpenConns())
	}
	if s.ConnMaxLifetime() != 0 {
		t.Errorf("ConnMaxLifetime = %v, want 0", s.ConnMaxLifetime())
	}
}

func TestLoad_DefaultsDriver(t *testing.T) {
	tmpDir := t.TempDir()
	yml := `
server:
  name: test
  port: 8020
storage:
  sqlite:
    path: "data/mirasec.db"
    wal_mode: true
  mariadb:
    dsn: ""
signatures:
  base_dir: ""
quantum:
  policy_path: ""
scanning:
  offensive_tests: false
  source_code_languages: []
scanner:
  chunkPrefixForLargeCidrs: 24
  dynamicChunkingEnabled: true
`
	path := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(path, []byte(yml), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Storage.NormalizedDriver() != "sqlite" {
		t.Errorf("NormalizedDriver = %q, want sqlite", cfg.Storage.NormalizedDriver())
	}
}

func TestLoad_EmptyConfigResolvesToSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.Driver != "sqlite" || cfg.Storage.NormalizedDriver() != "sqlite" {
		t.Fatalf("driver = %q, want sqlite", cfg.Storage.Driver)
	}
	if cfg.Storage.SQLite.Path != "" {
		t.Fatalf("sqlite path must stay unset so the app derives it from the data dir, got %q", cfg.Storage.SQLite.Path)
	}
	if d := Default().Storage.Driver; d != "sqlite" {
		t.Fatalf("Default driver = %q", d)
	}
}

func TestLoad_EmptyPathMissingFileUsesDefaultsAndEnv(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("MIRASEC_SQLITE_PATH", "/tmp/override.db")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load(\"\") with no config.yaml: %v", err)
	}
	if cfg.Storage.NormalizedDriver() != "sqlite" {
		t.Fatalf("driver %q", cfg.Storage.Driver)
	}
	if cfg.Storage.SQLite.Path != "/tmp/override.db" {
		t.Fatalf("env override not applied: %q", cfg.Storage.SQLite.Path)
	}
}

func TestLoad_ExplicitMissingPathIsError(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected error for explicit missing path")
	}
}

func TestResolve_IgnoresCwdConfigAndAppliesEnv(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("server:\n  port: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MIRASEC_SQLITE_PATH", "/tmp/x.db")
	cfg, err := Resolve("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 8020 || cfg.Storage.SQLite.Path != "/tmp/x.db" {
		t.Fatalf("cwd config.yaml leaked or env ignored: port=%d path=%q", cfg.Server.Port, cfg.Storage.SQLite.Path)
	}
}

func TestResolve_FileOverDefaultsAndMissingFileErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("server:\n  port: 9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Resolve(p)
	if err != nil || cfg.Server.Port != 9 || cfg.Storage.Driver != "sqlite" {
		t.Fatalf("cfg=%+v err=%v", cfg.Server, err)
	}
	if _, err := Resolve(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("missing explicit file must error")
	}
}

func TestLoad_AllowPrivateGitHostsDefaultsOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  allow_private_git_hosts: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil || !cfg.Server.AllowPrivateGitHosts {
		t.Fatalf("cfg=%+v err=%v", cfg.Server, err)
	}
	def, err := Load("")
	if err != nil || def.Server.AllowPrivateGitHosts {
		t.Fatalf("default must be off: %+v err=%v", def.Server, err)
	}
}
