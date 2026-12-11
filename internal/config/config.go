package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	yaml "gopkg.in/yaml.v3"
)

// Config holds shared configuration for the server and external services.
type Config struct {
	Server     ServerConfig     `yaml:"server"`
	Storage    StorageConfig    `yaml:"storage"`
	Signatures SignaturesConfig `yaml:"signatures"`
	Quantum    QuantumConfig    `yaml:"quantum"`
	Scanning   ScanningConfig   `yaml:"scanning"`
	// Scan holds source-scan ignore lists (see ScanConfig).
	Scan ScanConfig `yaml:"scan"`
	// Scanner contains runtime tuning and limits for the network discovery
	// scanner engine (chunk sizes, concurrency limits, timeouts, etc.).
	Scanner ScannerConfig `yaml:"scanner"`
}

// ScanConfig extends the built-in source-scan skips. It is read only from
// mirasec's own config file, never from the scanned tree.
type ScanConfig struct {
	// ExcludeDirs are directory names (not paths) skipped at any depth, on top
	// of the built-in list.
	ExcludeDirs []string `yaml:"excludeDirs"`
	// ExcludeExts are file name suffixes such as ".pb.go", matched
	// case-insensitively; a missing leading dot is added.
	ExcludeExts []string `yaml:"excludeExts"`
}

// NormalizeExcludes trims, de-duplicates and validates ignore lists. A
// directory is a bare name (no separator, not "." or ".."); an extension gets
// a leading dot and lower case. Empty entries are dropped.
func NormalizeExcludes(dirs, exts []string) ([]string, []string, error) {
	var od, oe []string
	seen := map[string]bool{}
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" || seen["d"+d] {
			continue
		}
		if strings.ContainsAny(d, `/\`) || d == "." || d == ".." {
			return nil, nil, fmt.Errorf("exclude dir %q: want a directory name, not a path", d)
		}
		if strings.ContainsAny(d, "*?[") {
			return nil, nil, fmt.Errorf("exclude dir %q: directory names are exact and case-sensitive (no *, ? or [ patterns)", d)
		}
		seen["d"+d] = true
		od = append(od, d)
	}
	for _, e := range exts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || e == "." {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		if strings.ContainsAny(e, `/\`) {
			return nil, nil, fmt.Errorf("exclude ext %q: want a file extension, not a path", e)
		}
		if !seen["e"+e] {
			seen["e"+e] = true
			oe = append(oe, e)
		}
	}
	return od, oe, nil
}

// ScanningConfig contains runtime toggles for scanning behavior.
type ScanningConfig struct {
	// OffensiveTests enables intrusive vulnerability checks that may impact or
	// probe remote hosts. Defaults to false and must be explicitly enabled.
	OffensiveTests bool `yaml:"offensive_tests"`

	// SourceCodeLanguages defines which languages should be considered for
	// source code scanning. If empty, uses built-in defaults.
	SourceCodeLanguages []string `yaml:"source_code_languages"`
}

// ScannerConfig holds configuration for the network discovery scanner.
type ScannerConfig struct {
	ChunkPrefixForLargeCidrs int  `yaml:"chunkPrefixForLargeCidrs"`
	DynamicChunkingEnabled   bool `yaml:"dynamicChunkingEnabled"`

	MaxConcurrentNmap int `yaml:"maxConcurrentNmap"`
	DiscoverWorkers   int `yaml:"discoverWorkers"`
	PortscanWorkers   int `yaml:"portscanWorkers"`
	EnrichWorkers     int `yaml:"enrichWorkers"`

	// Probe ports for TCP/UDP ping-based discovery
	TCPPingPorts []int `yaml:"tcpPingPorts"`
	UDPPingPorts []int `yaml:"udpPingPorts"`

	// Timing and retries
	TimingTemplate     string `yaml:"timingTemplate"`
	MaxRetries         int    `yaml:"maxRetries"`
	HostTimeoutSeconds int    `yaml:"hostTimeoutSeconds"`
	RTTTimeoutSeconds  int    `yaml:"rttTimeoutSeconds"`

	// Safety caps
	MaxTargetsPerScan     int  `yaml:"maxTargetsPerScan"`
	AllowFullPortRangeOn8 bool `yaml:"allowFullPortRangeOn8"`
}

// ServerConfig describes the HTTP server settings used by the daemon.
type ServerConfig struct {
	Name                   string `yaml:"name"`
	Port                   int    `yaml:"port"`
	ShutdownTimeoutSeconds int    `yaml:"shutdown_timeout_seconds"`
	// AllowPrivateGitHosts lets `serve` on a non-loopback address accept ssh
	// git URLs and hosts that are private or special-use. Off by default.
	AllowPrivateGitHosts bool `yaml:"allow_private_git_hosts"`
}

// StorageConfig describes the persistence backend configuration.
type StorageConfig struct {
	// Driver selects the storage backend: "sqlite" or "mariadb".
	Driver  string        `yaml:"driver"`
	SQLite  SQLiteConfig  `yaml:"sqlite"`
	MariaDB MariaDBConfig `yaml:"mariadb"`
	// JobQueue tunes the SQL-backed scan job queue used by `serve`.
	JobQueue JobQueueConfig `yaml:"job_queue"`
}

// JobQueueConfig tunes the SQL-backed durable scan job queue.
type JobQueueConfig struct {
	// Workers is the number of concurrent scan workers; <= 0 means runtime.NumCPU().
	Workers           int `yaml:"workers"`
	PollIntervalMS    int `yaml:"poll_interval_ms"`
	ClaimLeaseSeconds int `yaml:"claim_lease_seconds"`
	BatchSize         int `yaml:"batch_size"`
}

// PollInterval returns the effective poll interval, defaulting to 500ms.
func (j JobQueueConfig) PollInterval() time.Duration {
	if j.PollIntervalMS > 0 {
		return time.Duration(j.PollIntervalMS) * time.Millisecond
	}
	return 500 * time.Millisecond
}

// ClaimLease returns the effective claim lease duration, defaulting to 300s.
func (j JobQueueConfig) ClaimLease() time.Duration {
	if j.ClaimLeaseSeconds > 0 {
		return time.Duration(j.ClaimLeaseSeconds) * time.Second
	}
	return 300 * time.Second
}

// EffectiveBatchSize returns the effective batch size, defaulting to 100.
func (j JobQueueConfig) EffectiveBatchSize() int {
	if j.BatchSize > 0 {
		return j.BatchSize
	}
	return 100
}

// SQLiteConfig holds SQLite-specific settings.
type SQLiteConfig struct {
	// Path is the file path for the SQLite database. Empty (the default)
	// means <data dir>/mirasec.db, resolved by internal/app.
	Path string `yaml:"path"`
	// WALMode enables WAL journal mode for better concurrency.
	WALMode bool `yaml:"wal_mode"`
	// MaxOpenConns limits the maximum number of open connections to the SQLite database.
	MaxOpenConns int `yaml:"max_open_conns"`
	// ConnMaxLifetimeSeconds sets the maximum amount of time a connection may be reused.
	ConnMaxLifetimeSeconds int `yaml:"conn_max_lifetime_seconds"`
}

// EffectiveMaxOpenConns returns the maximum number of open connections, defaulting to 1.
func (s SQLiteConfig) EffectiveMaxOpenConns() int {
	if s.MaxOpenConns > 0 {
		return s.MaxOpenConns
	}
	return 1
}

// ConnMaxLifetime returns the maximum connection lifetime, defaulting to 0 (unlimited).
func (s SQLiteConfig) ConnMaxLifetime() time.Duration {
	if s.ConnMaxLifetimeSeconds > 0 {
		return time.Duration(s.ConnMaxLifetimeSeconds) * time.Second
	}
	return 0
}

// MariaDBConfig holds MariaDB-specific settings.
type MariaDBConfig struct {
	// DSN is the MariaDB data source name (e.g. "user:pass@tcp(localhost:3306)/db").
	DSN string `yaml:"dsn"`
}

// SignaturesConfig controls on-disk signature seeding behavior.
type SignaturesConfig struct {
	// BaseDir overrides the embedded signatures with a directory holding
	// codescan/ and endpointscan/ subfolders. Empty uses the embedded set.
	BaseDir string `yaml:"base_dir"`
}

// QuantumConfig holds quantum-specific configuration such as policy path.
type QuantumConfig struct {
	// PolicyPath is an operator-provided file path used to load quantum readiness
	// policy mappings. If empty, the runtime falls back to built-in defaults.
	PolicyPath string `yaml:"policy_path"`
}

// NormalizedDriver returns the storage driver in lowercase, defaulting to "sqlite".
func (s StorageConfig) NormalizedDriver() string {
	d := strings.ToLower(strings.TrimSpace(s.Driver))
	if d == "" {
		return "sqlite"
	}
	return d
}

// Default returns the built-in configuration: SQLite storage in every mode.
// MariaDB is opt-in via config only.
func Default() Config {
	return Config{
		Server: ServerConfig{Name: "mirasec", Port: 8020, ShutdownTimeoutSeconds: 30},
		Storage: StorageConfig{
			Driver: "sqlite",
			SQLite: SQLiteConfig{WALMode: true, MaxOpenConns: 1},
		},
	}
}

// Load reads the configuration from the supplied path, layered over Default().
func Load(path string) (Config, error) {
	cfg := Default()
	implicit := path == ""
	if implicit {
		path = "config.yaml"
	}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("failed to parse config %s: %w", path, err)
		}
	case implicit && errors.Is(err, fs.ErrNotExist):
		// No config.yaml next to the binary: run on built-in defaults.
	default:
		return cfg, fmt.Errorf("failed to read config %s: %w", path, err)
	}
	return cfg, finish(&cfg)
}

// finish applies the environment overrides and normalises the ignore lists.
func finish(cfg *Config) error {
	if err := applyEnv(cfg); err != nil {
		return err
	}
	var err error
	cfg.Scan.ExcludeDirs, cfg.Scan.ExcludeExts, err = NormalizeExcludes(cfg.Scan.ExcludeDirs, cfg.Scan.ExcludeExts)
	if err != nil {
		return fmt.Errorf("config scan: %w", err)
	}
	return nil
}

// Resolve is like Load, but an empty path means defaults plus environment
// overrides only: it never reads a config.yaml from the working directory.
func Resolve(path string) (Config, error) {
	if path == "" {
		cfg := Default()
		return cfg, applyEnv(&cfg)
	}
	return Load(path)
}

// applyEnv layers the MIRASEC_* environment overrides over cfg.
func applyEnv(c *Config) error {
	cfg := c
	if v := os.Getenv("MIRASEC_STORAGE_DRIVER"); v != "" {
		cfg.Storage.Driver = v
	}
	if v := os.Getenv("MIRASEC_SQLITE_PATH"); v != "" {
		cfg.Storage.SQLite.Path = v
	}
	if v := os.Getenv("MIRASEC_SQLITE_WAL_MODE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid MIRASEC_SQLITE_WAL_MODE: %w", err)
		}
		cfg.Storage.SQLite.WALMode = b
	}
	if v := os.Getenv("MIRASEC_SQLITE_MAX_OPEN_CONNS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid MIRASEC_SQLITE_MAX_OPEN_CONNS: %w", err)
		}
		cfg.Storage.SQLite.MaxOpenConns = n
	}
	if v := os.Getenv("MIRASEC_MARIADB_DSN"); v != "" {
		cfg.Storage.MariaDB.DSN = v
	}
	if v := os.Getenv("MIRASEC_JOB_QUEUE_WORKERS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid MIRASEC_JOB_QUEUE_WORKERS: %w", err)
		}
		cfg.Storage.JobQueue.Workers = n
	}
	if v := os.Getenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS: %w", err)
		}
		cfg.Storage.JobQueue.PollIntervalMS = n
	}
	if v := os.Getenv("MIRASEC_JOB_QUEUE_CLAIM_LEASE_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid MIRASEC_JOB_QUEUE_CLAIM_LEASE_SECONDS: %w", err)
		}
		cfg.Storage.JobQueue.ClaimLeaseSeconds = n
	}
	if v := os.Getenv("MIRASEC_JOB_QUEUE_BATCH_SIZE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid MIRASEC_JOB_QUEUE_BATCH_SIZE: %w", err)
		}
		cfg.Storage.JobQueue.BatchSize = n
	}
	if v := os.Getenv("MIRASEC_SIGNATURES_BASE_DIR"); v != "" {
		cfg.Signatures.BaseDir = v
	}

	return nil
}
