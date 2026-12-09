package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	_ "modernc.org/sqlite"
)

type sqliteStore struct {
	db *sql.DB
}

func NewSQLiteStore(cfg config.SQLiteConfig) (*sqliteStore, error) {
	if cfg.Path == "" {
		return nil, fmt.Errorf("sqlite path is required")
	}
	path, err := filepath.Abs(cfg.Path) // the file: URI needs an absolute path
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create sqlite directory: %w", err)
	}
	dsn := buildSQLiteDSN(path, cfg.WALMode)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(cfg.EffectiveMaxOpenConns())
	db.SetMaxIdleConns(cfg.EffectiveMaxOpenConns())
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime())
	if err := db.PingContext(context.Background()); err != nil {
		if cerr := db.Close(); cerr != nil {
			logging.Logger.Warnw("sqlite close failed after ping error", "error", cerr)
		}
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	return &sqliteStore{db: db}, nil
}

// buildSQLiteDSN returns a modernc.org/sqlite DSN for the database file.
func buildSQLiteDSN(path string, walMode bool) string {
	q := "_pragma=busy_timeout(5000)&_pragma=foreign_keys(off)"
	if walMode {
		q += "&_pragma=journal_mode(WAL)"
	} else {
		q += "&_pragma=journal_mode(DELETE)"
	}
	return sqliteFileURI(path, runtime.GOOS) + "?" + q
}

// sqliteFileURI renders a filesystem path as a SQLite "file:" URI (the driver
// opens with SQLITE_OPEN_URI). SQLite accepts an empty authority or
// "localhost" only, so a Windows drive path must be file:///C:/... and a UNC
// path file:////server/share/... (empty authority, path //server/share/...).
// '%', '?' and '#' are escaped because SQLite percent-decodes the path and
// splits query and fragment on them. goos is a parameter so tests can cover
// Windows inputs on any host.
func sqliteFileURI(path, goos string) string {
	if goos == "windows" {
		p := strings.ReplaceAll(path, `\`, "/")
		switch {
		case strings.HasPrefix(p, "//?/UNC/"):
			p = "//" + strings.TrimPrefix(p, "//?/UNC/")
		case strings.HasPrefix(p, "//?/"), strings.HasPrefix(p, "//./"):
			p = p[4:]
		}
		if strings.HasPrefix(p, "//") { // UNC
			return "file://" + escapeURIPath(p)
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p // drive letter or relative
		}
		return "file://" + escapeURIPath(p)
	}
	if !strings.HasPrefix(path, "/") {
		return "file:" + escapeURIPath(path)
	}
	return "file://" + escapeURIPath(path)
}

var uriPathEscaper = strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23", " ", "%20")

func escapeURIPath(p string) string { return uriPathEscaper.Replace(p) }

func (s *sqliteStore) EnsureSchema(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS scan_jobs (
			scan_id TEXT PRIMARY KEY,
			git_url TEXT,
			project_identifier TEXT,
			branch TEXT,
			revision TEXT,
			status TEXT NOT NULL DEFAULT 'pending',
			requested_by TEXT,
			created_at TEXT NOT NULL,
			started_at TEXT,
			finished_at TEXT,
			metadata_json TEXT,
			heartbeat_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS scan_events (
			id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			timestamp TEXT NOT NULL,
			type TEXT NOT NULL,
			payload_json TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS components (
			component_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			language TEXT,
			detector_name TEXT,
			component_name TEXT,
			confidence REAL,
			metadata_json TEXT,
			evidence_json TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS cbom_envelopes (
			id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			project_identifier TEXT,
			git_url TEXT,
			scan_type TEXT,
			generated_at TEXT,
			bom_hash TEXT,
			cyclone_dx_json TEXT,
			quantum_readiness_json TEXT,
			crypto_assets_json TEXT,
			metadata_json TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS crypto_assets (
			asset_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			asset_type TEXT,
			name TEXT,
			usage TEXT,
			language TEXT,
			module TEXT,
			agility TEXT,
			confidence REAL,
			metadata_json TEXT,
			evidence_json TEXT,
			discovered_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS quantum_findings (
			finding_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			asset_id TEXT,
			vulnerable INTEGER NOT NULL DEFAULT 0,
			reason TEXT,
			priority TEXT,
			recommended_target TEXT,
			transition_mode TEXT,
			notes TEXT,
			policy_refs TEXT,
			derived_metadata_json TEXT,
			created_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS tls_vulnerabilities (
			vulnerability_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			endpoint TEXT,
			port INTEGER,
			cve_id TEXT,
			name TEXT,
			severity TEXT,
			detected INTEGER NOT NULL DEFAULT 0,
			description TEXT,
			remediation TEXT,
			evidence_json TEXT,
			discovered_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS endpoint_scan_reports (
			report_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			endpoint TEXT,
			generated_at TEXT,
			report_json TEXT,
			certificates_json TEXT,
			quantum_findings_json TEXT,
			crypto_assets_json TEXT,
			vulnerabilities_json TEXT,
			targets_json TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS signatures (
			signature_id TEXT PRIMARY KEY,
			language TEXT,
			version TEXT,
			description TEXT,
			tags TEXT,
			priority REAL,
			metadata_json TEXT,
			rule_json TEXT,
			patterns_json TEXT,
			created_at TEXT,
			updated_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS network_discovery_reports (
			report_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			submitted_at TEXT,
			report_json TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS hosts (
			host_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			ip TEXT,
			discovered_at TEXT,
			metadata_json TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS ports (
			port_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			host_ip TEXT,
			port INTEGER,
			protocol TEXT,
			service TEXT,
			service_confidence REAL,
			is_tls INTEGER NOT NULL DEFAULT 0,
			metadata_json TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS tls_findings (
			finding_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			endpoint TEXT,
			port INTEGER,
			tls_version TEXT,
			cipher TEXT,
			server_name TEXT,
			evidence_json TEXT,
			discovered_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS os_guesses (
			guess_id TEXT PRIMARY KEY,
			scan_id TEXT NOT NULL,
			host_ip TEXT,
			name TEXT,
			confidence INTEGER,
			discovered_at TEXT,
			metadata_json TEXT
		)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("create table: %w", err)
		}
	}
	// Upgrade databases created before heartbeat_at existed.
	var hasHeartbeat int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_table_info('scan_jobs') WHERE name = 'heartbeat_at'").Scan(&hasHeartbeat); err != nil {
		return fmt.Errorf("inspect scan_jobs: %w", err)
	}
	if hasHeartbeat == 0 {
		if afterHeartbeatCheck != nil {
			afterHeartbeatCheck()
		}
		// Another process starting on the same file may have added it first.
		if _, err := s.db.ExecContext(ctx, "ALTER TABLE scan_jobs ADD COLUMN heartbeat_at TEXT"); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return fmt.Errorf("add heartbeat_at: %w", err)
		}
	}
	// Upgrade databases created before the claim ownership token existed.
	var hasClaimToken int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_table_info('scan_jobs') WHERE name = 'claim_token'").Scan(&hasClaimToken); err != nil {
		return fmt.Errorf("inspect scan_jobs: %w", err)
	}
	if hasClaimToken == 0 {
		if _, err := s.db.ExecContext(ctx, "ALTER TABLE scan_jobs ADD COLUMN claim_token TEXT"); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return fmt.Errorf("add claim_token: %w", err)
		}
	}
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS idx_scan_jobs_project ON scan_jobs(project_identifier)",
		"CREATE INDEX IF NOT EXISTS idx_scan_jobs_created ON scan_jobs(created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_cbom_envelopes_scan ON cbom_envelopes(scan_id)",
		"CREATE INDEX IF NOT EXISTS idx_cbom_envelopes_git ON cbom_envelopes(git_url)",
		"CREATE INDEX IF NOT EXISTS idx_crypto_assets_scan ON crypto_assets(scan_id)",
		"CREATE INDEX IF NOT EXISTS idx_quantum_findings_scan ON quantum_findings(scan_id)",
		"CREATE INDEX IF NOT EXISTS idx_components_scan ON components(scan_id)",
		"CREATE INDEX IF NOT EXISTS idx_scan_events_scan_ts ON scan_events(scan_id, timestamp)",
		"CREATE INDEX IF NOT EXISTS idx_signatures_language ON signatures(language)",
	}
	for _, idx := range indexes {
		if _, err := s.db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("create index: %w", err)
		}
	}
	return nil
}

func (s *sqliteStore) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	metadata, err := marshalJSON(job.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO scan_jobs (scan_id, git_url, project_identifier, branch, revision, status, requested_by, created_at, started_at, finished_at, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		job.ID.String(), job.GitURL, job.ProjectIdentifier, job.Branch, job.Revision, job.Status, job.RequestedBy, job.CreatedAt.Format(time.RFC3339), nullTime(job.StartedAt), nullTime(job.FinishedAt), metadata,
	)
	return err
}

func (s *sqliteStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	set := []string{"status = ?"}
	args := []any{status}
	if startedAt != nil {
		set = append(set, "started_at = ?", "heartbeat_at = ?")
		args = append(args, nullTime(startedAt), nullTime(startedAt))
	}
	if finishedAt != nil {
		set = append(set, "finished_at = ?")
		args = append(args, nullTime(finishedAt))
	}
	args = append(args, scanID.String())
	_, err := s.db.ExecContext(ctx,
		"UPDATE scan_jobs SET "+strings.Join(set, ", ")+" WHERE scan_id = ?",
		args...,
	)
	if err != nil {
		return fmt.Errorf("update scan status: %w", err)
	}
	return nil
}

func (s *sqliteStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT scan_id, git_url, project_identifier, branch, revision, status, requested_by, created_at, started_at, finished_at, metadata_json FROM scan_jobs WHERE scan_id = ?",
		scanID.String(),
	)
	job, err := scanScanJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return job, err
}

func (s *sqliteStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT scan_id, git_url, project_identifier, branch, revision, status, requested_by, created_at, started_at, finished_at, metadata_json FROM scan_jobs ORDER BY created_at DESC LIMIT ? OFFSET ?",
		limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []models.ScanJob
	for rows.Next() {
		job, err := scanScanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

func (s *sqliteStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	payload, err := marshalJSON(event.Payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO scan_events (id, scan_id, timestamp, type, payload_json) VALUES (?, ?, ?, ?, ?)",
		event.ID.String(), event.ScanID.String(), event.Timestamp.Format(time.RFC3339), event.Type, payload,
	)
	return err
}

func (s *sqliteStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, scan_id, timestamp, type, payload_json FROM scan_events WHERE scan_id = ? ORDER BY timestamp ASC LIMIT ?",
		scanID.String(), limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []models.ProgressEvent
	for rows.Next() {
		var ev models.ProgressEvent
		var ts, payloadStr sql.NullString
		if err := rows.Scan(&ev.ID, &ev.ScanID, &ts, &ev.Type, &payloadStr); err != nil {
			return nil, err
		}
		if ts.Valid && ts.String != "" {
			t, err := time.Parse(time.RFC3339, ts.String)
			if err != nil {
				return nil, fmt.Errorf("parse timestamp: %w", err)
			}
			ev.Timestamp = t
		}
		if payloadStr.Valid && payloadStr.String != "" {
			if err := json.Unmarshal([]byte(payloadStr.String), &ev.Payload); err != nil {
				return nil, fmt.Errorf("unmarshal payload_json: %w", err)
			}
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *sqliteStore) StoreDetection(ctx context.Context, detection models.Detection) error {
	metadata, err := marshalJSON(detection.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	evidence, err := marshalJSON(detection.Evidence)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO components (component_id, scan_id, language, detector_name, component_name, confidence, metadata_json, evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		detection.ID.String(), detection.ScanID.String(), detection.Language, detection.DetectorName, detection.ComponentName, detection.Confidence, metadata, evidence,
	)
	return err
}

func (s *sqliteStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	cycloneBytes, err := marshalJSON(envelope.CycloneDX)
	if err != nil {
		return fmt.Errorf("marshal cyclone_dx: %w", err)
	}
	var qrBytes any
	if envelope.Metadata != nil {
		if v, ok := envelope.Metadata["quantumReadiness"]; ok {
			qrBytes, err = marshalJSON(v)
			if err != nil {
				return fmt.Errorf("marshal quantum_readiness: %w", err)
			}
		}
	}
	var cryptoBytes any
	if envelope.Metadata != nil {
		if v, ok := envelope.Metadata["cryptographicAssets"]; ok {
			cryptoBytes, err = marshalJSON(v)
			if err != nil {
				return fmt.Errorf("marshal crypto_assets: %w", err)
			}
		}
	}
	scanType := "endpoint"
	if envelope.GitURL != "" {
		scanType = "sourceCode"
	}
	metadata, err := marshalJSON(envelope.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO cbom_envelopes (id, scan_id, project_identifier, git_url, scan_type, generated_at, bom_hash, cyclone_dx_json, quantum_readiness_json, crypto_assets_json, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		envelope.ID.String(), envelope.ScanID.String(), envelope.ProjectIdentifier, envelope.GitURL, scanType, envelope.GeneratedAt.Format(time.RFC3339), envelope.BomHash, cycloneBytes, qrBytes, cryptoBytes, metadata,
	)
	return err
}

func (s *sqliteStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT id, scan_id, project_identifier, git_url, scan_type, generated_at, bom_hash, cyclone_dx_json, quantum_readiness_json, crypto_assets_json, metadata_json FROM cbom_envelopes WHERE scan_id = ? ORDER BY generated_at DESC LIMIT 1",
		scanID.String(),
	)
	env, err := scanCBOMEnvelope(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return env, err
}

func (s *sqliteStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, scan_id, project_identifier, git_url, scan_type, generated_at, bom_hash, cyclone_dx_json, quantum_readiness_json, crypto_assets_json, metadata_json FROM cbom_envelopes ORDER BY generated_at DESC LIMIT ? OFFSET ?",
		limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []models.CBOMEnvelope
	for rows.Next() {
		env, err := scanCBOMEnvelope(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *env)
	}
	return out, rows.Err()
}

func (s *sqliteStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, scan_id, project_identifier, git_url, scan_type, generated_at, bom_hash, cyclone_dx_json, quantum_readiness_json, crypto_assets_json, metadata_json FROM cbom_envelopes WHERE git_url = ? ORDER BY generated_at DESC",
		gitUrl,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []models.CBOMEnvelope
	for rows.Next() {
		env, err := scanCBOMEnvelope(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *env)
	}
	return out, rows.Err()
}

func (s *sqliteStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT id, scan_id, project_identifier, git_url, scan_type, generated_at, bom_hash, cyclone_dx_json, quantum_readiness_json, crypto_assets_json, metadata_json FROM cbom_envelopes WHERE id = ?",
		id.String(),
	)
	env, err := scanCBOMEnvelope(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return env, err
}

// UpdateScanMetadata merges metadata into the job's existing metadata
// (top-level keys; the given values win).
func (s *sqliteStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	if cur, err := s.GetScanJob(ctx, scanID); err == nil && cur != nil && len(cur.Metadata) > 0 {
		merged := make(map[string]any, len(cur.Metadata)+len(metadata))
		for k, v := range cur.Metadata {
			merged[k] = v
		}
		for k, v := range metadata {
			merged[k] = v
		}
		metadata = merged
	}
	m, err := marshalJSON(metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"UPDATE scan_jobs SET metadata_json = ? WHERE scan_id = ?",
		m, scanID.String(),
	)
	return err
}

func (s *sqliteStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT report_id, scan_id, endpoint, generated_at, report_json, certificates_json, quantum_findings_json, crypto_assets_json, vulnerabilities_json, targets_json FROM endpoint_scan_reports WHERE scan_id = ?",
		scanID.String(),
	)
	rep, err := scanEndpointScanReport(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return rep, err
}

func (s *sqliteStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO endpoint_scan_reports (report_id, scan_id, endpoint, generated_at, report_json, certificates_json, quantum_findings_json, crypto_assets_json, vulnerabilities_json, targets_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		r.ID.String(), r.ScanID.String(), r.Endpoint, r.Generated.Format(time.RFC3339), r.ReportJSON, r.CertificatesJson, r.QuantumJson, r.CryptoJson, r.VulnerJson, r.TargetsJson,
	)
	return err
}

func (s *sqliteStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT report_id, scan_id, endpoint, generated_at, report_json, certificates_json, quantum_findings_json, crypto_assets_json, vulnerabilities_json, targets_json FROM endpoint_scan_reports ORDER BY generated_at DESC LIMIT ? OFFSET ?",
		limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []models.EndpointScanReport
	for rows.Next() {
		rep, err := scanEndpointScanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rep)
	}
	return out, rows.Err()
}

func (s *sqliteStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	b, err := marshalJSON(report)
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO network_discovery_reports (report_id, scan_id, report_json, submitted_at) VALUES (?, ?, ?, ?)",
		reportID.String(), scanID.String(), b, time.Now().UTC().Format(time.RFC3339),
	)
	return err
}

func (s *sqliteStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit int, offset int) ([]string, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT report_json FROM network_discovery_reports ORDER BY submitted_at DESC LIMIT ? OFFSET ?",
		limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []string
	for rows.Next() {
		var raw sql.NullString
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if raw.Valid {
			out = append(out, raw.String)
		}
	}
	return out, rows.Err()
}

func (s *sqliteStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT report_json FROM network_discovery_reports WHERE report_id = ?",
		reportID.String(),
	)
	var raw sql.NullString
	if err := row.Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return raw.String, nil
}

func (s *sqliteStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	m, err := marshalJSON(metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	hostID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("host:%s:%s", scanID.String(), hostIP)).String()
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO hosts (host_id, scan_id, ip, discovered_at, metadata_json) VALUES (?, ?, ?, ?, ?)",
		hostID, scanID.String(), hostIP, time.Now().UTC().Format(time.RFC3339), m,
	)
	return err
}

func (s *sqliteStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	m, err := marshalJSON(metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	portID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("port:%s:%s:%d:%s", scanID.String(), hostIP, portNum, protocol)).String()
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO ports (port_id, scan_id, host_ip, port, protocol, service, service_confidence, is_tls, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		portID, scanID.String(), hostIP, portNum, protocol, service, serviceConfidence, boolInt(isTls), m,
	)
	return err
}

func (s *sqliteStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	e, err := marshalJSON(evidence)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}
	findingID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("tlsfinding:%s:%s:%d:%s:%s", scanID.String(), endpoint, portNum, tlsVersion, cipher)).String()
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO tls_findings (finding_id, scan_id, endpoint, port, tls_version, cipher, server_name, evidence_json, discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		findingID, scanID.String(), endpoint, portNum, tlsVersion, cipher, serverName, e, time.Now().UTC().Format(time.RFC3339),
	)
	return err
}

func (s *sqliteStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	guessID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("osguess:%s:%s:%s", scanID.String(), hostIP, name)).String()
	_, err := s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO os_guesses (guess_id, scan_id, host_ip, name, confidence, discovered_at, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
		guessID, scanID.String(), hostIP, name, confidence, time.Now().UTC().Format(time.RFC3339), sql.NullString{},
	)
	return err
}

func (s *sqliteStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	metadata, err := marshalJSON(a.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	evidence, err := marshalJSON(a.Evidence)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO crypto_assets (asset_id, scan_id, asset_type, name, usage, language, module, agility, confidence, metadata_json, evidence_json, discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		a.ID.String(), a.ScanID.String(), a.AssetType, a.Name, a.Usage, a.Language, a.Module, a.Agility, a.Confidence, metadata, evidence, a.DiscoveredAt.Format(time.RFC3339),
	)
	return err
}

func (s *sqliteStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT asset_id, scan_id, asset_type, name, usage, language, module, agility, confidence, metadata_json, evidence_json, discovered_at FROM crypto_assets WHERE scan_id = ? LIMIT ? OFFSET ?",
		scanID.String(), limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []models.CryptoAsset
	for rows.Next() {
		a, err := scanCryptoAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *sqliteStore) CreateQuantumFinding(ctx context.Context, f models.QuantumFinding) error {
	derived, err := marshalJSON(f.DerivedMetadata)
	if err != nil {
		return fmt.Errorf("marshal derived_metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO quantum_findings (finding_id, scan_id, asset_id, vulnerable, reason, priority, recommended_target, transition_mode, notes, policy_refs, derived_metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		f.ID.String(), f.ScanID.String(), f.AssetID.String(), boolInt(f.Vulnerable), f.Reason, f.Priority, f.RecommendedTarget, f.TransitionMode, f.Notes, strings.Join(f.PolicyRefs, ","), derived, time.Now().UTC().Format(time.RFC3339),
	)
	return err
}

func (s *sqliteStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT finding_id, scan_id, asset_id, vulnerable, reason, priority, recommended_target, transition_mode, notes, policy_refs, derived_metadata_json, created_at FROM quantum_findings WHERE scan_id = ? LIMIT ? OFFSET ?",
		scanID.String(), limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []models.QuantumFinding
	for rows.Next() {
		f, err := scanQuantumFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

func (s *sqliteStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	evidence, err := marshalJSON(v.Evidence)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO tls_vulnerabilities (vulnerability_id, scan_id, endpoint, port, cve_id, name, severity, detected, description, remediation, evidence_json, discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		v.ID.String(), v.ScanID.String(), v.Endpoint, v.Port, v.CVE, v.Name, v.Severity, boolInt(v.Detected), v.Description, v.Remediation, evidence, v.DiscoveredAt.Format(time.RFC3339),
	)
	return err
}

func (s *sqliteStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT vulnerability_id, scan_id, endpoint, port, cve_id, name, severity, detected, description, remediation, evidence_json, discovered_at FROM tls_vulnerabilities WHERE scan_id = ? LIMIT ? OFFSET ?",
		scanID.String(), limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []models.TLSVulnerability
	for rows.Next() {
		v, err := scanTLSVulnerability(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

func (s *sqliteStore) CreateSignature(ctx context.Context, sig Signature) error {
	metadata, err := marshalJSON(sig.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO signatures (signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		sig.ID, sig.Language, sig.Version, sig.Description, strings.Join(sig.Tags, ","), sig.Priority, metadata, sig.RuleJSON, sig.PatternsJSON, time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339),
	)
	return err
}

func (s *sqliteStore) UpdateSignature(ctx context.Context, sig Signature) error {
	metadata, err := marshalJSON(sig.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"UPDATE signatures SET language = ?, version = ?, description = ?, tags = ?, priority = ?, metadata_json = ?, rule_json = ?, patterns_json = ?, updated_at = ? WHERE signature_id = ?",
		sig.Language, sig.Version, sig.Description, strings.Join(sig.Tags, ","), sig.Priority, metadata, sig.RuleJSON, sig.PatternsJSON, time.Now().UTC().Format(time.RFC3339), sig.ID,
	)
	return err
}

func (s *sqliteStore) DeleteSignature(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM signatures WHERE signature_id = ?", id)
	return err
}

func (s *sqliteStore) GetSignature(ctx context.Context, id string) (*Signature, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at FROM signatures WHERE signature_id = ?",
		id,
	)
	sig, err := scanSignature(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return sig, err
}

func (s *sqliteStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]Signature, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if language != "" {
		rows, err = s.db.QueryContext(ctx,
			"SELECT signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at FROM signatures WHERE language = ? LIMIT ? OFFSET ?",
			language, limit, offset,
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
			"SELECT signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at FROM signatures LIMIT ? OFFSET ?",
			limit, offset,
		)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var out []Signature
	for rows.Next() {
		sig, err := scanSignature(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sig)
	}
	return out, rows.Err()
}

func (s *sqliteStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]Signature, error) {
	if limit <= 0 {
		limit = 100
	}
	if len(vector) > 0 {
		return nil, fmt.Errorf("vector search not supported on sqlite backend")
	}
	var rows *sql.Rows
	var err error
	if language != "" {
		if tag != "" {
			rows, err = s.db.QueryContext(ctx,
				"SELECT signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at FROM signatures WHERE language = ?",
				language,
			)
		} else {
			rows, err = s.db.QueryContext(ctx,
				"SELECT signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at FROM signatures WHERE language = ? LIMIT ?",
				language, limit,
			)
		}
	} else {
		if tag != "" {
			rows, err = s.db.QueryContext(ctx,
				"SELECT signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at FROM signatures",
			)
		} else {
			rows, err = s.db.QueryContext(ctx,
				"SELECT signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at FROM signatures LIMIT ?",
				limit,
			)
		}
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			logging.Logger.Warnw("rows close failed", "error", err)
		}
	}()
	var all []Signature
	for rows.Next() {
		sig, err := scanSignature(rows)
		if err != nil {
			return nil, err
		}
		all = append(all, *sig)
	}
	if tag == "" {
		return all, nil
	}
	var filtered []Signature
	for i := range all {
		for _, t := range all[i].Tags {
			if strings.Contains(strings.ToLower(t), strings.ToLower(tag)) {
				filtered = append(filtered, all[i])
				break
			}
		}
	}
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return filtered, nil
}

func (s *sqliteStore) Close() error {
	return s.db.Close()
}

// notInlineSQL excludes jobs a process runs itself (metadata executor "inline").
const notInlineSQL = `(metadata_json IS NULL OR (metadata_json NOT LIKE '%"executor":"inline"%' AND metadata_json NOT LIKE '%"executor": "inline"%'))`

// ClaimPendingScanJob claims the oldest pending queue job in one atomic
// statement. limit is accepted for interface compatibility; one job is claimed.
func (s *sqliteStore) ClaimPendingScanJob(ctx context.Context, startedAt time.Time, _ int) (*models.ScanJob, bool, error) {
	ts := startedAt.UTC().Format(time.RFC3339)
	token := newClaimToken()
	var scanID string
	err := s.db.QueryRowContext(ctx,
		"UPDATE scan_jobs SET status = ?, started_at = ?, heartbeat_at = ?, claim_token = ? WHERE scan_id = (SELECT scan_id FROM scan_jobs WHERE status = ? AND "+notInlineSQL+" ORDER BY created_at ASC LIMIT 1) AND status = ? RETURNING scan_id",
		models.ScanStatusRunning, ts, ts, token, models.ScanStatusPending, models.ScanStatusPending,
	).Scan(&scanID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("claim pending: %w", err)
	}
	id, err := uuid.FromString(scanID)
	if err != nil {
		return nil, false, fmt.Errorf("parse claimed id: %w", err)
	}
	job, err := s.GetScanJob(ctx, id)
	if err != nil {
		return nil, false, fmt.Errorf("get claimed job: %w", err)
	}
	job.ClaimToken = token
	return job, true, nil
}

// HeartbeatScanJob refreshes the liveness timestamp of a running job owned by
// token (empty for inline jobs, which have none). It reports whether the write
// applied; false means the job was requeued or reclaimed by another worker.
func (s *sqliteStore) HeartbeatScanJob(ctx context.Context, scanID uuid.UUID, token string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		"UPDATE scan_jobs SET heartbeat_at = ? WHERE scan_id = ? AND status = ? AND COALESCE(claim_token, '') = ?",
		at.UTC().Format(time.RFC3339), scanID.String(), models.ScanStatusRunning, token,
	)
	if err != nil {
		return false, fmt.Errorf("heartbeat: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// FinishScanJob writes a terminal status only while the job is still running
// and owned by token. errReason goes to metadata.error; metadata that is NULL,
// JSON null or not an object is replaced so the reason is never dropped.
func (s *sqliteStore) FinishScanJob(ctx context.Context, scanID uuid.UUID, token, status, errReason string, finishedAt time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		"UPDATE scan_jobs SET status = ?, finished_at = ?, claim_token = NULL, metadata_json = CASE WHEN ? = '' THEN metadata_json ELSE json_set(CASE WHEN json_valid(metadata_json) THEN CASE WHEN json_type(metadata_json) = 'object' THEN metadata_json ELSE '{}' END ELSE '{}' END, '$.error', ?) END WHERE scan_id = ? AND status = ? AND COALESCE(claim_token, '') = ?",
		status, finishedAt.UTC().Format(time.RFC3339), errReason, errReason, scanID.String(), models.ScanStatusRunning, token,
	)
	if err != nil {
		return false, fmt.Errorf("finish scan job: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *sqliteStore) FailStaleInlineJobs(ctx context.Context, cutoff time.Time, reason string) (int64, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT scan_id, metadata_json FROM scan_jobs WHERE status = ? AND COALESCE(heartbeat_at, started_at) IS NOT NULL AND COALESCE(heartbeat_at, started_at) < ? AND (metadata_json LIKE '%\"executor\":\"inline\"%' OR metadata_json LIKE '%\"executor\": \"inline\"%')",
		models.ScanStatusRunning, cutoff.UTC().Format(time.RFC3339),
	)
	if err != nil {
		return 0, fmt.Errorf("select stale inline: %w", err)
	}
	type stale struct {
		id   string
		meta map[string]any
	}
	var found []stale
	for rows.Next() {
		var id string
		var metaStr sql.NullString
		if err := rows.Scan(&id, &metaStr); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("scan stale inline: %w", err)
		}
		meta := map[string]any{}
		if metaStr.Valid && metaStr.String != "" {
			_ = json.Unmarshal([]byte(metaStr.String), &meta)
		}
		if meta == nil {
			meta = map[string]any{}
		}
		found = append(found, stale{id, meta})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	var n int64
	for _, f := range found {
		f.meta["error"] = reason
		mb, err := json.Marshal(f.meta)
		if err != nil {
			return n, fmt.Errorf("marshal metadata: %w", err)
		}
		res, err := s.db.ExecContext(ctx,
			"UPDATE scan_jobs SET status = ?, finished_at = ?, metadata_json = ? WHERE scan_id = ? AND status = ?",
			models.ScanStatusFailed, now.Format(time.RFC3339), string(mb), f.id, models.ScanStatusRunning,
		)
		if err != nil {
			return n, fmt.Errorf("fail stale inline: %w", err)
		}
		a, _ := res.RowsAffected()
		n += a
	}
	return n, nil
}

func (s *sqliteStore) RequeueStaleRunningScanJobs(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		"UPDATE scan_jobs SET status = ?, started_at = NULL, heartbeat_at = NULL, claim_token = NULL WHERE status = ? AND COALESCE(heartbeat_at, started_at) IS NOT NULL AND COALESCE(heartbeat_at, started_at) < ? AND "+notInlineSQL,
		models.ScanStatusPending, models.ScanStatusRunning, cutoff.UTC().Format(time.RFC3339),
	)
	if err != nil {
		return 0, fmt.Errorf("requeue stale: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected: %w", err)
	}
	return affected, nil
}

// Scannable is implemented by *sql.Row and *sql.Rows.
type Scannable interface {
	Scan(dest ...any) error
}

func marshalJSON(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal json: %w", err)
	}
	return string(b), nil
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Format(time.RFC3339)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func scanScanJob(row Scannable) (*models.ScanJob, error) {
	var job models.ScanJob
	var gitURL, projectID, branch, revision, requestedBy, created, started, finished, metadataStr sql.NullString
	if err := row.Scan(&job.ID, &gitURL, &projectID, &branch, &revision, &job.Status, &requestedBy, &created, &started, &finished, &metadataStr); err != nil {
		return nil, err
	}
	if gitURL.Valid {
		job.GitURL = gitURL.String
	}
	if projectID.Valid {
		job.ProjectIdentifier = projectID.String
	}
	if branch.Valid {
		job.Branch = branch.String
	}
	if revision.Valid {
		job.Revision = revision.String
	}
	if requestedBy.Valid {
		job.RequestedBy = requestedBy.String
	}
	if created.Valid && created.String != "" {
		t, err := time.Parse(time.RFC3339, created.String)
		if err != nil {
			return nil, fmt.Errorf("parse created_at: %w", err)
		}
		job.CreatedAt = t
	}
	if started.Valid && started.String != "" {
		t, err := time.Parse(time.RFC3339, started.String)
		if err != nil {
			return nil, fmt.Errorf("parse started_at: %w", err)
		}
		job.StartedAt = &t
	}
	if finished.Valid && finished.String != "" {
		t, err := time.Parse(time.RFC3339, finished.String)
		if err != nil {
			return nil, fmt.Errorf("parse finished_at: %w", err)
		}
		job.FinishedAt = &t
	}
	if metadataStr.Valid && metadataStr.String != "" {
		if err := json.Unmarshal([]byte(metadataStr.String), &job.Metadata); err != nil {
			return nil, fmt.Errorf("unmarshal metadata_json: %w", err)
		}
	}
	if job.Metadata == nil {
		job.Metadata = map[string]any{}
	}
	return &job, nil
}

func scanCBOMEnvelope(row Scannable) (*models.CBOMEnvelope, error) {
	var env models.CBOMEnvelope
	var projectID, gitURL, generated sql.NullString
	var bomHash, scanType, cycloneDXJSON, quantumReadinessJSON, cryptoAssetsJSON, metadataStr sql.NullString
	if err := row.Scan(&env.ID, &env.ScanID, &projectID, &gitURL, &scanType, &generated, &bomHash, &cycloneDXJSON, &quantumReadinessJSON, &cryptoAssetsJSON, &metadataStr); err != nil {
		return nil, err
	}
	if projectID.Valid {
		env.ProjectIdentifier = projectID.String
	}
	if gitURL.Valid {
		env.GitURL = gitURL.String
	}
	if generated.Valid && generated.String != "" {
		t, err := time.Parse(time.RFC3339, generated.String)
		if err != nil {
			return nil, fmt.Errorf("parse generated_at: %w", err)
		}
		env.GeneratedAt = t
	}
	if bomHash.Valid {
		env.BomHash = bomHash.String
	}
	if cycloneDXJSON.Valid && cycloneDXJSON.String != "" {
		if err := json.Unmarshal([]byte(cycloneDXJSON.String), &env.CycloneDX); err != nil {
			return nil, fmt.Errorf("unmarshal cyclone_dx_json: %w", err)
		}
	}
	if metadataStr.Valid && metadataStr.String != "" {
		if err := json.Unmarshal([]byte(metadataStr.String), &env.Metadata); err != nil {
			return nil, fmt.Errorf("unmarshal metadata_json: %w", err)
		}
	}
	if env.Metadata == nil {
		env.Metadata = map[string]any{}
	}
	if scanType.Valid && scanType.String != "" {
		env.Metadata["scanType"] = scanType.String
	}
	if quantumReadinessJSON.Valid && quantumReadinessJSON.String != "" {
		var qr map[string]any
		if err := json.Unmarshal([]byte(quantumReadinessJSON.String), &qr); err != nil {
			return nil, fmt.Errorf("unmarshal quantum_readiness_json: %w", err)
		}
		env.Metadata["quantumReadiness"] = qr
	}
	if cryptoAssetsJSON.Valid && cryptoAssetsJSON.String != "" {
		var ca any
		if err := json.Unmarshal([]byte(cryptoAssetsJSON.String), &ca); err != nil {
			return nil, fmt.Errorf("unmarshal crypto_assets_json: %w", err)
		}
		env.Metadata["cryptographicAssets"] = ca
	}
	return &env, nil
}

func scanEndpointScanReport(row Scannable) (*models.EndpointScanReport, error) {
	var rep models.EndpointScanReport
	var endpoint, generated sql.NullString
	var reportJSON, certsJSON, quantumJSON, cryptoJSON, vulnsJSON, targetsJSON sql.NullString
	if err := row.Scan(&rep.ID, &rep.ScanID, &endpoint, &generated, &reportJSON, &certsJSON, &quantumJSON, &cryptoJSON, &vulnsJSON, &targetsJSON); err != nil {
		return nil, err
	}
	if endpoint.Valid {
		rep.Endpoint = endpoint.String
	}
	if generated.Valid && generated.String != "" {
		t, err := time.Parse(time.RFC3339, generated.String)
		if err != nil {
			return nil, fmt.Errorf("parse generated_at: %w", err)
		}
		rep.Generated = t
	}
	if reportJSON.Valid {
		rep.ReportJSON = reportJSON.String
	}
	if certsJSON.Valid {
		rep.CertificatesJson = []byte(certsJSON.String)
	}
	if quantumJSON.Valid {
		rep.QuantumJson = []byte(quantumJSON.String)
	}
	if cryptoJSON.Valid {
		rep.CryptoJson = []byte(cryptoJSON.String)
	}
	if vulnsJSON.Valid {
		rep.VulnerJson = []byte(vulnsJSON.String)
	}
	if targetsJSON.Valid {
		rep.TargetsJson = []byte(targetsJSON.String)
	}
	return &rep, nil
}

func scanCryptoAsset(row Scannable) (*models.CryptoAsset, error) {
	var a models.CryptoAsset
	var assetType, name, usage, language, module, agility sql.NullString
	var confidenceStr sql.NullString
	var discovered sql.NullString
	var metadataStr, evidenceStr sql.NullString
	if err := row.Scan(&a.ID, &a.ScanID, &assetType, &name, &usage, &language, &module, &agility, &confidenceStr, &metadataStr, &evidenceStr, &discovered); err != nil {
		return nil, err
	}
	if assetType.Valid {
		a.AssetType = assetType.String
	}
	if name.Valid {
		a.Name = name.String
	}
	if usage.Valid {
		a.Usage = usage.String
	}
	if language.Valid {
		a.Language = language.String
	}
	if module.Valid {
		a.Module = module.String
	}
	if agility.Valid {
		a.Agility = agility.String
	}
	if confidenceStr.Valid && confidenceStr.String != "" {
		f, err := strconv.ParseFloat(confidenceStr.String, 64)
		if err != nil {
			return nil, fmt.Errorf("parse confidence: %w", err)
		}
		a.Confidence = f
	}
	if discovered.Valid && discovered.String != "" {
		t, err := time.Parse(time.RFC3339, discovered.String)
		if err != nil {
			return nil, fmt.Errorf("parse discovered_at: %w", err)
		}
		a.DiscoveredAt = t
	}
	if metadataStr.Valid && metadataStr.String != "" {
		if err := json.Unmarshal([]byte(metadataStr.String), &a.Metadata); err != nil {
			return nil, fmt.Errorf("unmarshal metadata_json: %w", err)
		}
	}
	if evidenceStr.Valid && evidenceStr.String != "" {
		if err := json.Unmarshal([]byte(evidenceStr.String), &a.Evidence); err != nil {
			return nil, fmt.Errorf("unmarshal evidence_json: %w", err)
		}
	}
	return &a, nil
}

func scanQuantumFinding(row Scannable) (*models.QuantumFinding, error) {
	var f models.QuantumFinding
	var assetID sql.NullString
	var vulnerable sql.NullBool
	var reason, priority, recommendedTarget, transitionMode, notes sql.NullString
	var policyRefs, derivedMetadata sql.NullString
	var created sql.NullString
	if err := row.Scan(&f.ID, &f.ScanID, &assetID, &vulnerable, &reason, &priority, &recommendedTarget, &transitionMode, &notes, &policyRefs, &derivedMetadata, &created); err != nil {
		return nil, err
	}
	if assetID.Valid && assetID.String != "" {
		id, err := uuid.FromString(assetID.String)
		if err != nil {
			return nil, fmt.Errorf("parse asset_id: %w", err)
		}
		f.AssetID = id
	}
	if vulnerable.Valid {
		f.Vulnerable = vulnerable.Bool
	}
	if reason.Valid {
		f.Reason = reason.String
	}
	if priority.Valid {
		f.Priority = priority.String
	}
	if recommendedTarget.Valid {
		f.RecommendedTarget = recommendedTarget.String
	}
	if transitionMode.Valid {
		f.TransitionMode = transitionMode.String
	}
	if notes.Valid {
		f.Notes = notes.String
	}
	if policyRefs.Valid && policyRefs.String != "" {
		f.PolicyRefs = strings.Split(policyRefs.String, ",")
	}
	if derivedMetadata.Valid && derivedMetadata.String != "" {
		if err := json.Unmarshal([]byte(derivedMetadata.String), &f.DerivedMetadata); err != nil {
			return nil, fmt.Errorf("unmarshal derived_metadata_json: %w", err)
		}
	}
	return &f, nil
}

func scanTLSVulnerability(row Scannable) (*models.TLSVulnerability, error) {
	var v models.TLSVulnerability
	var endpoint, cveID, name, severity, description, remediation sql.NullString
	var detected sql.NullBool
	var evidenceStr sql.NullString
	var discovered sql.NullString
	if err := row.Scan(&v.ID, &v.ScanID, &endpoint, &v.Port, &cveID, &name, &severity, &detected, &description, &remediation, &evidenceStr, &discovered); err != nil {
		return nil, err
	}
	if endpoint.Valid {
		v.Endpoint = endpoint.String
	}
	if cveID.Valid {
		v.CVE = cveID.String
	}
	if name.Valid {
		v.Name = name.String
	}
	if severity.Valid {
		v.Severity = severity.String
	}
	if description.Valid {
		v.Description = description.String
	}
	if remediation.Valid {
		v.Remediation = remediation.String
	}
	if detected.Valid {
		v.Detected = detected.Bool
	}
	if evidenceStr.Valid && evidenceStr.String != "" {
		if err := json.Unmarshal([]byte(evidenceStr.String), &v.Evidence); err != nil {
			return nil, fmt.Errorf("unmarshal evidence_json: %w", err)
		}
	}
	if discovered.Valid && discovered.String != "" {
		t, err := time.Parse(time.RFC3339, discovered.String)
		if err != nil {
			return nil, fmt.Errorf("parse discovered_at: %w", err)
		}
		v.DiscoveredAt = t
	}
	return &v, nil
}

func scanSignature(row Scannable) (*Signature, error) {
	var sig Signature
	var language, version, description sql.NullString
	var tagsStr, metadataStr sql.NullString
	var priority sql.NullFloat64
	var ruleJSON, patternsJSON sql.NullString
	var createdAt, updatedAt sql.NullString
	if err := row.Scan(&sig.ID, &language, &version, &description, &tagsStr, &priority, &metadataStr, &ruleJSON, &patternsJSON, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	if language.Valid {
		sig.Language = language.String
	}
	if version.Valid {
		sig.Version = version.String
	}
	if description.Valid {
		sig.Description = description.String
	}
	if priority.Valid {
		sig.Priority = priority.Float64
	}
	if tagsStr.Valid && tagsStr.String != "" {
		sig.Tags = strings.Split(tagsStr.String, ",")
	}
	if metadataStr.Valid && metadataStr.String != "" {
		if err := json.Unmarshal([]byte(metadataStr.String), &sig.Metadata); err != nil {
			return nil, fmt.Errorf("unmarshal metadata_json: %w", err)
		}
	}
	if ruleJSON.Valid {
		sig.RuleJSON = ruleJSON.String
	}
	if patternsJSON.Valid {
		sig.PatternsJSON = patternsJSON.String
	}
	if createdAt.Valid && createdAt.String != "" {
		t, err := time.Parse(time.RFC3339, createdAt.String)
		if err != nil {
			return nil, fmt.Errorf("parse created_at: %w", err)
		}
		sig.CreatedAt = t
	}
	if updatedAt.Valid && updatedAt.String != "" {
		t, err := time.Parse(time.RFC3339, updatedAt.String)
		if err != nil {
			return nil, fmt.Errorf("parse updated_at: %w", err)
		}
		sig.UpdatedAt = t
	}
	return &sig, nil
}

// afterHeartbeatCheck is a test hook that runs between the heartbeat_at column
// check and its ALTER, to simulate a second process upgrading the same file.
var afterHeartbeatCheck func()

// newClaimToken returns a random (v4) queue claim token.
func newClaimToken() string { return uuid.Must(uuid.NewV4()).String() }
