package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

type mariadbStore struct {
	db *sql.DB
}

func NewMariaDBStore(cfg config.MariaDBConfig) (*mariadbStore, error) {
	if cfg.DSN == "" {
		return nil, fmt.Errorf("mariadb dsn is required")
	}
	dsnCfg, err := mysql.ParseDSN(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("parse mariadb dsn: %w", err)
	}
	if !dsnCfg.ParseTime {
		return nil, fmt.Errorf("mariadb dsn must set parseTime=true")
	}
	// Report matched rows, not changed rows, so ownership-fenced writes (heartbeat,
	// finish) that rewrite an identical value are not mistaken for a lost claim.
	dsnCfg.ClientFoundRows = true
	db, err := sql.Open("mysql", dsnCfg.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("open mariadb: %w", err)
	}
	if err := db.PingContext(context.Background()); err != nil {
		if cerr := db.Close(); cerr != nil {
			logging.Logger.Warnw("mariadb close failed after ping error", "error", cerr)
		}
		return nil, fmt.Errorf("ping mariadb: %w", err)
	}
	return &mariadbStore{db: db}, nil
}

func (s *mariadbStore) EnsureSchema(ctx context.Context) error {
	for _, stmt := range mariadbSchemaStatements() {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("create table: %w", err)
		}
	}
	// Upgrade databases created before heartbeat_at existed.
	if _, err := s.db.ExecContext(ctx, "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS heartbeat_at DATETIME(6)"); err != nil {
		return fmt.Errorf("add heartbeat_at: %w", err)
	}
	// Upgrade databases created before the claim ownership token existed.
	if _, err := s.db.ExecContext(ctx, "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS claim_token VARCHAR(64) NULL"); err != nil {
		return fmt.Errorf("add claim_token: %w", err)
	}
	for _, idx := range mariadbIndexStatements() {
		if _, err := s.db.ExecContext(ctx, idx); err != nil {
			return fmt.Errorf("create index: %w", err)
		}
	}
	return nil
}

func mariadbSchemaStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS scan_jobs (
			scan_id CHAR(36) PRIMARY KEY,
			git_url VARCHAR(255),
			project_identifier VARCHAR(255),
			branch TEXT,
			revision TEXT,
			status TEXT NOT NULL DEFAULT 'pending',
			requested_by TEXT,
			created_at DATETIME(6) NOT NULL,
			started_at DATETIME(6),
			finished_at DATETIME(6),
			metadata_json JSON,
			heartbeat_at DATETIME(6)
		)`,
		`CREATE TABLE IF NOT EXISTS scan_events (
			id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			timestamp DATETIME(6) NOT NULL,
			type TEXT NOT NULL,
			payload_json JSON
		)`,
		`CREATE TABLE IF NOT EXISTS components (
			component_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			language TEXT,
			detector_name TEXT,
			component_name TEXT,
			confidence DOUBLE,
			metadata_json JSON,
			evidence_json JSON
		)`,
		`CREATE TABLE IF NOT EXISTS cbom_envelopes (
			id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			project_identifier VARCHAR(255),
			git_url VARCHAR(255),
			scan_type TEXT,
			generated_at DATETIME(6),
			bom_hash TEXT,
			cyclone_dx_json JSON,
			quantum_readiness_json JSON,
			crypto_assets_json JSON,
			metadata_json JSON
		)`,
		"CREATE TABLE IF NOT EXISTS crypto_assets (\n\t\t\tasset_id CHAR(36) PRIMARY KEY,\n\t\t\tscan_id CHAR(36) NOT NULL,\n\t\t\tasset_type TEXT,\n\t\t\tname TEXT,\n\t\t\t`usage` TEXT,\n\t\t\tlanguage TEXT,\n\t\t\tmodule TEXT,\n\t\t\tagility TEXT,\n\t\t\tconfidence DOUBLE,\n\t\t\tmetadata_json JSON,\n\t\t\tevidence_json JSON,\n\t\t\tdiscovered_at DATETIME(6)\n\t\t)",
		`CREATE TABLE IF NOT EXISTS quantum_findings (
			finding_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			asset_id CHAR(36),
			vulnerable TINYINT(1) NOT NULL DEFAULT 0,
			reason TEXT,
			priority TEXT,
			recommended_target TEXT,
			transition_mode TEXT,
			notes TEXT,
			policy_refs TEXT,
			derived_metadata_json JSON,
			created_at DATETIME(6)
		)`,
		`CREATE TABLE IF NOT EXISTS tls_vulnerabilities (
			vulnerability_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			endpoint TEXT,
			port INTEGER,
			cve_id TEXT,
			name TEXT,
			severity TEXT,
			detected TINYINT(1) NOT NULL DEFAULT 0,
			description TEXT,
			remediation TEXT,
			evidence_json JSON,
			discovered_at DATETIME(6)
		)`,
		`CREATE TABLE IF NOT EXISTS endpoint_scan_reports (
			report_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			endpoint TEXT,
			generated_at DATETIME(6),
			report_json JSON,
			certificates_json JSON,
			quantum_findings_json JSON,
			crypto_assets_json JSON,
			vulnerabilities_json JSON,
			targets_json JSON
		)`,
		`CREATE TABLE IF NOT EXISTS signatures (
			signature_id CHAR(36) PRIMARY KEY,
			language VARCHAR(255),
			version TEXT,
			description TEXT,
			tags TEXT,
			priority DOUBLE,
			metadata_json JSON,
			rule_json JSON,
			patterns_json JSON,
			created_at DATETIME(6),
			updated_at DATETIME(6)
		)`,
		`CREATE TABLE IF NOT EXISTS network_discovery_reports (
			report_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			submitted_at DATETIME(6),
			report_json JSON
		)`,
		`CREATE TABLE IF NOT EXISTS hosts (
			host_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			ip TEXT,
			discovered_at DATETIME(6),
			metadata_json JSON
		)`,
		`CREATE TABLE IF NOT EXISTS ports (
			port_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			host_ip TEXT,
			port INTEGER,
			protocol TEXT,
			service TEXT,
			service_confidence DOUBLE,
			is_tls TINYINT(1) NOT NULL DEFAULT 0,
			metadata_json JSON
		)`,
		`CREATE TABLE IF NOT EXISTS tls_findings (
			finding_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			endpoint TEXT,
			port INTEGER,
			tls_version TEXT,
			cipher TEXT,
			server_name TEXT,
			evidence_json JSON,
			discovered_at DATETIME(6)
		)`,
		`CREATE TABLE IF NOT EXISTS os_guesses (
			guess_id CHAR(36) PRIMARY KEY,
			scan_id CHAR(36) NOT NULL,
			host_ip TEXT,
			name TEXT,
			confidence INTEGER,
			discovered_at DATETIME(6),
			metadata_json JSON
		)`,
	}
}

func mariadbIndexStatements() []string {
	return []string{
		"CREATE INDEX IF NOT EXISTS idx_scan_jobs_project ON scan_jobs(project_identifier)",
		"CREATE INDEX IF NOT EXISTS idx_scan_jobs_created ON scan_jobs(created_at)",
		"CREATE INDEX IF NOT EXISTS idx_cbom_envelopes_scan ON cbom_envelopes(scan_id)",
		"CREATE INDEX IF NOT EXISTS idx_cbom_envelopes_git ON cbom_envelopes(git_url)",
		"CREATE INDEX IF NOT EXISTS idx_crypto_assets_scan ON crypto_assets(scan_id)",
		"CREATE INDEX IF NOT EXISTS idx_quantum_findings_scan ON quantum_findings(scan_id)",
		"CREATE INDEX IF NOT EXISTS idx_components_scan ON components(scan_id)",
		"CREATE INDEX IF NOT EXISTS idx_scan_events_scan_ts ON scan_events(scan_id, timestamp)",
		"CREATE INDEX IF NOT EXISTS idx_signatures_language ON signatures(language)",
	}
}

func (s *mariadbStore) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	metadata, err := marshalJSON(job.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO scan_jobs (scan_id, git_url, project_identifier, branch, revision, status, requested_by, created_at, started_at, finished_at, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		job.ID.String(), job.GitURL, job.ProjectIdentifier, job.Branch, job.Revision, job.Status, job.RequestedBy, job.CreatedAt, nullTimeValue(job.StartedAt), nullTimeValue(job.FinishedAt), metadata,
	)
	return err
}

func (s *mariadbStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	set := []string{"status = ?"}
	args := []any{status}
	if startedAt != nil {
		set = append(set, "started_at = ?", "heartbeat_at = ?")
		args = append(args, nullTimeValue(startedAt), nullTimeValue(startedAt))
	}
	if finishedAt != nil {
		set = append(set, "finished_at = ?")
		args = append(args, nullTimeValue(finishedAt))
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

func (s *mariadbStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT scan_id, git_url, project_identifier, branch, revision, status, requested_by, created_at, started_at, finished_at, metadata_json FROM scan_jobs WHERE scan_id = ?",
		scanID.String(),
	)
	job, err := scanScanJobMariaDB(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return job, err
}

func (s *mariadbStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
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
		job, err := scanScanJobMariaDB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

func (s *mariadbStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	payload, err := marshalJSON(event.Payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO scan_events (id, scan_id, timestamp, type, payload_json) VALUES (?, ?, ?, ?, ?)",
		event.ID.String(), event.ScanID.String(), event.Timestamp, event.Type, payload,
	)
	return err
}

func (s *mariadbStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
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
		var payloadStr sql.NullString
		if err := rows.Scan(&ev.ID, &ev.ScanID, &ev.Timestamp, &ev.Type, &payloadStr); err != nil {
			return nil, err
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

func (s *mariadbStore) StoreDetection(ctx context.Context, detection models.Detection) error {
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

func (s *mariadbStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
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
		"INSERT INTO cbom_envelopes (id, scan_id, project_identifier, git_url, scan_type, generated_at, bom_hash, cyclone_dx_json, quantum_readiness_json, crypto_assets_json, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE scan_id=VALUES(scan_id), project_identifier=VALUES(project_identifier), git_url=VALUES(git_url), scan_type=VALUES(scan_type), generated_at=VALUES(generated_at), bom_hash=VALUES(bom_hash), cyclone_dx_json=VALUES(cyclone_dx_json), quantum_readiness_json=VALUES(quantum_readiness_json), crypto_assets_json=VALUES(crypto_assets_json), metadata_json=VALUES(metadata_json)",
		envelope.ID.String(), envelope.ScanID.String(), envelope.ProjectIdentifier, envelope.GitURL, scanType, envelope.GeneratedAt, envelope.BomHash, cycloneBytes, qrBytes, cryptoBytes, metadata,
	)
	return err
}

func (s *mariadbStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT id, scan_id, project_identifier, git_url, scan_type, generated_at, bom_hash, cyclone_dx_json, quantum_readiness_json, crypto_assets_json, metadata_json FROM cbom_envelopes WHERE scan_id = ? ORDER BY generated_at DESC LIMIT 1",
		scanID.String(),
	)
	env, err := scanCBOMEnvelopeMariaDB(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return env, err
}

func (s *mariadbStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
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
		env, err := scanCBOMEnvelopeMariaDB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *env)
	}
	return out, rows.Err()
}

func (s *mariadbStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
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
		env, err := scanCBOMEnvelopeMariaDB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *env)
	}
	return out, rows.Err()
}

func (s *mariadbStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT id, scan_id, project_identifier, git_url, scan_type, generated_at, bom_hash, cyclone_dx_json, quantum_readiness_json, crypto_assets_json, metadata_json FROM cbom_envelopes WHERE id = ?",
		id.String(),
	)
	env, err := scanCBOMEnvelopeMariaDB(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return env, err
}

// UpdateScanMetadata merges metadata into the job's existing metadata
// (top-level keys; the given values win).
func (s *mariadbStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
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

func (s *mariadbStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT report_id, scan_id, endpoint, generated_at, report_json, certificates_json, quantum_findings_json, crypto_assets_json, vulnerabilities_json, targets_json FROM endpoint_scan_reports WHERE scan_id = ?",
		scanID.String(),
	)
	rep, err := scanEndpointScanReportMariaDB(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return rep, err
}

func (s *mariadbStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO endpoint_scan_reports (report_id, scan_id, endpoint, generated_at, report_json, certificates_json, quantum_findings_json, crypto_assets_json, vulnerabilities_json, targets_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE endpoint=VALUES(endpoint), generated_at=VALUES(generated_at), report_json=VALUES(report_json), certificates_json=VALUES(certificates_json), quantum_findings_json=VALUES(quantum_findings_json), crypto_assets_json=VALUES(crypto_assets_json), vulnerabilities_json=VALUES(vulnerabilities_json), targets_json=VALUES(targets_json)",
		r.ID.String(), r.ScanID.String(), r.Endpoint, r.Generated, nullJSONString(r.ReportJSON), nullJSONBytes(r.CertificatesJson), nullJSONBytes(r.QuantumJson), nullJSONBytes(r.CryptoJson), nullJSONBytes(r.VulnerJson), nullJSONBytes(r.TargetsJson),
	)
	return err
}

func (s *mariadbStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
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
		rep, err := scanEndpointScanReportMariaDB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rep)
	}
	return out, rows.Err()
}

func (s *mariadbStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	b, err := marshalJSON(report)
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO network_discovery_reports (report_id, scan_id, report_json, submitted_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE report_json=VALUES(report_json), submitted_at=VALUES(submitted_at)",
		reportID.String(), scanID.String(), b, time.Now(),
	)
	return err
}

func (s *mariadbStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit int, offset int) ([]string, error) {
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

func (s *mariadbStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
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

func (s *mariadbStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	m, err := marshalJSON(metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	hostID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("host:%s:%s", scanID.String(), hostIP)).String()
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO hosts (host_id, scan_id, ip, discovered_at, metadata_json) VALUES (?, ?, ?, ?, ?)",
		hostID, scanID.String(), hostIP, time.Now(), m,
	)
	return err
}

func (s *mariadbStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	m, err := marshalJSON(metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	portID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("port:%s:%s:%d:%s", scanID.String(), hostIP, portNum, protocol)).String()
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO ports (port_id, scan_id, host_ip, port, protocol, service, service_confidence, is_tls, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		portID, scanID.String(), hostIP, portNum, protocol, service, serviceConfidence, boolInt(isTls), m,
	)
	return err
}

func (s *mariadbStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	e, err := marshalJSON(evidence)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}
	findingID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("tlsfinding:%s:%s:%d:%s:%s", scanID.String(), endpoint, portNum, tlsVersion, cipher)).String()
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO tls_findings (finding_id, scan_id, endpoint, port, tls_version, cipher, server_name, evidence_json, discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		findingID, scanID.String(), endpoint, portNum, tlsVersion, cipher, serverName, e, time.Now(),
	)
	return err
}

func (s *mariadbStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	guessID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("osguess:%s:%s:%s", scanID.String(), hostIP, name)).String()
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO os_guesses (guess_id, scan_id, host_ip, name, confidence, discovered_at, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
		guessID, scanID.String(), hostIP, name, confidence, time.Now(), sql.NullString{},
	)
	return err
}

func (s *mariadbStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	metadata, err := marshalJSON(a.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	evidence, err := marshalJSON(a.Evidence)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO crypto_assets (asset_id, scan_id, asset_type, name, `usage`, language, module, agility, confidence, metadata_json, evidence_json, discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		a.ID.String(), a.ScanID.String(), a.AssetType, a.Name, a.Usage, a.Language, a.Module, a.Agility, a.Confidence, metadata, evidence, a.DiscoveredAt,
	)
	return err
}

func (s *mariadbStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT asset_id, scan_id, asset_type, name, `usage`, language, module, agility, confidence, metadata_json, evidence_json, discovered_at FROM crypto_assets WHERE scan_id = ? LIMIT ? OFFSET ?",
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
		a, err := scanCryptoAssetMariaDB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *mariadbStore) CreateQuantumFinding(ctx context.Context, f models.QuantumFinding) error {
	derived, err := marshalJSON(f.DerivedMetadata)
	if err != nil {
		return fmt.Errorf("marshal derived_metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO quantum_findings (finding_id, scan_id, asset_id, vulnerable, reason, priority, recommended_target, transition_mode, notes, policy_refs, derived_metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		f.ID.String(), f.ScanID.String(), f.AssetID.String(), boolInt(f.Vulnerable), f.Reason, f.Priority, f.RecommendedTarget, f.TransitionMode, f.Notes, strings.Join(f.PolicyRefs, ","), derived, time.Now(),
	)
	return err
}

func (s *mariadbStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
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
		f, err := scanQuantumFindingMariaDB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

func (s *mariadbStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	evidence, err := marshalJSON(v.Evidence)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO tls_vulnerabilities (vulnerability_id, scan_id, endpoint, port, cve_id, name, severity, detected, description, remediation, evidence_json, discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		v.ID.String(), v.ScanID.String(), v.Endpoint, v.Port, v.CVE, v.Name, v.Severity, boolInt(v.Detected), v.Description, v.Remediation, evidence, v.DiscoveredAt,
	)
	return err
}

func (s *mariadbStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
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
		v, err := scanTLSVulnerabilityMariaDB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

func (s *mariadbStore) CreateSignature(ctx context.Context, sig Signature) error {
	metadata, err := marshalJSON(sig.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO signatures (signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		sig.ID, sig.Language, sig.Version, sig.Description, strings.Join(sig.Tags, ","), sig.Priority, metadata, nullJSONString(sig.RuleJSON), nullJSONString(sig.PatternsJSON), time.Now(), time.Now(),
	)
	return err
}

func (s *mariadbStore) UpdateSignature(ctx context.Context, sig Signature) error {
	metadata, err := marshalJSON(sig.Metadata)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		"UPDATE signatures SET language = ?, version = ?, description = ?, tags = ?, priority = ?, metadata_json = ?, rule_json = ?, patterns_json = ?, updated_at = ? WHERE signature_id = ?",
		sig.Language, sig.Version, sig.Description, strings.Join(sig.Tags, ","), sig.Priority, metadata, nullJSONString(sig.RuleJSON), nullJSONString(sig.PatternsJSON), time.Now(), sig.ID,
	)
	return err
}

func (s *mariadbStore) DeleteSignature(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM signatures WHERE signature_id = ?", id)
	return err
}

func (s *mariadbStore) GetSignature(ctx context.Context, id string) (*Signature, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT signature_id, language, version, description, tags, priority, metadata_json, rule_json, patterns_json, created_at, updated_at FROM signatures WHERE signature_id = ?",
		id,
	)
	sig, err := scanSignatureMariaDB(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return sig, err
}

func (s *mariadbStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]Signature, error) {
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
		sig, err := scanSignatureMariaDB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sig)
	}
	return out, rows.Err()
}

func (s *mariadbStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]Signature, error) {
	if limit <= 0 {
		limit = 100
	}
	if len(vector) > 0 {
		return nil, fmt.Errorf("vector search not supported on mariadb backend")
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
		sig, err := scanSignatureMariaDB(rows)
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

func (s *mariadbStore) Close() error {
	return s.db.Close()
}

func (s *mariadbStore) ClaimPendingScanJob(ctx context.Context, startedAt time.Time, limit int) (*models.ScanJob, bool, error) {
	if limit <= 0 {
		limit = 1
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, sql.ErrTxDone) {
			logging.Logger.Warnw("mariadb tx rollback failed", "error", err)
		}
	}()

	// Read all candidates and close the cursor before any UPDATE: the driver
	// cannot interleave statements on one connection while rows are open.
	candidates, err := func() ([]string, error) {
		rows, err := tx.QueryContext(ctx,
			"SELECT scan_id FROM scan_jobs WHERE status = ? AND "+notInlineSQL+" ORDER BY created_at ASC LIMIT ? FOR UPDATE",
			models.ScanStatusPending, limit,
		)
		if err != nil {
			return nil, fmt.Errorf("select pending: %w", err)
		}
		defer func() {
			if err := rows.Close(); err != nil {
				logging.Logger.Warnw("rows close failed", "error", err)
			}
		}()
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return nil, fmt.Errorf("scan candidate: %w", err)
			}
			ids = append(ids, id)
		}
		return ids, rows.Err()
	}()
	if err != nil {
		return nil, false, err
	}

	for _, id := range candidates {
		token := newClaimToken()
		res, err := tx.ExecContext(ctx,
			"UPDATE scan_jobs SET status = ?, started_at = ?, heartbeat_at = ?, claim_token = ? WHERE scan_id = ? AND status = ?",
			models.ScanStatusRunning, nullTimeValue(&startedAt), nullTimeValue(&startedAt), token, id, models.ScanStatusPending,
		)
		if err != nil {
			return nil, false, fmt.Errorf("update status: %w", err)
		}
		affected, _ := res.RowsAffected()
		if affected == 0 {
			continue
		}
		if err := tx.Commit(); err != nil {
			return nil, false, fmt.Errorf("commit: %w", err)
		}
		scanID, err := uuid.FromString(id)
		if err != nil {
			return nil, false, fmt.Errorf("parse claimed id: %w", err)
		}
		job, err := s.GetScanJob(ctx, scanID)
		if err != nil {
			return nil, false, fmt.Errorf("get claimed job: %w", err)
		}
		job.ClaimToken = token
		return job, true, nil
	}
	return nil, false, nil
}

// HeartbeatScanJob refreshes the liveness timestamp of a running job owned by
// token (empty for inline jobs). It reports whether the write applied; false
// means the job was requeued or reclaimed by another worker.
func (s *mariadbStore) HeartbeatScanJob(ctx context.Context, scanID uuid.UUID, token string, at time.Time) (bool, error) {
	at = at.UTC()
	res, err := s.db.ExecContext(ctx,
		"UPDATE scan_jobs SET heartbeat_at = ? WHERE scan_id = ? AND status = ? AND COALESCE(claim_token, '') = ?",
		at, scanID.String(), models.ScanStatusRunning, token,
	)
	if err != nil {
		return false, fmt.Errorf("heartbeat: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// FinishScanJob writes a terminal status only while the job is still running
// and owned by token.
func (s *mariadbStore) FinishScanJob(ctx context.Context, scanID uuid.UUID, token, status, errReason string, finishedAt time.Time) (bool, error) {
	finishedAt = finishedAt.UTC()
	res, err := s.db.ExecContext(ctx,
		"UPDATE scan_jobs SET status = ?, finished_at = ?, claim_token = NULL, metadata_json = CASE WHEN ? = '' THEN metadata_json ELSE JSON_SET(CASE WHEN JSON_VALID(metadata_json) THEN CASE WHEN JSON_TYPE(metadata_json) = 'OBJECT' THEN metadata_json ELSE '{}' END ELSE '{}' END, '$.error', ?) END WHERE scan_id = ? AND status = ? AND COALESCE(claim_token, '') = ?",
		status, finishedAt, errReason, errReason, scanID.String(), models.ScanStatusRunning, token,
	)
	if err != nil {
		return false, fmt.Errorf("finish scan job: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *mariadbStore) FailStaleInlineJobs(ctx context.Context, cutoff time.Time, reason string) (int64, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT scan_id, metadata_json FROM scan_jobs WHERE status = ? AND COALESCE(heartbeat_at, started_at) IS NOT NULL AND COALESCE(heartbeat_at, started_at) < ? AND (metadata_json LIKE '%\"executor\":\"inline\"%' OR metadata_json LIKE '%\"executor\": \"inline\"%')",
		models.ScanStatusRunning, cutoff,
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
			models.ScanStatusFailed, nullTimeValue(&now), string(mb), f.id, models.ScanStatusRunning,
		)
		if err != nil {
			return n, fmt.Errorf("fail stale inline: %w", err)
		}
		a, _ := res.RowsAffected()
		n += a
	}
	return n, nil
}

func (s *mariadbStore) RequeueStaleRunningScanJobs(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		"UPDATE scan_jobs SET status = ?, started_at = NULL, heartbeat_at = NULL, claim_token = NULL WHERE status = ? AND COALESCE(heartbeat_at, started_at) IS NOT NULL AND COALESCE(heartbeat_at, started_at) < ? AND "+notInlineSQL,
		models.ScanStatusPending, models.ScanStatusRunning, cutoff,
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

func nullTimeValue(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t
}

func nullJSONString(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func nullJSONBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

func scanScanJobMariaDB(row Scannable) (*models.ScanJob, error) {
	var job models.ScanJob
	var gitURL, projectID, branch, revision, requestedBy sql.NullString
	var created, started, finished sql.NullTime
	var metadataStr sql.NullString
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
	if created.Valid {
		job.CreatedAt = created.Time
	}
	if started.Valid {
		job.StartedAt = &started.Time
	}
	if finished.Valid {
		job.FinishedAt = &finished.Time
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

func scanCBOMEnvelopeMariaDB(row Scannable) (*models.CBOMEnvelope, error) {
	var env models.CBOMEnvelope
	var projectID, gitURL sql.NullString
	var generated sql.NullTime
	var bomHash, scanType sql.NullString
	var cycloneDXJSON, quantumReadinessJSON, cryptoAssetsJSON, metadataStr sql.NullString
	if err := row.Scan(&env.ID, &env.ScanID, &projectID, &gitURL, &scanType, &generated, &bomHash, &cycloneDXJSON, &quantumReadinessJSON, &cryptoAssetsJSON, &metadataStr); err != nil {
		return nil, err
	}
	if projectID.Valid {
		env.ProjectIdentifier = projectID.String
	}
	if gitURL.Valid {
		env.GitURL = gitURL.String
	}
	if generated.Valid {
		env.GeneratedAt = generated.Time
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

func scanEndpointScanReportMariaDB(row Scannable) (*models.EndpointScanReport, error) {
	var rep models.EndpointScanReport
	var endpoint sql.NullString
	var generated sql.NullTime
	var reportJSON, certsJSON, quantumJSON, cryptoJSON, vulnsJSON, targetsJSON sql.NullString
	if err := row.Scan(&rep.ID, &rep.ScanID, &endpoint, &generated, &reportJSON, &certsJSON, &quantumJSON, &cryptoJSON, &vulnsJSON, &targetsJSON); err != nil {
		return nil, err
	}
	if endpoint.Valid {
		rep.Endpoint = endpoint.String
	}
	if generated.Valid {
		rep.Generated = generated.Time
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

func scanCryptoAssetMariaDB(row Scannable) (*models.CryptoAsset, error) {
	var a models.CryptoAsset
	var assetType, name, usage, language, module, agility sql.NullString
	var confidenceStr sql.NullString
	var discovered sql.NullTime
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
	if discovered.Valid {
		a.DiscoveredAt = discovered.Time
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

func scanQuantumFindingMariaDB(row Scannable) (*models.QuantumFinding, error) {
	var f models.QuantumFinding
	var assetID sql.NullString
	var vulnerable sql.NullBool
	var reason, priority, recommendedTarget, transitionMode, notes sql.NullString
	var policyRefs, derivedMetadata sql.NullString
	var created sql.NullTime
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

func scanTLSVulnerabilityMariaDB(row Scannable) (*models.TLSVulnerability, error) {
	var v models.TLSVulnerability
	var endpoint, cveID, name, severity, description, remediation sql.NullString
	var detected sql.NullBool
	var evidenceStr sql.NullString
	var discovered sql.NullTime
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
	if discovered.Valid {
		v.DiscoveredAt = discovered.Time
	}
	return &v, nil
}

func scanSignatureMariaDB(row Scannable) (*Signature, error) {
	var sig Signature
	var language, version, description sql.NullString
	var tagsStr, metadataStr sql.NullString
	var priority sql.NullFloat64
	var ruleJSON, patternsJSON sql.NullString
	var createdAt, updatedAt sql.NullTime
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
	if createdAt.Valid {
		sig.CreatedAt = createdAt.Time
	}
	if updatedAt.Valid {
		sig.UpdatedAt = updatedAt.Time
	}
	return &sig, nil
}
