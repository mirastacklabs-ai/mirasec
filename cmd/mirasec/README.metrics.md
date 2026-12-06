/metrics endpoint

This service exposes Prometheus-compatible metrics at `/metrics`.

Scrape example (add to your Prometheus `prometheus.yml`):

scrape_configs:
  - job_name: "mirasec"
    static_configs:
      - targets: ['<host>:<port>']

Replace `<host>:<port>` with the address where the service is reachable.

Logging

- The service initializes a production `zap` logger and routes `log` output into zap.
- Critical subsystems use structured logging (`zap.SugaredLogger`) with fields such as `signature`, `file`, and `error`.
- To change log level or format, modify the zap configuration in `internal/logging/logging.go`.

Metrics

- Codescan detector metrics include:
  - `codescan_patterns_compiled_total{detector,pattern_type}`
  - `codescan_compile_errors_total{detector,pattern_type}`
  - `codescan_files_scanned_total{detector}`
  - `codescan_detections_found_total{detector,pattern_type}`
  - `codescan_detect_duration_seconds{detector}` (histogram)
  - `codescan_detections_by_signature_total{detector,signature_id}` (per-signature counter)

CAUTION: `codescan_detections_by_signature_total` is labeled by signature id and may increase Prometheus cardinality. If you operate at large scale, consider removing or sampling this metric.
