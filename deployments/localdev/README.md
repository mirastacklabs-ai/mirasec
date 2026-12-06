# localdev — Docker Compose (Local Development)

> **Experimental, not verified for v0.1.** The commands below were not exercised end to end before release. `mirasec serve` has no authentication; this stack publishes it on port 8020 of your machine. Only the helper script and compose file are maintained here (there is no Makefile in this directory).

This directory contains orchestration files to run the mirasec HTTP API (`mirasec serve`) locally using Docker Compose.

## Quick Start

### Helper script (recommended)

```bash
cd deployments/localdev
./localdev.sh up       # build the image and start the stack
./localdev.sh status
./localdev.sh logs
./localdev.sh down
```

### Docker Compose directly

```bash
cd deployments/localdev
docker compose -f docker-compose.local.yml up -d --build
docker compose -f docker-compose.local.yml logs -f
docker compose -f docker-compose.local.yml down
```

## Helper Script Commands

```bash
./localdev.sh up         # Build and start the environment
./localdev.sh down       # Stop the environment
./localdev.sh status     # Show status
./localdev.sh logs       # Tail logs
./localdev.sh shell      # Open shell in container
./localdev.sh test       # Check the API answers on localhost:8020
./localdev.sh clean      # Remove containers, volumes and local images
./localdev.sh rebuild    # Rebuild everything
```

## Service Details

### mirasec (Port 8020)
- **Purpose**: Main CBOM scanning and management service
- **Health Check**: `curl http://localhost:8020/api`
- **Container**: `mirasec-app`
- **Built from**: `../../Dockerfile`

## API Quick Test

```bash
# Health check
curl http://localhost:8020/api

# Submit a scan (POST bodies must be application/json)
curl -X POST http://localhost:8020/api/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"gitUrl":"https://github.com/example/repo.git","projectIdentifier":"demo-project"}'

# Get scan status, list scans
curl http://localhost:8020/api/v1/scan/{scanId}
curl http://localhost:8020/api/v1/scan/list
```

The full route list is in `api/openapi.yaml` (served at `/swagger/` and `/api/openapi.yaml`). Other routes you may have seen in older notes (`/ready`, `/api/v1/sourcecode-cbom/last/10`) do not exist.

## Configuration

Environment variables can be configured in a `.env` file or your environment. For examples, see `.env.example` in this directory. Important variables:

- `MIRASEC_PORT`: port for `mirasec serve` when `--addr` is not given (default: 8020, loopback). The compose file passes `serve --addr 0.0.0.0:8020` explicitly.

## Troubleshooting

### Containers won't start
```bash
# Check Docker is running
docker ps

# View full logs
docker compose -f docker-compose.local.yml logs

# Clean and rebuild
./localdev.sh clean
./localdev.sh up
```

### Service not responding
```bash
# Check health
./localdev.sh status

# Check specific service logs
docker compose -f docker-compose.local.yml logs mirasec
```

### Host not allowed (421)
The compose file allows the Host names `localhost` and `127.0.0.1`. To reach the API under another name, add `--allowed-host <name>` to the `command` in `docker-compose.local.yml`.

### Port conflicts
If port 8020 is already in use:
1. Update `docker-compose.local.yml` with different host ports
2. Or stop the conflicting service

## File Structure

```
deployments/localdev/
├── docker-compose.local.yml    # Docker Compose configuration
├── localdev.sh                 # Helper script for common tasks
├── .env.example                (template: copy to .env)
└── README.md                   # This file
```

## Notes

- `deployments/` is the canonical place for all deployable artifacts
- Local development files should remain in this directory
- Changes to config should use environment variables, not file modifications
- Volumes are managed by Docker and persist between restarts
- Use `./localdev.sh clean` to remove all volumes when needed

## References

- Docker Compose Docs: https://docs.docker.com/compose/
- mirasec architecture: `docs/architecture.md`
