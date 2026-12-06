# localdev — Docker Compose (Local Development)

This directory contains orchestration files to run the full mirasec development stack locally using Docker Compose.

## Quick Start

### Option 1: Using Make (Recommended)

```bash
# From the repo root, navigate to localdev
cd deployments/localdev

# Start the entire stack (builds mirasec image and starts all services)
make localdev-up

# View status
make localdev-status

# Tail logs
make localdev-logs

# Stop everything
make localdev-down
```

### Option 2: Using the Helper Script

```bash
cd deployments/localdev

# Start the stack
./localdev.sh up

# View status
./localdev.sh status

# Open shell in a container
./localdev.sh shell mirasec

# Run tests
./localdev.sh test

# Stop the stack
./localdev.sh down
```

### Option 3: Using Docker Compose Directly

```bash
cd deployments/localdev

# Build and start
docker compose -f docker-compose.local.yml build
docker compose -f docker-compose.local.yml up -d

# View logs
docker compose -f docker-compose.local.yml logs -f

# Stop
docker compose -f docker-compose.local.yml down
```

## Available Commands

### Make Commands

```bash
make localdev-up       # Build and start all containers
make localdev-down     # Stop all containers
make localdev-logs     # Tail logs from all containers
make localdev-status   # Show container status and health
make localdev-clean    # Remove containers, volumes, and images
make localdev-rebuild  # Full cleanup and rebuild
```

### Helper Script Commands

```bash
./localdev.sh up         # Start the environment
./localdev.sh down       # Stop the environment
./localdev.sh status     # Show status
./localdev.sh logs       # Tail logs
./localdev.sh shell      # Open shell in container
./localdev.sh test       # Run API tests
./localdev.sh clean      # Full cleanup
./localdev.sh rebuild    # Rebuild everything
```

## Service Details

### mirasec (Port 8020)
- **Purpose**: Main CBOM scanning and management service
- **Health Check**: `curl http://localhost:8020/api`
- **Container**: `mirasec-app`
- **Built from**: `../../Dockerfile`

### Weaviate (External)
- **Purpose**: Vector database for CBOM storage and semantic search
- **Note**: In this environment Weaviate is expected to be provided externally (not started by Docker Compose).
- **Access**: Set `WEAVIATE_HOST` and `WEAVIATE_SCHEME` in `.env` or your environment to point to your Weaviate instance (e.g. `weaviate.example.com:8080` and `http`).

### Valkey (External)
- **Purpose**: In-memory cache and job queue
- **Note**: Valkey is expected to be provided externally (not started by Docker Compose).
- **Access**: Set `VALKEY_URL` and (optionally) `VALKEY_PASSWORD` in `.env` or your environment to point to your Valkey/Redis instance (e.g. `redis://redis.example.com:6379`).

## API Quick Test

```bash
# Health check
curl http://localhost:8020/api

# Readiness check
curl http://localhost:8020/ready

# Submit a scan
curl -X POST http://localhost:8020/api/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"gitUrl":"https://github.com/example/repo.git","projectIdentifier":"demo-project"}'

# Search CBOMs by gitUrl
curl -X POST http://localhost:8020/api/v1/sourcecode-cbom/search \
  -H 'Content-Type: application/json' \
  -d '{"gitUrl":"https://github.com/example/repo.git"}'

# Get scan status
curl http://localhost:8020/api/v1/scan/{scanId}

# List saved CBOMs
curl http://localhost:8020/api/v1/sourcecode-cbom/last/10
```

## Configuration

Environment variables can be configured in a `.env` file or your environment. For examples, see `.env.example` in this directory. Important variables:

- `MIRASEC_PORT`: Server port (default: 8020)
- `WEAVIATE_HOST`: Weaviate hostname and port (e.g. `weaviate.example.com:8080`). Default used by compose is `weaviate:8080` for local convenience.
- `WEAVIATE_SCHEME`: Weaviate scheme (default: `http`)
- `WEAVIATE_API_KEY`: API key for Weaviate if required (optional)
- `VALKEY_URL`: Valkey/Redis connection URL (e.g. `redis://redis.example.com:6379`). Default used by compose is `redis://valkey:6379` for local convenience.
- `VALKEY_PASSWORD`: Password for Valkey/Redis (optional)

## Troubleshooting

### Containers won't start
```bash
# Check Docker is running
docker ps

# View full logs
docker compose -f docker-compose.local.yml logs

# Clean and rebuild
make localdev-clean
make localdev-up
```

### Service not responding
```bash
# Check health
make localdev-status

# Check specific service logs
docker compose -f docker-compose.local.yml logs mirasec

Note: `weaviate` and `valkey` are no longer managed by this compose file — check logs on your external providers or adjust the `WEAVIATE_*` / `VALKEY_*` environment variables to point to local instances if you need them started locally.
```

### Port conflicts
If ports 8020, 8080, or 6379 are already in use:
1. Update `docker-compose.local.yml` with different host ports
2. Or stop the conflicting service

## File Structure

```
deployments/localdev/
├── Makefile                    # Make targets for easy operation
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
- Use `make localdev-clean` to remove all volumes when needed

## References

- Docker Compose Docs: https://docs.docker.com/compose/
- Weaviate Docs: https://weaviate.io/developers/weaviate
- Valkey Docs: https://valkey.io/
- mirasec Backend Implementation: `dev/backend-implementation-doc.md`
