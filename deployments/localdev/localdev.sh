#!/usr/bin/env bash
# Quick helper script for mirasec local development
# Usage: ./localdev.sh [command]

set -e

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Helper functions
log_info() {
    echo -e "${BLUE}ℹ${NC} $1"
}

log_success() {
    echo -e "${GREEN}✓${NC} $1"
}

log_error() {
    echo -e "${RED}✗${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}⚠${NC} $1"
}

# Check prerequisites
check_docker() {
    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed"
        exit 1
    fi
    
    if ! docker info > /dev/null 2>&1; then
        log_error "Docker daemon is not running"
        exit 1
    fi
    
    log_success "Docker is available"
}

# Commands
cmd_up() {
    log_info "Starting mirasec local development environment..."
    cd "$SCRIPT_DIR"
    docker compose -f "$SCRIPT_DIR/docker-compose.local.yml" up -d --build
}

cmd_down() {
    log_info "Stopping mirasec local development environment..."
    cd "$SCRIPT_DIR"
    docker compose -f "$SCRIPT_DIR/docker-compose.local.yml" down
}

cmd_status() {
    log_info "Checking mirasec local development status..."
    cd "$SCRIPT_DIR"
    docker compose -f "$SCRIPT_DIR/docker-compose.local.yml" ps
}

cmd_logs() {
    log_info "Tailing logs from all containers..."
    cd "$SCRIPT_DIR"
    docker compose -f "$SCRIPT_DIR/docker-compose.local.yml" logs -f
}

cmd_clean() {
    log_warn "This will remove all containers, volumes, and images!"
    read -p "Are you sure? (yes/no): " -r response
    if [[ "$response" =~ ^[Yy][Ee][Ss]$ ]]; then
        cd "$SCRIPT_DIR"
        docker compose -f "$SCRIPT_DIR/docker-compose.local.yml" down -v --rmi local
    else
        log_info "Cancelled"
    fi
}

cmd_rebuild() {
    log_warn "This will rebuild and restart everything"
    read -p "Continue? (yes/no): " -r response
    if [[ "$response" =~ ^[Yy][Ee][Ss]$ ]]; then
        cd "$SCRIPT_DIR"
        docker compose -f "$SCRIPT_DIR/docker-compose.local.yml" build --no-cache && docker compose -f "$SCRIPT_DIR/docker-compose.local.yml" up -d
    else
        log_info "Cancelled"
    fi
}

cmd_shell() {
    local service="${1:-mirasec}"
    log_info "Opening shell in $service container..."
    docker exec -it "mirasec-$service" /bin/sh || docker exec -it "mirasec-$service" /bin/bash
}

cmd_test() {
    log_info "Running API tests..."
    curl -fsS http://localhost:8020/api && echo
}

cmd_help() {
    cat << EOF
${BLUE}mirasec Local Development Helper${NC}

USAGE:
    ./localdev.sh [COMMAND]

COMMANDS:
    up          - Start the local development environment
    down        - Stop the local development environment
    status      - Show status of all containers
    logs        - Tail logs from all containers
    clean       - Remove all containers, volumes, and images
    rebuild     - Force rebuild and restart everything
    shell       - Open shell in a container (default: mirasec)
    test        - Run API tests against local environment
    help        - Show this help message

EXAMPLES:
    ./localdev.sh up               # Start environment
    ./localdev.sh logs             # View logs
    ./localdev.sh shell mirasec # Open shell in mirasec
    ./localdev.sh test             # Run API tests
    ./localdev.sh down             # Stop environment

QUICK START:
    1. ./localdev.sh up                    # Start the stack
    2. curl http://localhost:8020/api      # Test server
    3. ./localdev.sh logs                  # View logs
    4. ./localdev.sh test                  # Run tests
    5. ./localdev.sh down                  # Stop when done

EOF
}

# Main
main() {
    check_docker
    
    local cmd="${1:-help}"
    
    case "$cmd" in
        up)
            cmd_up
            ;;
        down)
            cmd_down
            ;;
        status)
            cmd_status
            ;;
        logs)
            cmd_logs
            ;;
        clean)
            cmd_clean
            ;;
        rebuild)
            cmd_rebuild
            ;;
        shell)
            cmd_shell "${2:-mirasec}"
            ;;
        test)
            cmd_test
            ;;
        help|--help|-h)
            cmd_help
            ;;
        *)
            log_error "Unknown command: $cmd"
            cmd_help
            exit 1
            ;;
    esac
}

main "$@"
