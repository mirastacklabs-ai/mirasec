# Multi-stage build for mirasec
# Stage 1: Build stage
FROM golang:1.24.11-alpine AS builder

WORKDIR /build

# Install build dependencies
RUN apk add --no-cache git make ca-certificates curl nmap nmap-scripts libpcap openssl

# Copy go mod files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the application
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo \
    -o mirasec-cbom-engine \
    ./cmd/mirasec-cbom-engine/main.go

# Verify binary was created
RUN ls -lh mirasec-cbom-engine

# Stage 2: Runtime stage
FROM alpine:3.19

WORKDIR /app

# Install runtime dependencies and libraries required by nmap/NSE
RUN apk add --no-cache ca-certificates curl nmap nmap-scripts libpcap openssl

# Copy the binary from builder
COPY --from=builder /build/mirasec-cbom-engine /app/mirasec-cbom-engine

# Copy nmap data (scripts / nselib) from the builder image where it was installed
# to ensure the runtime image has NSE script engine files available.
COPY --from=builder /usr/share/nmap /usr/share/nmap

# Ensure NSE script DB is initialized in the runtime image
RUN nmap --script-updatedb || true

# Copy config template
COPY config.yaml /app/config.yaml

# Copy signatures folder so the runtime has the seed files available
COPY signatures/ /app/signatures/
# Ensure directory exists even if empty
RUN mkdir -p /app/signatures/codescan || true

# Make binary executable
RUN chmod +x /app/mirasec-cbom-engine

# Health check
HEALTHCHECK --interval=10s --timeout=5s --retries=3 \
    CMD curl -f http://localhost:8020/api || exit 1

# Expose port
EXPOSE 8020

# Default to demo config for local dev, can be overridden
ENV CONFIG_PATH=/app/config.yaml

# Set entrypoint
ENTRYPOINT ["/app/mirasec-cbom-engine"]
