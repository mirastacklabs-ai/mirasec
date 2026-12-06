# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o /out/mirasec ./cmd/mirasec

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin mirasec \
 && mkdir -p /data /workspace \
 && chown mirasec:mirasec /data /workspace
LABEL io.modelcontextprotocol.server.name="io.github.mirastacklabs-ai/mirasec" \
      org.opencontainers.image.source="https://github.com/mirastacklabs-ai/mirasec" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/mirasec /usr/local/bin/mirasec
USER mirasec
ENV MIRASEC_DATA_DIR=/data
VOLUME /data
WORKDIR /workspace
ENTRYPOINT ["mirasec"]
CMD ["mcp"]
