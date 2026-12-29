# syntax=docker/dockerfile:1.7

# Optional local goose-wing build context.
# Pass `--build-context wing=/path/to/goose-wing` to test unpublished local
# goose-wing changes; omit it to fetch the pinned v0.8.0 release automatically.
FROM scratch AS wing

FROM envoyproxy/envoy:v1.32.2@sha256:2dc1b15d5ee218ae46a5f580375abde14738e3b06ebd78ead2c8e45d17424fa0 AS envoy-bin
FROM caddy:2.9.1@sha256:748016f285ed8c43a9ce6e3aed6d92d3009d90ca41157950880f40beaf3ff62b AS caddy-bin

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS goose-builder
ENV DEBIAN_FRONTEND=noninteractive
ENV GOOSE_HOME=/opt/goose_home
ENV GOOSE_CC=gcc

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    curl \
    ca-certificates \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install Goose compiler (pinned release matching CI)
RUN curl -sSL --retry 5 --retry-delay 2 --retry-connrefused \
    https://github.com/aardappel/goose/releases/download/v2026.5/goose-v2026.5-linux-x64.tar.gz \
    | tar -xz -C /opt && \
    ln -sf /opt/goose-v2026.5-linux-x64/goose /usr/local/bin/goose && \
    goose --version

# Build multi-threaded Linux epoll + SO_REUSEPORT origin server and monotonic wrk clock shim (cached independently)
RUN mkdir -p /out
COPY bench/vs-vendors/upstream.c /tmp/upstream.c
COPY bench/vs-vendors/wrk_monotonic_gtod.c /tmp/wrk_monotonic_gtod.c
RUN gcc -O3 -march=native -std=c11 -pthread /tmp/upstream.c -o /out/upstream && \
    gcc -O2 -shared -fPIC -std=c11 -pthread /tmp/wrk_monotonic_gtod.c -o /out/wrk_monotonic_gtod.so && \
    rm -f /tmp/upstream.c /tmp/wrk_monotonic_gtod.c

# Pre-fetch transitive packages into GOOSE_HOME once so local --build-context wing works offline
RUN mkdir -p /tmp/prefetch && \
    printf 'import crypto from "SorinS/goose-crypto@v1.0.0";\nimport goose_core from "Lemon4ksan/goose-core@v0.1.0";\nimport url from "Lemon4ksan/goose-url@v0.1.0";\nfn main() {}\n' > /tmp/prefetch/stub.goose && \
    goose fetch /tmp/prefetch/stub.goose && \
    rm -rf /tmp/prefetch

# Optional local goose-wing package layer (cached independently of goose-edge edits)
COPY --from=wing / /tmp/local_wing
RUN if [ -f /tmp/local_wing/wing.goose ]; then \
        mkdir -p "$GOOSE_HOME/pkg/github.com/Lemon4ksan/goose-wing/v0.8.0" && \
        cp -a /tmp/local_wing/. "$GOOSE_HOME/pkg/github.com/Lemon4ksan/goose-wing/v0.8.0/"; \
    fi

WORKDIR /src/goose-edge
COPY . /src/goose-edge

RUN if [ -f "$GOOSE_HOME/pkg/github.com/Lemon4ksan/goose-wing/v0.8.0/wing.goose" ]; then \
        goose build --offline -O2 --cc gcc cmd/goose-edge/main.goose -o /out/goose-edge; \
    else \
        goose build -O2 --cc gcc cmd/goose-edge/main.goose -o /out/goose-edge; \
    fi

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
ENV DEBIAN_FRONTEND=noninteractive
ENV XDG_DATA_HOME=/tmp/caddy_data
ENV XDG_CONFIG_HOME=/tmp/caddy_cfg

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    haproxy \
    wrk \
    nghttp2-client \
    openssl \
    python3 \
    procps \
    util-linux \
    ca-certificates \
    libssl3 \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=envoy-bin /usr/local/bin/envoy /usr/local/bin/envoy
COPY --from=caddy-bin /usr/bin/caddy /usr/local/bin/caddy
COPY --from=goose-builder /out/upstream /bench/bin/upstream
COPY --from=goose-builder /out/wrk_monotonic_gtod.so /bench/bin/wrk_monotonic_gtod.so

# Generate shared ECDSA P-256 TLS 1.3 cert/key (and combined PEM for HAProxy)
RUN mkdir -p /bench/certs /bench/out /tmp/nginx_body /tmp/nginx_proxy \
             /tmp/nginx_fastcgi /tmp/nginx_uwsgi /tmp/nginx_scgi \
             /tmp/caddy_data /tmp/caddy_cfg && \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout /bench/certs/server.key \
        -out /bench/certs/server.crt \
        -days 365 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" && \
    cat /bench/certs/server.crt /bench/certs/server.key > /bench/certs/server.pem

COPY bench/vs-vendors/configs /bench/configs
COPY bench/vs-vendors/wrk_report.lua /bench/wrk_report.lua
COPY bench/vs-vendors/conn_hold.py /bench/conn_hold.py
COPY bench/vs-vendors/bench_inside.py /bench/bench_inside.py
COPY --from=goose-builder /out/goose-edge /bench/bin/goose-edge

# Fail fast at image build time if any proxy binary or config is broken
RUN /bench/bin/goose-edge --check-config --config /bench/configs/goose-edge.json && \
    nginx -t -c /bench/configs/nginx.conf && \
    haproxy -c -f /bench/configs/haproxy.cfg && \
    envoy --mode validate -c /bench/configs/envoy.yaml && \
    caddy validate --config /bench/configs/Caddyfile --adapter caddyfile && \
    command -v wrk && h2load --version

WORKDIR /bench
ENTRYPOINT ["python3", "/bench/bench_inside.py"]
