# syntax=docker/dockerfile:1.7

ARG BASE_IMAGE=ubuntu:24.04

# Optional local goose-wing build context:
#   docker build -f bench/speedup/Dockerfile --build-context wing=/path/to/goose-wing -t goose-edge-speedup:latest .
FROM scratch AS wing

FROM ${BASE_IMAGE} AS openssl35-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl gcc libc6-dev make perl && \
    rm -rf /var/lib/apt/lists/*
RUN mkdir -p /tmp/ossl35-src /out && cd /tmp/ossl35-src && \
    curl -sSL --retry 5 --retry-delay 2 --retry-connrefused \
      https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz \
      | tar -xz --strip-components=1 && \
    ./Configure --prefix=/opt/openssl35 --openssldir=/opt/openssl35 --libdir=lib shared no-tests -Wl,-rpath,/opt/openssl35/lib && \
    make -j"$(nproc)" build_sw && \
    make install_sw && \
    rm -rf /tmp/ossl35-src
COPY bench/speedup/hs_flood.c /tmp/hs_flood.c
RUN gcc -O3 -std=c11 -pthread -I/opt/openssl35/include /tmp/hs_flood.c \
    -L/opt/openssl35/lib -Wl,-rpath,/opt/openssl35/lib -lssl -lcrypto -o /out/hs_flood_pq

FROM ${BASE_IMAGE} AS goose-builder
ENV DEBIAN_FRONTEND=noninteractive
ENV GOOSE_HOME=/opt/goose_home
ENV GOOSE_CC=gcc

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    libssl-dev \
    curl \
    ca-certificates \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install Goose v2026.5 compiler
RUN curl -sSL --retry 5 --retry-delay 2 --retry-connrefused \
    https://github.com/aardappel/goose/releases/download/v2026.5/goose-v2026.5-linux-x64.tar.gz \
    | tar -xz -C /opt && \
    ln -sf /opt/goose-v2026.5-linux-x64/goose /usr/local/bin/goose && \
    goose --version

# Pre-fetch transitive packages into GOOSE_HOME once so local --build-context wing works offline
RUN mkdir -p /tmp/prefetch /out && \
    printf 'import crypto from "SorinS/goose-crypto@v1.0.0";\nimport goose_core from "Lemon4ksan/goose-core@v0.1.0";\nimport url from "Lemon4ksan/goose-url@v0.1.0";\nimport cli from "Lemon4ksan/goose-cli@v0.1.0";\nimport goose_path from "Lemon4ksan/goose-path@v0.1.0";\nfn main() {}\n' > /tmp/prefetch/stub.goose && \
    goose fetch /tmp/prefetch/stub.goose && \
    rm -rf /tmp/prefetch

# Build speedup_origin (HTTP + OpenSSL HTTPS), hs_flood (exact c64/c256 TLS flood), and wrk clock shim
COPY bench/speedup/origin.c /tmp/origin.c
COPY bench/speedup/hs_flood.c /tmp/hs_flood.c
COPY bench/vs-vendors/wrk_monotonic_gtod.c /tmp/wrk_monotonic_gtod.c
RUN gcc -O3 -std=c11 -pthread /tmp/origin.c -lssl -lcrypto -o /out/speedup_origin && \
    gcc -O3 -std=c11 -pthread /tmp/hs_flood.c -lssl -lcrypto -o /out/hs_flood && \
    gcc -O2 -shared -fPIC -std=c11 -pthread /tmp/wrk_monotonic_gtod.c -o /out/wrk_monotonic_gtod.so && \
    rm -f /tmp/origin.c /tmp/hs_flood.c /tmp/wrk_monotonic_gtod.c

# Optional local goose-wing package layer (cached independently of goose-edge edits)
COPY --from=wing / /tmp/local_wing
RUN if [ -f /tmp/local_wing/wing.goose ]; then \
        mkdir -p "$GOOSE_HOME/pkg/github.com/Lemon4ksan/goose-wing/v0.8.0" && \
        cp -a /tmp/local_wing/. "$GOOSE_HOME/pkg/github.com/Lemon4ksan/goose-wing/v0.8.0/"; \
    fi

WORKDIR /src/goose-edge
COPY edge.goose edge.build goose-edge.build /src/goose-edge/
COPY cmd /src/goose-edge/cmd
COPY config /src/goose-edge/config
COPY router /src/goose-edge/router
COPY state /src/goose-edge/state
COPY control /src/goose-edge/control
COPY dataplane /src/goose-edge/dataplane
COPY acme_mgr /src/goose-edge/acme_mgr
COPY gateway /src/goose-edge/gateway
COPY shim /src/goose-edge/shim

RUN if [ -f "$GOOSE_HOME/pkg/github.com/Lemon4ksan/goose-wing/v0.8.0/wing.goose" ]; then \
        goose build --offline -O2 --cc gcc cmd/goose-edge/main.goose -o /out/goose-edge; \
    else \
        goose build -O2 --cc gcc cmd/goose-edge/main.goose -o /out/goose-edge; \
    fi

FROM ${BASE_IMAGE}
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    wrk \
    nghttp2-client \
    openssl \
    curl \
    python3 \
    zstd \
    strace \
    binutils \
    libc6-dbg \
    procps \
    util-linux \
    ca-certificates \
    libssl3 \
    iproute2 \
    linux-tools-common \
    && (apt-get install -y --no-install-recommends linux-tools-generic || true) \
    && rm -rf /var/lib/apt/lists/*

COPY --from=goose-builder /out/speedup_origin /bench/bin/speedup_origin
COPY --from=goose-builder /out/hs_flood /bench/bin/hs_flood
COPY --from=goose-builder /out/wrk_monotonic_gtod.so /bench/bin/wrk_monotonic_gtod.so
COPY --from=goose-builder /out/goose-edge /bench/bin/goose-edge
COPY --from=openssl35-builder /opt/openssl35 /opt/openssl35
COPY --from=openssl35-builder /out/hs_flood_pq /bench/bin/hs_flood_pq

# Generate self-signed ECDSA P-256 certs for dev.example.com, a.example.com, b.example.com,
# passthrough.example.com, and origin.internal
RUN mkdir -p /bench/certs /bench/out /tmp/nginx_body /tmp/nginx_proxy \
             /tmp/nginx_fastcgi /tmp/nginx_uwsgi /tmp/nginx_scgi && \
    for host in dev.example.com a.example.com b.example.com passthrough.example.com origin.internal; do \
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -keyout "/bench/certs/${host}.key" \
            -out "/bench/certs/${host}.crt" \
            -days 365 \
            -subj "/CN=${host}" \
            -addext "basicConstraints=CA:TRUE" \
            -addext "subjectAltName=DNS:${host},DNS:localhost,IP:127.0.0.1"; \
    done && \
    cp /bench/certs/origin.internal.crt /usr/local/share/ca-certificates/origin-internal.crt && \
    update-ca-certificates && \
    dd if=/dev/zero bs=1048576 count=1 of=/bench/1m.bin 2>/dev/null

COPY bench/speedup/probes.py /bench/probes.py
COPY bench/speedup/bench_speedup.py /bench/bench_speedup.py
COPY bench/vs-vendors/wrk_report.lua /bench/wrk_report.lua

WORKDIR /bench
ENTRYPOINT ["python3", "/bench/bench_speedup.py"]
