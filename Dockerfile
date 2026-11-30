# Stage 1: Build
FROM rust:1-slim AS builder
WORKDIR /app
# Install build deps for bundled SQLite
RUN apt-get update && apt-get install -y --no-install-recommends \
    musl-tools gcc make pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN rm -rf .cargo && cargo build --release -p meduwire-relay

# Stage 2: Minimal runtime
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/meduwire-relay /usr/local/bin/meduwire-relay
EXPOSE 9001
ENV MEDUWIRE_BIND_ADDR="0.0.0.0:9001"
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/9001' || exit 1
ENTRYPOINT ["/usr/local/bin/meduwire-relay"]
