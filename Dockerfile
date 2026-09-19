# Both binaries land in the same directory in the final image so
# coderunner-server's default_runner_bin() sibling-path lookup (see
# main.rs) finds coderunner-runner with zero configuration.
FROM rust:1.90-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN cargo build --release --workspace

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 coderunner && useradd -u 10001 -g coderunner -M -s /usr/sbin/nologin coderunner
COPY --from=builder /build/target/release/coderunner-server /usr/local/bin/coderunner-server
COPY --from=builder /build/target/release/coderunner-runner /usr/local/bin/coderunner-runner
# No migrations/ copy needed: sqlx::migrate!() is a compile-time macro —
# the SQL is already embedded in the coderunner-server binary above.
WORKDIR /usr/local/bin
USER coderunner:coderunner
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/coderunner-server"]
