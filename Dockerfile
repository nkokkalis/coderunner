# Both binaries land in the same directory in the final image so
# coderunner-server's default_runner_bin() sibling-path lookup (see
# main.rs) finds coderunner-runner with zero configuration.
FROM rust:1.100-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN cargo build --release --workspace

# distroless/cc (not debian:bookworm-slim): both binaries only ever
# link against libc/libgcc_s/libm/libstdc++ (verified via `ldd` against
# the actual built binaries -- coderunner-runner needs libstdc++ for
# mlua's vendored C++ Luau build, coderunner-server doesn't), which is
# exactly what the "cc" distroless variant ships and nothing more. This
# is a real, measured security improvement, not just style: scanning
# the previous debian:bookworm-slim-based image with Trivy turned up a
# CRITICAL in zlib1g (Debian will_not_fix, coderunner never touches its
# zip-writing code path so low real risk) plus several CRITICAL/HIGH
# CVEs in perl-base/util-linux -- packages installed as part of the base
# OS image, never invoked by anything coderunner does. distroless/cc has
# no shell, no package manager, no perl, no util-linux, so essentially
# that entire CVE surface simply isn't present in the image at all,
# rather than being suppressed after the fact. It also already bundles
# /etc/ssl/certs/ca-certificates.crt, so the separate `apt-get install
# ca-certificates` step is gone too.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /build/target/release/coderunner-server /usr/local/bin/coderunner-server
COPY --from=builder /build/target/release/coderunner-runner /usr/local/bin/coderunner-runner
# No migrations/ copy needed: sqlx::migrate!() is a compile-time macro —
# the SQL is already embedded in the coderunner-server binary above.
WORKDIR /usr/local/bin
# Numeric, not a named user: distroless ships no /etc/passwd to resolve
# a name against, but the kernel doesn't need one to run as an arbitrary
# UID/GID. Matches the runAsUser/runAsGroup already set at the pod level
# in deploy/k8s and the Helm chart, which is what actually governs this
# under Kubernetes regardless of the image's own default (distroless's
# own baked-in default is UID 65532, the ":nonroot" tag's namesake).
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/coderunner-server"]
