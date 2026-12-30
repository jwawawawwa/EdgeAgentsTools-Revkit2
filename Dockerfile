# syntax=docker/dockerfile:1
# Multi-stage static musl build for EdgeAgentsTools (ultra-minimal scratch OCI image)
FROM rust:1.86-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --locked --release --target x86_64-unknown-linux-musl --bin edgetools-revkit2-rs \
 && strip target/x86_64-unknown-linux-musl/release/edgetools-revkit2-rs

# Ultra-minimal zero-trust scratch image running strictly as non-root 65532:65532
FROM scratch
COPY --from=builder --chmod=0555 /src/target/x86_64-unknown-linux-musl/release/edgetools-revkit2-rs /usr/local/bin/edgetools-revkit2-rs
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/edgetools-revkit2-rs"]
