# syntax=docker/dockerfile:1.7

FROM rust:1.98-slim-bookworm AS builder
WORKDIR /src

# Build strictly headless binary (no gpui-kit / X11 / Wayland / Vulkan desktop deps).
# Omit rust-toolchain.toml so rustup doesn't auto-install unused clippy/rustfmt components.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p qdx --no-default-features && \
    cp /src/target/release/qdx /usr/local/bin/qdx && \
    ls -lh /usr/local/bin/qdx

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /usr/local/bin/qdx /usr/local/bin/qdx

ENV QDX_CONFIG_DIR=/tmp/qdx
EXPOSE 28431

HEALTHCHECK --interval=10s --timeout=3s --start-period=3s --retries=3 \
    CMD ["/usr/local/bin/qdx", "serve", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/qdx"]
CMD ["serve"]
