# --- Stage 1: Build Environment ---
FROM rust:1.100-trixie AS builder

# Keep the nightly date in step with rsmontraff/build.rs
ARG NIGHTLY=nightly-2026-12-28
ARG BPF_LINKER=0.13.0

# The eBPF programs need a nightly compiler with rust-src, and bpf-linker
RUN set -eux; \
    apt-get update; apt-get install -y --no-install-recommends zstd; \
    arch="$(uname -m)"; \
    case "$arch" in \
        x86_64)  sum=0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410 ;; \
        aarch64) sum=248e25f5c6a7242b054bd8f705470abb7a5a79b2b7c07df347c5d7049b783452 ;; \
        *) echo "unsupported architecture: $arch"; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/linker.tar.zst "https://github.com/aya-rs/bpf-linker/releases/download/v${BPF_LINKER}/bpf-linker-${arch}-unknown-linux-musl.tar.zst"; \
    echo "$sum  /tmp/linker.tar.zst" | sha256sum -c -; \
    tar --zstd -xf /tmp/linker.tar.zst -C /usr/local/cargo/bin bpf-linker; \
    rustup toolchain install "$NIGHTLY" --profile minimal --component rust-src; \
    rustup target add "${arch}-unknown-linux-musl"

WORKDIR /src
COPY . .

# Dependencies are pinned by Cargo.lock
RUN target="$(uname -m)-unknown-linux-musl"; \
    cargo build --release --locked --target "$target" && \
    cp "target/$target/release/rsmontraff" /rsmontraff

# --- Stage 2: Ultra-lite Runtime Environment ---
FROM scratch

COPY --from=builder /rsmontraff /rsmontraff

ENTRYPOINT ["/rsmontraff"]
