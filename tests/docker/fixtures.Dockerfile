# Toolchains for building the all-strip test fixtures (ELF, PE and Mach-O) on Linux.
# Build:  docker build -t all-strip-fixtures -f tests/docker/fixtures.Dockerfile tests/docker
FROM golang:1.23-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        g++ \
        gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 gcc-mingw-w64-i686 binutils-mingw-w64-x86-64 \
        gcc-i686-linux-gnu gcc-powerpc64-linux-gnu gcc-aarch64-linux-gnu \
        libc6-dev-i386-cross libc6-dev-ppc64-cross libc6-dev-arm64-cross \
        llvm osslsigncode openssl xz-utils ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG ZIG_VERSION=0.13.0
RUN curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-linux-x86_64-${ZIG_VERSION}.tar.xz" \
        | tar -xJ -C /opt \
    && ln -s "/opt/zig-linux-x86_64-${ZIG_VERSION}/zig" /usr/local/bin/zig

ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.83.0 \
        --target x86_64-pc-windows-gnu \
    && chmod -R a+rX /opt/rustup /opt/cargo

# The fixtures are built by a user called alice so that they contain realistic home-directory
# paths (/home/alice/..., /Users/alice/...) for the scrubbing passes to find.
RUN useradd -m alice && mkdir -p /Users && ln -s /home/alice /Users/alice

# Android and musl fixtures: the NDK's clang links against bionic, musl-gcc against musl.
ARG NDK_VERSION=r27c
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools unzip \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/ndk.zip "https://dl.google.com/android/repository/android-ndk-${NDK_VERSION}-linux.zip" \
    && unzip -q /tmp/ndk.zip -d /opt && rm /tmp/ndk.zip \
    && ln -s "/opt/android-ndk-${NDK_VERSION}" /opt/android-ndk

# Rust for macOS, linked by zig (build.sh, section rust).
RUN rustup target add x86_64-apple-darwin aarch64-apple-darwin && chmod -R a+rX /opt/rustup

# RISC-V (build.sh, section riscv), and clang with lld (section lld). Added last so the layers
# above stay cached.
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc-riscv64-linux-gnu libc6-dev-riscv64-cross clang lld \
    && rm -rf /var/lib/apt/lists/*
