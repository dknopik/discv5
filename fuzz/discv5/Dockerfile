# base-builder (the service keeps it ready) plus the Rust toolchains the
# harness and the ffuzz Rust overlay use. rustup lives under /rust so OSS-Fuzz's
# compile finds /rust/rustup, as in base-builder-rust. The image's glibc is
# older than or equal to the fuzzing guest's, and the harness links only libc
# dynamically (the C++ runtime is static, see build.sh).
FROM gcr.io/oss-fuzz-base/base-builder

ENV RUSTUP_HOME=/rust/rustup
ENV CARGO_HOME=/rust
ENV PATH=/rust/bin:$PATH

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh \
 && sh /tmp/rustup-init.sh -y --no-modify-path --default-toolchain 1.95.0 \
      --profile minimal --component rust-src \
 && rustup toolchain install nightly-2026-10-01 \
      --profile minimal --component rust-src \
 && rm /tmp/rustup-init.sh

COPY build.sh $SRC/
COPY harness $SRC/harness
COPY seeds $SRC/seeds

RUN cd $SRC/harness && cargo +1.95.0 fetch

# Not $SRC/harness: a source checkout given without a mount path is mounted at
# WORKDIR, which would hide the harness. build.sh does its own cd.
WORKDIR $SRC/discv5
