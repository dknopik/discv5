#!/bin/bash -eu
# Build the targets for $FUZZING_ENGINE and $SANITIZER inside the image built
# from the Dockerfile beside this. One engine per build, into $OUT, as every
# OSS-Fuzz build.sh does: `ffuzz build projects/discv5 -engine <e>`.
#
# Copied from docs/onboarding/templates/rust/build.sh; adapted to the cargo
# workspace under harness/ with one staticlib crate per target.

cd "$SRC/harness"

TARGETS=(packet_kind_decode ip_subnet_parse)
LIBS=(libffuzz_packet_kind_decode.a libffuzz_ip_subnet_parse.a)

WORK=${WORK:-/work}
mkdir -p "$WORK"

# See harness/compat.c: keep the linked binaries at glibc <= 2.36 even though
# the service's base-builder image is Ubuntu 24.04 (glibc 2.39).
$CC -O1 -c "$SRC/harness/compat.c" -o "$WORK/compat.o"

# Ship one seed corpus per target in $OUT (the checklist and the fleets load
# <target>_seed_corpus.zip).
for TARGET in "${TARGETS[@]}"; do
  python3 - "$SRC/seeds/$TARGET" "$OUT/${TARGET}_seed_corpus.zip" <<'PY'
import os
import sys
import zipfile

src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
    for name in sorted(os.listdir(src)):
        path = os.path.join(src, name)
        if os.path.isfile(path):
            z.write(path, name)
PY
done

# The coverage cell (`ffuzz coverage`, checklist check 7): source-based llvm
# coverage, not sancov. The runner's coverage script runs $OUT/<target> over the
# corpus and then llvm-cov with -path-equivalence=/,$OUT, so every source file
# the report names must exist under $OUT at its build-time path: the harness
# workspace, the git dependencies cargo checked out under $CARGO_HOME (the
# project's own code), and the local checkout when -source mounted one at
# $FFUZZ_SOURCE. Only Rust is instrumented.
if [ "$SANITIZER" = coverage ]; then
  RUSTFLAGS="--cfg fuzzing -Cinstrument-coverage -Cdebug-assertions -Coverflow-checks -Cforce-frame-pointers"
  COVCFLAGS=$(echo "${CFLAGS:-}" | sed -E 's/-fprofile-instr-generate//g; s/-fcoverage-mapping//g')
  COVCXXFLAGS=$(echo "${CXXFLAGS:-}" | sed -E 's/-fprofile-instr-generate//g; s/-fcoverage-mapping//g')
  CFLAGS="$COVCFLAGS" CXXFLAGS="$COVCXXFLAGS" RUSTFLAGS="$RUSTFLAGS" \
    cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --target-dir "$WORK/target"
  for i in "${!TARGETS[@]}"; do
    TARGET=${TARGETS[$i]}
    LIB="$WORK/target/x86_64-unknown-linux-gnu/release/${LIBS[$i]}"
    [ -f "$LIB" ] || { echo "build.sh: cargo produced no $LIB" >&2; exit 1; }
    # shellcheck disable=SC2086
    $CXX $CXXFLAGS -fprofile-instr-generate -fcoverage-mapping -o "$OUT/$TARGET" \
      -Wl,-u,LLVMFuzzerTestOneInput -Wl,-u,getrandom "$WORK/compat.o" \
      -Wl,--start-group "$LIB" $LIB_FUZZING_ENGINE -Wl,--end-group \
      -static-libstdc++ -static-libgcc -lpthread -ldl -lm -lrt
  done
  mkdir -p "$OUT/src"
  cp -rL "$SRC/harness" "$OUT/src/harness"
  if [ -n "${FFUZZ_SOURCE:-}" ] && [ -d "$FFUZZ_SOURCE" ]; then
    mkdir -p "$OUT$(dirname "$FFUZZ_SOURCE")"
    cp -rL "$FFUZZ_SOURCE" "$OUT$FFUZZ_SOURCE"
  fi
  CARGO_HOME=${CARGO_HOME:-/rust}
  if [ -d "$CARGO_HOME/git/checkouts" ]; then
    mkdir -p "$OUT$CARGO_HOME/git"
    cp -rL "$CARGO_HOME/git/checkouts" "$OUT$CARGO_HOME/git/"
  fi
  exit 0
fi

# Each engine gets the instrumentation its own upstream recipe asks for.
RUSTFLAGS="--cfg fuzzing -Cdebug-assertions -Coverflow-checks -Cforce-frame-pointers"
RUSTFLAGS+=" -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-trace-compares"

case "$FUZZING_ENGINE" in
  libfuzzer)
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-level=4"
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-inline-8bit-counters"
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-pc-table"
    ;;
  centipede)
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-level=3"
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-trace-pc-guard"
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-pc-table"
    ;;
  afl)
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-level=3"
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-trace-pc-guard"
    ;;
  honggfuzz)
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-level=3"
    RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-trace-pc-guard"
    ;;
  *)
    echo "build.sh: no recipe for FUZZING_ENGINE=$FUZZING_ENGINE" >&2
    exit 1
    ;;
esac

if [ "$FUZZING_ENGINE" = centipede ] && [ "$SANITIZER" != none ]; then
  echo "build.sh: build Centipede with -sanitizer none (see docs/onboarding/matrix.md)" >&2
  exit 1
fi

TOOLCHAIN=+1.95.0
case "$SANITIZER" in
  address)
    TOOLCHAIN=+nightly-2026-10-01
    RUSTFLAGS+=" -Zsanitizer=address -Ccodegen-units=1"
    ;;
  none)
    ;;
  *)
    echo "build.sh: no recipe for SANITIZER=$SANITIZER" >&2
    exit 1
    ;;
esac

echo "==> rustc $TOOLCHAIN: $RUSTFLAGS"
# --target even though it is this host's triple: without it cargo applies
# RUSTFLAGS to build scripts too, which fail to link their sanitizer hooks.
RUSTFLAGS="$RUSTFLAGS" cargo "$TOOLCHAIN" build --release --target x86_64-unknown-linux-gnu \
  --target-dir "$WORK/target"

for i in "${!TARGETS[@]}"; do
  TARGET=${TARGETS[$i]}
  LIB="$WORK/target/x86_64-unknown-linux-gnu/release/${LIBS[$i]}"
  [ -f "$LIB" ] || { echo "build.sh: cargo produced no $LIB" >&2; exit 1; }

  echo "==> link $TARGET"
  # shellcheck disable=SC2086
  # -u first: honggfuzz's runtime ships a weak LLVMFuzzerTestOneInput in the
  # same object as its main; without it the reference is satisfied by the stub
  # and the staticlib's member is never pulled in (guard_nb:0).
  $CXX $CXXFLAGS -o "$OUT/$TARGET" -Wl,-u,LLVMFuzzerTestOneInput -Wl,-u,getrandom "$WORK/compat.o" \
    -Wl,--start-group "$LIB" $LIB_FUZZING_ENGINE -Wl,--end-group \
    -static-libstdc++ -static-libgcc -lpthread -ldl -lm -lrt
done

if [ "$FUZZING_ENGINE" = centipede ] && [ ! -x "$OUT/centipede" ]; then
  cp /src/fuzztest/bazel-bin/centipede "$OUT/centipede"
fi

if [ -n "${FFUZZ_MUTANT:-}" ]; then
  echo "==> mutant $FFUZZ_MUTANT: compiled; no smoke check"
  exit 0
fi

# Smoke check: every target must show coverage through this link.
for TARGET in "${TARGETS[@]}"; do
  SEED=$(find "$SRC/seeds/$TARGET" -type f | sort | head -n 1)
  [ -n "$SEED" ] || { echo "build.sh: no seed for $TARGET" >&2; exit 1; }

  case "$FUZZING_ENGINE" in
    afl)
      MAP=$(mktemp)
      MAP_SIZE=$(AFL_DUMP_MAP_SIZE=1 "$OUT/$TARGET" 2>/dev/null | head -n 1)
      MAP_SIZE=${MAP_SIZE:-65536}
      echo "==> $TARGET AFL_MAP_SIZE: $MAP_SIZE"
      AFL_MAP_SIZE=$MAP_SIZE AFL_QUIET=1 AFL_IGNORE_PROBLEMS=1 afl-showmap -o "$MAP" -- "$OUT/$TARGET" "$SEED" >/dev/null 2>&1 || true
      TUPLES=$(wc -l < "$MAP")
      echo "==> $TARGET afl-showmap: $TUPLES tuples"
      [ "$TUPLES" -gt 0 ] || { echo "build.sh: AFL++ read no coverage from $TARGET" >&2; exit 1; }
      ;;
    centipede)
      SMOKE=$(mktemp -d)
      mkdir -p "$SMOKE/corpus" "$SMOKE/wd"
      cp "$SEED" "$SMOKE/corpus/seed"
      "$OUT/centipede" --binary="$OUT/$TARGET" --workdir="$SMOKE/wd" --corpus_dir="$SMOKE/corpus" \
        --stop_after=10s > "$SMOKE/log" 2>&1 || true
      COV=$(sed -n 's/.*end-fuzz:.* cov: \([0-9]*\).*/\1/p' "$SMOKE/log")
      echo "==> $TARGET centipede: cov ${COV:-none}"
      [ -n "$COV" ] && [ "$COV" -gt 0 ] || { tail -20 "$SMOKE/log" >&2; exit 1; }
      ;;
    libfuzzer)
      DIR=$(mktemp -d) && cp "$SEED" "$DIR/"
      "$OUT/$TARGET" -runs=0 "$DIR" 2>&1 | grep -E 'INITED cov: [1-9]' \
        || { echo "build.sh: libFuzzer saw no coverage from $TARGET" >&2; exit 1; }
      ;;
  esac
done
