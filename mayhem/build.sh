#!/usr/bin/env bash
# Builds the sanitized FSST library + fuzz harnesses (and -standalone reproducers), and the
# normal-flags known-answer test used by mayhem/test.sh. Re-runnable, no network.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
mkdir -p mayhem/build

# -DNONOPT_FSST: skip the AVX512 path (needs -march=native hardware); the portable scalar path is fuzzed.
# fuzzer-no-link gives the library SanCov edge counters (appended even when SANITIZER_FLAGS is empty).
# -fno-sanitize=alignment: upstream's inline fsst_decompress (fsst.h) stores 8-byte symbols through a cast
# `(unsigned long long*) dst` into memcpy at arbitrary offsets (FSST_UNALIGNED_STORE), which UBSan's alignment
# check flags on EVERY decode; it is intentional and benign on the supported targets. All other
# UBSan checks and ASan stay on and halting.
FUZZ_CXXFLAGS="-std=c++17 -O1 -DNONOPT_FSST $SANITIZER_FLAGS -fno-sanitize=alignment $DEBUG_FLAGS -fsanitize=fuzzer-no-link"

# 1) sanitized project library
$CXX $FUZZ_CXXFLAGS -c libfsst.cpp -o mayhem/build/libfsst.o
$CXX $FUZZ_CXXFLAGS -c mayhem/lsan_off.cc -o mayhem/build/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o mayhem/build/standalone_main.o

# 2) harnesses: libFuzzer binary + standalone reproducer each
for h in fuzz_import fuzz_roundtrip; do
  $CXX $FUZZ_CXXFLAGS -I"$SRC" -c "mayhem/$h.cpp" -o "mayhem/build/$h.o"
  $CXX $SANITIZER_FLAGS -fno-sanitize=alignment $DEBUG_FLAGS $LIB_FUZZING_ENGINE "mayhem/build/$h.o" mayhem/build/libfsst.o mayhem/build/lsan_off.o -o "/mayhem/$h"
  $CXX $SANITIZER_FLAGS -fno-sanitize=alignment $DEBUG_FLAGS "mayhem/build/$h.o" mayhem/build/standalone_main.o mayhem/build/libfsst.o mayhem/build/lsan_off.o -o "/mayhem/$h-standalone"
done

# 3) known-answer test, project's NORMAL flags (no sanitizers, no -gdwarf-3)
g++ -std=c++17 -O2 -DNONOPT_FSST $COVERAGE_FLAGS -I"$SRC" mayhem/selftest.cpp libfsst.cpp -o /mayhem/fsst_selftest
