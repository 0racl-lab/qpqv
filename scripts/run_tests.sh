#!/usr/bin/env bash
# Build and run all QPQV unit + fuzz tests with the Linux mock harness.
# Fuzz depth: QPQV_FUZZ_SEEDS (default 20) and QPQV_FUZZ_STEPS (default 4000).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build/tests"
rm -rf "$BUILD" && mkdir -p "$BUILD/contracts"
cp "$ROOT"/harness/* "$ROOT"/test/* "$BUILD"/
cp "$ROOT/contracts/QPQV.h" "$BUILD/contracts/"
cd "$BUILD"
g++ -std=c++20 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-missing-field-initializers -Wno-psabi \
    -I. all_tests.cpp -o qpqv_tests
./qpqv_tests
