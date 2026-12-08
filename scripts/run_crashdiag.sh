#!/usr/bin/env bash
# Build and run the crash-diagnosis suite with the Linux mock (each variant passes here;
# the crash was only ever seen under MSVC in the official harness).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build/crashdiag"
rm -rf "$BUILD" && mkdir -p "$BUILD/contracts"
cp "$ROOT"/harness/* "$ROOT"/test/* "$BUILD"/
cp "$ROOT/contracts/QPQV.h" "$BUILD/contracts/"
cd "$BUILD"
g++ -std=c++20 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-missing-field-initializers -Wno-psabi -Wno-unused-function \
    -I. contract_qpqv_crashdiag.cpp -o qpqv_crashdiag
./qpqv_crashdiag
