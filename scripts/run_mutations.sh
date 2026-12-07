#!/usr/bin/env bash
# Disable each safeguard in turn and confirm at least one test fails.
# Fuzz depth per mutation: QPQV_FUZZ_SEEDS (default 3) and QPQV_FUZZ_STEPS (default 1500).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build/mutations"
rm -rf "$BUILD" && mkdir -p "$BUILD"
cp "$ROOT"/harness/* "$ROOT"/test/* "$BUILD"/
python3 "$ROOT/tools/mutate.py" "$ROOT/contracts/QPQV.h" "$BUILD"
