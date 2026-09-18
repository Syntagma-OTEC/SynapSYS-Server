#!/bin/bash
# Build and run the unit test suite.
#
# Defaults to the debug preset deliberately: Release defines NDEBUG, which
# compiles out every Q_ASSERT, and enables LTO, which slows the test build
# down for no benefit.
#
# Usage: ./runtest.sh [preset]      e.g. ./runtest.sh linux-release
set -euo pipefail
cd "$(dirname "$0")"

PRESET="${1:-linux-debug}"

cmake --build --preset "$PRESET"
ctest --preset "$PRESET"