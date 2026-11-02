#!/bin/sh
# Build and run the unit test suite.
#
# Defaults to the debug preset deliberately: Release defines NDEBUG, which
# compiles out every Q_ASSERT, and enables LTO, which slows the test build
# down for no benefit.
#
# The release presets build no tests (SYNAPSYS_BUILD_TESTS=OFF).
#
# Usage: ./runtest.sh [preset]      e.g. ./runtest.sh linux-clang-debug
set -eu
cd "$(dirname "$0")"

PRESET="${1:-linux-debug}"

cmake --build --preset "$PRESET"
ctest --preset "$PRESET"