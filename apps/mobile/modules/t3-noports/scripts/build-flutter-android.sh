#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE_DIR="${SCRIPT_DIR}/../flutter_engine"

cd "${ENGINE_DIR}"
flutter pub get
# Build all three Android ABIs shipped by preview and release app variants
# (armeabi-v7a, arm64-v8a, x86_64).
flutter build aar --no-profile --target-platform android-arm,android-arm64,android-x64
echo "Built Flutter NoPorts Android AAR repository at ${ENGINE_DIR}/build/host/outputs/repo"
