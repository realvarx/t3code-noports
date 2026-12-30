#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE_DIR="${SCRIPT_DIR}/../flutter_engine"
VENDOR_DIR="${SCRIPT_DIR}/../ios/Vendor"

cd "${ENGINE_DIR}"
flutter pub get
rm -rf "${VENDOR_DIR}"
CODESIGN_ARGS=(--no-codesign)
if [[ -n "${T3_NOPORTS_IOS_CODESIGN_IDENTITY:-}" ]]; then
  CODESIGN_ARGS=(--codesign --codesign-identity="${T3_NOPORTS_IOS_CODESIGN_IDENTITY}")
fi
flutter build ios-framework --no-profile "${CODESIGN_ARGS[@]}" --output="${VENDOR_DIR}"
echo "Built Flutter NoPorts iOS XCFrameworks at ${VENDOR_DIR}"
