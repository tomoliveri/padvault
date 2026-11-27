#!/usr/bin/env bash
# Builds build/PadVault.app from the SwiftPM executable.
#   scripts/build-app.sh                 ad-hoc signed (local use)
#   SIGN_IDENTITY="Developer ID Application: …" scripts/build-app.sh   distribution signing
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG="${CONFIG:-release}"
APP="build/PadVault.app"
IDENTITY="${SIGN_IDENTITY:--}"

swift build -c "$CONFIG" --product PadVault
BIN="$(swift build -c "$CONFIG" --show-bin-path)/PadVault"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/PadVault"
cp Resources/Info.plist "$APP/Contents/Info.plist"

codesign --force --options runtime --timestamp=none \
  --entitlements Resources/PadVault.entitlements \
  --sign "$IDENTITY" "$APP"
codesign --verify --strict --verbose=1 "$APP"
echo "Built $APP (signed with: $IDENTITY)"
