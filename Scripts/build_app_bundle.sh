#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/4] Building Android ARM64 GuestNative C++20 modules..."
"$ROOT_DIR/GuestNative/build_guest_native.sh"

echo "[2/4] Building SwiftPM release targets..."
swift build -c release

BIN_DIR="$(swift build -c release --show-bin-path)"
APP_BUNDLE="$ROOT_DIR/build/MadDroidEmu.app"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources/GuestNative/arm64-v8a"

echo "[3/4] Assembling MadDroidEmu.app bundle..."
cp "$BIN_DIR/MadDroidApp" "$APP_BUNDLE/Contents/MacOS/MadDroidEmu"
cp "$BIN_DIR/maddroid-cli" "$APP_BUNDLE/Contents/MacOS/maddroid-cli"
cp -R "$ROOT_DIR/GuestNative/build/arm64-v8a/"* "$APP_BUNDLE/Contents/Resources/GuestNative/arm64-v8a/"

for bundle in "$BIN_DIR"/*.bundle; do
  if [[ -d "$bundle" ]]; then
    cp -R "$bundle" "$APP_BUNDLE/Contents/Resources/"
  fi
done

cat > "$APP_BUNDLE/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>vi</string>
    <key>CFBundleDisplayName</key>
    <string>MadDroidEmu</string>
    <key>CFBundleExecutable</key>
    <string>MadDroidEmu</string>
    <key>CFBundleIdentifier</key>
    <string>com.madcodelab.maddroidemu</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>MadDroidEmu</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>15.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

echo "[4/4] Signing MadDroidEmu.app with com.apple.security.hypervisor entitlement..."
codesign --force --deep --entitlements "$ROOT_DIR/Config/Entitlements/MadDroidEmu.entitlements" --sign - "$APP_BUNDLE"
codesign -d --entitlements :- "$APP_BUNDLE"

echo "DONE: Built $APP_BUNDLE"
