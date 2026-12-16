#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SDK_ROOT="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
OUT_APK="$1"

BUILD_TOOLS_VER="$(ls -1 "$SDK_ROOT/build-tools" | sort -V | tail -n 1)"
if [[ -z "$BUILD_TOOLS_VER" ]]; then
  echo "FATAL: No Android SDK build-tools found under $SDK_ROOT/build-tools" >&2
  exit 1
fi

BT_DIR="$SDK_ROOT/build-tools/$BUILD_TOOLS_VER"
AAPT2="$BT_DIR/aapt2"
ZIPALIGN="$BT_DIR/zipalign"
APKSIGNER="$BT_DIR/apksigner"

ANDROID_JAR="$(ls -1 "$SDK_ROOT/platforms/"*/android.jar | sort -V | tail -n 1)"
if [[ -z "$ANDROID_JAR" || ! -f "$ANDROID_JAR" ]]; then
  echo "FATAL: No android.jar found under $SDK_ROOT/platforms" >&2
  exit 1
fi

for req in "$AAPT2" "$ZIPALIGN" "$APKSIGNER"; do
  if [[ ! -x "$req" ]]; then
    echo "FATAL: Missing build-tool executable at $req" >&2
    exit 1
  fi
done

KEYTOOL_BIN="$(command -v keytool || true)"
if [[ -z "$KEYTOOL_BIN" ]]; then
  for candidate in /opt/homebrew/opt/openjdk*/bin/keytool /usr/bin/keytool; do
    if [[ -x "$candidate" ]]; then
      KEYTOOL_BIN="$candidate"
      break
    fi
  done
fi
if [[ -z "$KEYTOOL_BIN" ]]; then
  echo "FATAL: keytool not found on host to sign Wi-Fi RRO overlay APK" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

KEYSTORE="$SCRIPT_DIR/../build/wifi_overlay_2022.keystore"
mkdir -p "$(dirname "$KEYSTORE")"
if [[ ! -f "$KEYSTORE" ]]; then
  "$KEYTOOL_BIN" -genkeypair -v \
    -keystore "$KEYSTORE" \
    -storepass wifiovl2024 \
    -keypass wifiovl2024 \
    -alias wifi_overlay \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -startdate "2022/08/10 09:21:14" \
    -dname "CN=Android, OU=Android, O=Android, L=Mountain View, ST=California, C=US" \
    >/dev/null 2>&1
fi

echo "[GuestNative] Compiling static RRO WifiResOverlay (aapt2 + zipalign + apksigner)..."
"$AAPT2" compile --dir "$SCRIPT_DIR/res" -o "$WORK_DIR/res.zip"
"$AAPT2" link \
  -I "$ANDROID_JAR" \
  --manifest "$SCRIPT_DIR/AndroidManifest.xml" \
  --min-sdk-version 31 \
  --target-sdk-version 34 \
  -0 arsc \
  -o "$WORK_DIR/unsigned.apk" \
  "$WORK_DIR/res.zip"

"$ZIPALIGN" -p -f 4 "$WORK_DIR/unsigned.apk" "$WORK_DIR/aligned.apk"
"$APKSIGNER" sign \
  --ks "$KEYSTORE" \
  --ks-pass pass:wifiovl2024 \
  --key-pass pass:wifiovl2024 \
  --ks-key-alias wifi_overlay \
  --v1-signing-enabled true \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$OUT_APK" \
  "$WORK_DIR/aligned.apk"

"$APKSIGNER" verify "$OUT_APK"
