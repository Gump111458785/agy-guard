#!/bin/sh
# Builds a self-contained native macOS desktop app: "Agy Guard.app"
# Uses Swift + AppKit + WKWebView (own window, Dock icon, menu bar status item, embedded Python engine).
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
APP="$DIR/Agy Guard.app"
MACOS="$APP/Contents/MacOS"
RES="$APP/Contents/Resources"
RUNTIME="$RES/runtime"

# Pick a working macOS SDK (avoid MacOSX27.0.sdk mismatch on older ld)
SDK=""
for cand in \
  /Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk \
  /Library/Developer/CommandLineTools/SDKs/MacOSX15.4.sdk \
  "$(xcrun --show-sdk-path 2>/dev/null || true)" \
  /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk; do
  if [ -n "$cand" ] && [ -d "$cand" ]; then
    SDK="$cand"
    break
  fi
done

if [ -z "$SDK" ] || ! command -v swiftc >/dev/null 2>&1; then
  echo "ERROR: swiftc or compatible macOS SDK not found." >&2
  exit 1
fi

rm -rf "$APP"
mkdir -p "$MACOS" "$RES" "$RUNTIME"

# 1. Embed Python runtime so Agy Guard.app is completely self-contained
cp -R "$DIR/agy_guard" "$RUNTIME/agy_guard"
cp -R "$DIR/policy" "$RUNTIME/policy"
find "$RUNTIME" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
find "$RUNTIME" -name '*.pyc' -delete 2>/dev/null || true
cp "$DIR/hook.sh" "$RUNTIME/hook.sh"
cp "$DIR/agy-guard" "$RUNTIME/agy-guard"
chmod +x "$RUNTIME/hook.sh" "$RUNTIME/agy-guard"

# 2. Generate crisp AppIcon.icns via CoreGraphics/AppKit
TMP_ICON_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agy_guard_icon.XXXXXX")"
trap 'rm -rf "$TMP_ICON_DIR"' EXIT
swiftc -sdk "$SDK" "$DIR/macos_app/make_icon.swift" -o "$TMP_ICON_DIR/make_icon"
"$TMP_ICON_DIR/make_icon" "$TMP_ICON_DIR/icon_1024.png"

ICONSET="$TMP_ICON_DIR/AppIcon.iconset"
mkdir -p "$ICONSET"
for sz in 16 32 128 256 512; do
  sips -z "$sz" "$sz" "$TMP_ICON_DIR/icon_1024.png" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  dbl=$((sz * 2))
  sips -z "$dbl" "$dbl" "$TMP_ICON_DIR/icon_1024.png" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$RES/AppIcon.icns"

# 3. Compile native Swift AppKit + WKWebView app binary
swiftc -O -sdk "$SDK" \
  -framework Cocoa \
  -framework WebKit \
  "$DIR/macos_app/AgyGuardApp.swift" \
  -o "$MACOS/AgyGuard"

chmod +x "$MACOS/AgyGuard"

# 4. Write PkgInfo + Info.plist
printf 'APPL????' > "$APP/Contents/PkgInfo"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Agy Guard</string>
  <key>CFBundleDisplayName</key>
  <string>Agy Guard</string>
  <key>CFBundleIdentifier</key>
  <string>local.agyguard.app</string>
  <key>CFBundleVersion</key>
  <string>1.1.0</string>
  <key>CFBundleShortVersionString</key>
  <string>1.1.0</string>
  <key>CFBundleExecutable</key>
  <string>AgyGuard</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>LSUIElement</key>
  <false/>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key>
    <true/>
  </dict>
</dict>
</plist>
PLIST

if command -v codesign >/dev/null 2>&1; then
  # Ad-hoc signature with the hardened runtime: no code injection into the approval window.
  codesign --force --deep --options runtime -s - "$APP" >/dev/null 2>&1 || codesign --force --deep -s - "$APP" >/dev/null 2>&1 || true
fi

touch "$APP"
echo "Built native self-contained app: $APP (SDK: $SDK)"
