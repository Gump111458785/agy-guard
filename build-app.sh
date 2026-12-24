#!/bin/sh
# Builds a zero-terminal macOS launcher bundle: "Agy Guard.app"
# Double-click it to start the local Web Console in the background and open it in your browser.
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
APP="$DIR/Agy Guard.app"
MACOS="$APP/Contents/MacOS"
RES="$APP/Contents/Resources"

rm -rf "$APP"
mkdir -p "$MACOS" "$RES"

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
  <string>local.agyguard.console</string>
  <key>CFBundleVersion</key>
  <string>1.0.0</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0</string>
  <key>CFBundleExecutable</key>
  <string>AgyGuardLauncher</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
PLIST

cat > "$MACOS/AgyGuardLauncher" <<LAUNCHER
#!/bin/sh
STATE_DIR="\$HOME/.gemini/config/agy-guard/state"
mkdir -p "\$STATE_DIR"
LOG="\$STATE_DIR/ui.log"
APP_DIR="$DIR"

# Start console silently in background (if already running, agy-guard ui --open simply opens the browser tab)
nohup "\$APP_DIR/agy-guard" ui --open >>"\$LOG" 2>&1 </dev/null &
exit 0
LAUNCHER

chmod +x "$MACOS/AgyGuardLauncher"
echo "Built: $APP"
