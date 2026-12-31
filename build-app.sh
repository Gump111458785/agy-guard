#!/bin/sh
# Builds a zero-terminal native macOS launcher bundle: "Agy Guard.app"
# Double-click it to start the local Web Console in the background and open it in your browser.
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
APP="$DIR/Agy Guard.app"

rm -rf "$APP"

if command -v osacompile >/dev/null 2>&1; then
  TMP_SCPT="$(mktemp /tmp/agy_guard_launcher.XXXXXX)"
  trap 'rm -f "$TMP_SCPT"' EXIT
  # Escape backslashes and double quotes for AppleScript string literal
  ESCAPED_DIR=$(printf '%s' "$DIR" | sed 's/\\/\\\\/g; s/"/\\"/g')
  {
    printf 'set appDir to "%s"\n' "$ESCAPED_DIR"
    printf 'set stateDir to (system attribute "HOME") & "/.gemini/config/agy-guard/state"\n'
    printf 'do shell script "mkdir -p " & quoted form of stateDir & " && nohup " & quoted form of (appDir & "/agy-guard") & " ui --open >>" & quoted form of (stateDir & "/ui.log") & " 2>&1 </dev/null &"\n'
  } > "$TMP_SCPT"
  osacompile -o "$APP" "$TMP_SCPT"
  rm -f "$TMP_SCPT"
  trap - EXIT

  # Set bundle metadata cleanly (LSUIElement hides the transient Dock icon)
  if [ -x /usr/libexec/PlistBuddy ] && [ -f "$APP/Contents/Info.plist" ]; then
    /usr/libexec/PlistBuddy -c "Set :CFBundleName Agy Guard" "$APP/Contents/Info.plist" 2>/dev/null || /usr/libexec/PlistBuddy -c "Add :CFBundleName string Agy Guard" "$APP/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Add :CFBundleDisplayName string Agy Guard" "$APP/Contents/Info.plist" 2>/dev/null || /usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName Agy Guard" "$APP/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Add :CFBundleIdentifier string local.agyguard.console" "$APP/Contents/Info.plist" 2>/dev/null || /usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier local.agyguard.console" "$APP/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Add :LSUIElement bool true" "$APP/Contents/Info.plist" 2>/dev/null || /usr/libexec/PlistBuddy -c "Set :LSUIElement bool true" "$APP/Contents/Info.plist"
  fi
else
  MACOS="$APP/Contents/MacOS"
  RES="$APP/Contents/Resources"
  mkdir -p "$MACOS" "$RES"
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
nohup "$DIR/agy-guard" ui --open >>"\$STATE_DIR/ui.log" 2>&1 </dev/null &
exit 0
LAUNCHER
  chmod +x "$MACOS/AgyGuardLauncher"
fi

if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep -s - "$APP" >/dev/null 2>&1 || true
fi

touch "$APP"
echo "Built: $APP"
