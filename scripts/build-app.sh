#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

APP_DIR="$ROOT_DIR/dist/RiskControl.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"
MODULE_CACHE="/tmp/swift-module-cache"

mkdir -p "$MACOS_DIR" "$RESOURCES_DIR" "$MODULE_CACHE"

echo "[1/6] Generating AppIcon.icns..."
swift -module-cache-path "$MODULE_CACHE" "$ROOT_DIR/scripts/gen-icon.swift" "$RESOURCES_DIR/AppIcon.icns"
/usr/bin/sips -g format -g pixelWidth -g pixelHeight "$RESOURCES_DIR/AppIcon.icns"

echo "[2/6] Preparing riskcontrol-core engine & bundled SMAppService LaunchAgent..."
if [[ "${SKIP_GO_BUILD:-0}" != "1" ]]; then
    GOCACHE=/tmp/riskctl-gocache go build -o "$ROOT_DIR/bin/riskctl" ./cmd/riskctl
fi
if [[ ! -x "$ROOT_DIR/bin/riskctl" ]]; then
    echo "error: bin/riskctl not found or not executable" >&2
    exit 1
fi

rm -rf "$CONTENTS_DIR/Helpers" "$MACOS_DIR/riskcontrol-core" "$MACOS_DIR/riskctl"
cp "$ROOT_DIR/bin/riskctl" "$MACOS_DIR/riskcontrol-core"
chmod +x "$MACOS_DIR/riskcontrol-core"
ln -sf "riskcontrol-core" "$MACOS_DIR/riskctl"

LAUNCH_AGENTS_DIR="$CONTENTS_DIR/Library/LaunchAgents"
mkdir -p "$LAUNCH_AGENTS_DIR"
cat > "$LAUNCH_AGENTS_DIR/com.riskcontrol.sentinel.plist" << 'AGENT_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.riskcontrol.sentinel</string>
    <key>BundleProgram</key>
    <string>Contents/MacOS/riskcontrol-core</string>
    <key>ProgramArguments</key>
    <array>
        <string>Contents/MacOS/riskcontrol-core</string>
        <string>sentinel</string>
        <string>run</string>
        <string>--interval</string>
        <string>5s</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
AGENT_PLIST

echo "[3/6] Compiling RiskControl macOS app..."
SWIFT_SOURCES=("$ROOT_DIR"/macos/Sources/*.swift)
if [[ -d "/Applications/Xcode.app/Contents/Developer" ]]; then
    export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
fi
xcrun --sdk macosx swiftc -O \
    -disable-sandbox \
    -module-cache-path "$MODULE_CACHE" \
    -target arm64-apple-macosx14.0 \
    -framework SwiftUI \
    -framework AppKit \
    -framework UserNotifications \
    -o "$MACOS_DIR/RiskControl" \
    "${SWIFT_SOURCES[@]}"
chmod +x "$MACOS_DIR/RiskControl"

echo "[4/6] Writing Info.plist and PkgInfo..."
cat > "$CONTENTS_DIR/Info.plist" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>RiskControl</string>
    <key>CFBundleExecutable</key>
    <string>RiskControl</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.riskcontrol.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleLocalizations</key>
    <array>
        <string>en</string>
        <string>zh-Hans</string>
    </array>
    <key>CFBundleName</key>
    <string>RiskControl</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.security</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLName</key>
            <string>com.riskcontrol.app.url</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>riskcontrol</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
PLIST

printf 'APPL????' > "$CONTENTS_DIR/PkgInfo"
BUILD_VERSION="$(date +%Y%m%d%H%M%S)"
/usr/bin/plutil -replace CFBundleVersion -string "$BUILD_VERSION" "$CONTENTS_DIR/Info.plist"
/usr/bin/plutil -lint "$CONTENTS_DIR/Info.plist"
/usr/bin/plutil -lint "$LAUNCH_AGENTS_DIR/com.riskcontrol.sentinel.plist"

echo "[5/6] Signing RiskControl.app..."
codesign --force --deep --sign - "$APP_DIR"

echo "[6/6] Verifying bundle signature..."
codesign --verify --deep --strict "$APP_DIR"
touch "$CONTENTS_DIR" "$APP_DIR"
echo "Built and verified: $APP_DIR"
