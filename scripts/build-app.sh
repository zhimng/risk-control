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

echo "[2/6] Preparing riskcontrol-core helper bundle..."
if [[ "${SKIP_GO_BUILD:-0}" != "1" ]]; then
    GOCACHE=/tmp/riskctl-gocache go build -o "$ROOT_DIR/bin/riskctl" ./cmd/riskctl
fi
if [[ ! -x "$ROOT_DIR/bin/riskctl" ]]; then
    echo "error: bin/riskctl not found or not executable" >&2
    exit 1
fi

HELPER_APP_DIR="$CONTENTS_DIR/Helpers/RiskControlCore.app"
HELPER_CONTENTS_DIR="$HELPER_APP_DIR/Contents"
HELPER_MACOS_DIR="$HELPER_CONTENTS_DIR/MacOS"
HELPER_RESOURCES_DIR="$HELPER_CONTENTS_DIR/Resources"
mkdir -p "$HELPER_MACOS_DIR" "$HELPER_RESOURCES_DIR"

cp "$ROOT_DIR/bin/riskctl" "$HELPER_MACOS_DIR/riskcontrol-core"
chmod +x "$HELPER_MACOS_DIR/riskcontrol-core"
cp "$RESOURCES_DIR/AppIcon.icns" "$HELPER_RESOURCES_DIR/AppIcon.icns"

cat > "$HELPER_CONTENTS_DIR/Info.plist" << 'HELPER_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>riskcontrol-core</string>
    <key>CFBundleExecutable</key>
    <string>riskcontrol-core</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.riskcontrol.core</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>riskcontrol-core</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSBackgroundOnly</key>
    <true/>
    <key>LSUIElement</key>
    <true/>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
</dict>
</plist>
HELPER_PLIST
printf 'APPL????' > "$HELPER_CONTENTS_DIR/PkgInfo"

rm -f "$MACOS_DIR/riskcontrol-core" "$MACOS_DIR/riskctl"
ln -sf "../Helpers/RiskControlCore.app/Contents/MacOS/riskcontrol-core" "$MACOS_DIR/riskcontrol-core"
ln -sf "../Helpers/RiskControlCore.app/Contents/MacOS/riskcontrol-core" "$MACOS_DIR/riskctl"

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
</dict>
</plist>
PLIST

printf 'APPL????' > "$CONTENTS_DIR/PkgInfo"
BUILD_VERSION="$(date +%Y%m%d%H%M%S)"
/usr/bin/plutil -replace CFBundleVersion -string "$BUILD_VERSION" "$CONTENTS_DIR/Info.plist"
/usr/bin/plutil -replace CFBundleVersion -string "$BUILD_VERSION" "$HELPER_CONTENTS_DIR/Info.plist"
/usr/bin/plutil -lint "$CONTENTS_DIR/Info.plist"
/usr/bin/plutil -lint "$HELPER_CONTENTS_DIR/Info.plist"

echo "[5/6] Signing RiskControl.app..."
codesign --force --sign - "$HELPER_APP_DIR"
codesign --force --deep --sign - "$APP_DIR"

echo "[6/6] Verifying bundle signature..."
codesign --verify --deep --strict "$HELPER_APP_DIR"
codesign --verify --deep --strict "$APP_DIR"
touch "$HELPER_CONTENTS_DIR" "$HELPER_APP_DIR" "$CONTENTS_DIR" "$APP_DIR"
echo "Built and verified: $APP_DIR"
