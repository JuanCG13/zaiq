#!/usr/bin/env bash
set -euo pipefail

# Build Universal 2 ZaiQ.app + ZaiQ-<TAG>-universal.app.tar.gz + ZaiQ-<TAG>-universal.dmg on macOS.
# Usage: build_macos_app.sh <TAG> <ARM64_ZAIQ_BIN> <X86_64_ZAIQ_BIN> <OUT_DIR>
TAG="${1:?missing TAG (e.g. v1.12.0)}"
ARM_BIN="${2:?missing arm64 zaiq binary}"
X64_BIN="${3:?missing x86_64 zaiq binary}"
OUT_DIR="${4:?missing output dir}"
VER="${TAG#v}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zaiq-macos-pkg.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

APP_DIR="$WORK_DIR/ZaiQ.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources" "$OUT_DIR"

# 1. Compile Universal 2 native WKWebView shell (~55 KB, zero external dependencies)
clang -O2 -fobjc-arc -Wall -Wextra -Werror \
  -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 \
  -framework Cocoa -framework WebKit \
  "$SCRIPT_DIR/zaiq_window_macos.m" -o "$APP_DIR/Contents/MacOS/ZaiQ"
strip -x "$APP_DIR/Contents/MacOS/ZaiQ"

# 2. Bundle Universal 2 zaiq C11 engine binary as zaiq-engine (distinct from ZaiQ on case-insensitive APFS!)
lipo -create -output "$APP_DIR/Contents/MacOS/zaiq-engine" "$ARM_BIN" "$X64_BIN"
chmod 755 "$APP_DIR/Contents/MacOS/ZaiQ" "$APP_DIR/Contents/MacOS/zaiq-engine"

# 3. Generate AppIcon.icns from Memory Ribbon Fold 1024px PNG
ICONSET="$WORK_DIR/AppIcon.iconset"
mkdir -p "$ICONSET"
SRC_PNG="$ROOT_DIR/assets/zaiq-icon-1024.png"
for sz in 16 32 128 256 512; do
  sips -z "$sz" "$sz" "$SRC_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  sips -z "$sz2" "$sz2" "$SRC_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/AppIcon.icns"

# 4. Stamp Info.plist with SemVer version
sed "s/__VERSION__/${VER}/g" "$SCRIPT_DIR/Info.plist" > "$APP_DIR/Contents/Info.plist"

# 5. Ad-hoc sign inner binary first, then outer bundle (avoiding deprecated codesign --deep)
SIGN_ID="${MACOS_SIGN_IDENTITY:--}"
codesign --force --sign "$SIGN_ID" "$APP_DIR/Contents/MacOS/zaiq-engine"
codesign --force --sign "$SIGN_ID" "$APP_DIR"

# 6. Produce tarball without BSD AppleDouble (._*) or xattrs (so install.sh strict tar gate passes) and drag-and-drop DMG
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -czf "$OUT_DIR/ZaiQ-${TAG}-universal.app.tar.gz" -C "$WORK_DIR" ZaiQ.app

DMG_STAGE="$WORK_DIR/dmg"
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/ZaiQ.app"
ln -s /Applications "$DMG_STAGE/Applications"
hdiutil create -volname "ZaiQ ${TAG}" -srcfolder "$DMG_STAGE" -ov -format UDZO \
  "$OUT_DIR/ZaiQ-${TAG}-universal.dmg" >/dev/null

ls -lh "$OUT_DIR/ZaiQ-${TAG}-universal.app.tar.gz" "$OUT_DIR/ZaiQ-${TAG}-universal.dmg"
