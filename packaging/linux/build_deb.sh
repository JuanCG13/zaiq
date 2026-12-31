#!/usr/bin/env bash
set -euo pipefail

# Build a lightweight Debian/Ubuntu .deb package (~620 KB) with zaiq (static musl),
# zaiq-window (dlopen WebKitGTK shell), Memory Ribbon Fold SVG icon, and XDG .desktop entry.
# Usage: build_deb.sh <TAG> <DEB_ARCH:amd64|arm64> <ZAIQ_BIN> <ZAIQ_WINDOW_BIN> <OUT_DIR>
TAG="${1:?missing TAG (e.g. v1.12.0)}"
DEB_ARCH="${2:?missing DEB_ARCH (amd64 or arm64)}"
ZAIQ_BIN="${3:?missing zaiq binary}"
WIN_BIN="${4:?missing zaiq-window binary}"
OUT_DIR="${5:?missing output dir}"
VER="${TAG#v}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zaiq-deb.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

PKG="$WORK_DIR/pkg"
mkdir -p \
  "$PKG/DEBIAN" \
  "$PKG/usr/bin" \
  "$PKG/usr/share/applications" \
  "$PKG/usr/share/icons/hicolor/scalable/apps" \
  "$PKG/usr/share/doc/zaiq" \
  "$OUT_DIR"

install -m 755 "$ZAIQ_BIN" "$PKG/usr/bin/zaiq"
install -m 755 "$WIN_BIN" "$PKG/usr/bin/zaiq-window"
install -m 644 "$ROOT_DIR/assets/zaiq-icon.svg" "$PKG/usr/share/icons/hicolor/scalable/apps/zaiq.svg"
install -m 644 "$ROOT_DIR/LICENSE" "$PKG/usr/share/doc/zaiq/copyright"

cat > "$PKG/usr/share/applications/zaiq.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=ZaiQ
GenericName=AI Agent Workbench
Comment=Zero-dependency native C11 AI agent harness
Exec=/usr/bin/zaiq app
Icon=zaiq
Terminal=false
Categories=Development;IDE;Utility;
Keywords=ai;agent;code;terminal;zaiq;
StartupNotify=true
StartupWMClass=zaiq-desktop
EOF
chmod 644 "$PKG/usr/share/applications/zaiq.desktop"

INST_KB="$(du -sk "$PKG/usr" | awk '{print $1}')"
cat > "$PKG/DEBIAN/control" <<EOF
Package: zaiq
Version: ${VER}
Section: devel
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INST_KB}
Recommends: libwebkit2gtk-4.1-0 | libwebkit2gtk-4.0-37 | chromium | google-chrome-stable
Maintainer: JuanCG13 <https://github.com/JuanCG13/zaiq>
Homepage: https://github.com/JuanCG13/zaiq
Description: Native C11 AI agent harness and Obsidian Precision desktop workbench
 Zero-dependency native C11 agent runtime with 128K hard context cap,
 deterministic <=5K working memory, sub-microsecond mmap inverted trigram
 memory vault, native CodeGraph, zero-idle crons, and a ~35 KB GTK3/WebKitGTK
 desktop shell.
EOF

cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -f /usr/share/icons/hicolor || true
fi
exit 0
EOF

cat > "$PKG/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -f /usr/share/icons/hicolor || true
fi
exit 0
EOF
chmod 755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/postrm"

OUT_DEB="$OUT_DIR/zaiq_${VER}_${DEB_ARCH}.deb"
dpkg-deb --build --root-owner-group "$PKG" "$OUT_DEB" >/dev/null
ls -lh "$OUT_DEB"
