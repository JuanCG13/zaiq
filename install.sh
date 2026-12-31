#!/usr/bin/env sh
set -eu

REPO="${ZAIQ_REPO:-https://github.com/JuanCG13/zaiq.git}"
TARBALL_BASE="${ZAIQ_TARBALL_BASE:-https://github.com/JuanCG13/zaiq/archive/refs/heads}"
TAG_TARBALL_BASE="${ZAIQ_TAG_TARBALL_BASE:-https://github.com/JuanCG13/zaiq/archive/refs/tags}"
RELEASE_BASE="${ZAIQ_RELEASE_BASE:-https://github.com/JuanCG13/zaiq/releases}"
REF="${ZAIQ_REF:-main}"
REQ_VERSION="${ZAIQ_VERSION:-}"
FROM_SOURCE="${ZAIQ_FROM_SOURCE:-0}"
PREFIX="${PREFIX:-$HOME/.local}"
BINDIR="$PREFIX/bin"
INSTALL_BROWSER="${ZAIQ_INSTALL_BROWSER:-1}"
INSTALL_DESKTOP="${ZAIQ_INSTALL_DESKTOP:-1}"

log()  { printf 'zaiq-install: %s\n' "$*"; }
fail() { printf 'zaiq-install: error: %s\n' "$*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --no-browser)   INSTALL_BROWSER="0" ;;
    --with-browser) INSTALL_BROWSER="1" ;;
    --no-desktop)   INSTALL_DESKTOP="0" ;;
    --with-desktop) INSTALL_DESKTOP="1" ;;
    --from-source)  FROM_SOURCE="1" ;;
    --version)
      shift
      [ "$#" -gt 0 ] && [ -n "$1" ] || fail "--version requires a non-empty SemVer value (e.g. v1.9.0)"
      REQ_VERSION="$1"
      ;;
    --version=*)
      REQ_VERSION="${1#--version=}"
      [ -n "$REQ_VERSION" ] || fail "--version requires a non-empty SemVer value (e.g. v1.9.0)"
      ;;
    *)
      fail "unknown argument '$1' (supported: --version <vX.Y.Z>, --from-source, --no-browser, --with-browser, --no-desktop, --with-desktop)"
      ;;
  esac
  shift
done

OS="$(uname -s 2>/dev/null || echo unknown)"
OS_TAG=""
case "$OS" in
  Linux)  OS_TAG="linux" ;;
  Darwin) OS_TAG="darwin" ;;
  MINGW*|MSYS*|CYGWIN*)
    fail "Native Windows shells are not supported. Install inside WSL2 (run 'wsl --install' in PowerShell, then re-run this installer inside Ubuntu/WSL2)."
    ;;
  *)
    log "warning: untested OS '$OS' — attempting POSIX C11 source build"
    ;;
esac

RAW_ARCH="$(uname -m 2>/dev/null || echo unknown)"
ARCH_TAG=""
case "$RAW_ARCH" in
  x86_64|amd64)  ARCH_TAG="x86_64" ;;
  aarch64|arm64) ARCH_TAG="arm64" ;;
esac

if [ -n "$REQ_VERSION" ]; then
  case "$REQ_VERSION" in
    v*) ;;
    *) REQ_VERSION="v$REQ_VERSION" ;;
  esac
  if ! printf '%s\n' "$REQ_VERSION" | LC_ALL=C awk '
    NR > 1 { bad = 1; exit }
    index($0, "\r") || index($0, "..") { bad = 1; exit }
    $0 !~ /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/ { bad = 1; exit }
    END { exit (bad || NR != 1) ? 1 : 0 }
  '; then
    fail "invalid --version '$REQ_VERSION' (expected SemVer like v1.9.0)"
  fi
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    LC_ALL=C sha256sum < "$1" | LC_ALL=C awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    LC_ALL=C shasum -a 256 < "$1" | LC_ALL=C awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    LC_ALL=C openssl dgst -sha256 < "$1" | LC_ALL=C awk '{print tolower($NF)}'
  else
    return 1
  fi
}

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zaiq-install.XXXXXX")"
STAGE_BIN=""
cleanup() {
  [ -n "${STAGE_BIN:-}" ] && rm -f "$STAGE_BIN"
  STAGE_BIN=""
  [ -n "${WORK_DIR:-}" ] && rm -rf "$WORK_DIR"
  WORK_DIR=""
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

INSTALLED_PREBUILT="0"

if [ "$FROM_SOURCE" != "1" ] && [ "$REF" = "main" ] && [ -n "$OS_TAG" ] && [ -n "$ARCH_TAG" ] \
   && command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
  if [ -n "$REQ_VERSION" ]; then
    DL_BASE="$RELEASE_BASE/download/$REQ_VERSION"
  else
    DL_BASE="$RELEASE_BASE/latest/download"
  fi
  SUMS_FILE="$WORK_DIR/SHA256SUMS.txt"
  log "checking prebuilt release binary (${OS_TAG}-${ARCH_TAG})..."
  if curl -fsSL --proto '=https' --max-time 30 "$DL_BASE/SHA256SUMS.txt" -o "$SUMS_FILE" 2>/dev/null; then
    MATCH_LINE="$(tr -d '\r' < "$SUMS_FILE" | LC_ALL=C awk -v req="$REQ_VERSION" -v os="$OS_TAG" -v arch="$ARCH_TAG" '
      NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ {
        f = $2
        if (index(f, "/") || index(f, "..")) next
        suffix = "-" os "-" arch ".tar.gz"
        if (req != "") {
          if (f == "zaiq-" req suffix) { print tolower($1) " " f; exit }
        } else if (f ~ /^zaiq-v[0-9A-Za-z._+-]+\.tar\.gz$/ && length(f) > length(suffix) && substr(f, length(f) - length(suffix) + 1) == suffix) {
          print tolower($1) " " f; exit
        }
      }')"
    if [ -n "$MATCH_LINE" ]; then
      EXPECTED_SHA="$(printf '%s\n' "$MATCH_LINE" | LC_ALL=C awk '{print $1}')"
      ASSET_NAME="$(printf '%s\n' "$MATCH_LINE" | LC_ALL=C awk '{print $2}')"
      ARCHIVE_PATH="$WORK_DIR/$ASSET_NAME"
      log "downloading $ASSET_NAME..."
      if curl -fsSL --proto '=https' --max-time 120 "$DL_BASE/$ASSET_NAME" -o "$ARCHIVE_PATH"; then
        ACTUAL_SHA="$(sha256_file "$ARCHIVE_PATH" || true)"
        if [ -z "$ACTUAL_SHA" ]; then
          log "warning: no sha256 verifier found; falling back to source build"
        elif [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
          fail "SHA-256 mismatch for $ASSET_NAME (expected $EXPECTED_SHA, got $ACTUAL_SHA)"
        else
          rm -rf "$WORK_DIR/prebuilt"
          mkdir -p "$WORK_DIR/prebuilt"
          if tar -xzf "$ARCHIVE_PATH" -C "$WORK_DIR/prebuilt" zaiq 2>/dev/null \
             && [ -f "$WORK_DIR/prebuilt/zaiq" ] && [ ! -L "$WORK_DIR/prebuilt/zaiq" ]; then
            chmod 0755 "$WORK_DIR/prebuilt/zaiq"
            if "$WORK_DIR/prebuilt/zaiq" --version >/dev/null 2>&1; then
              mkdir -p "$BINDIR"
              STAGE_BIN="$(mktemp "$BINDIR/.zaiq.tmp.XXXXXX")"
              cp "$WORK_DIR/prebuilt/zaiq" "$STAGE_BIN"
              chmod 0755 "$STAGE_BIN"
              mv -f "$STAGE_BIN" "$BINDIR/zaiq"
              STAGE_BIN=""
              # Install optional native Linux GTK3/WebKitGTK window helper if present in archive
              if [ "$OS_TAG" = "linux" ] && [ "$INSTALL_DESKTOP" = "1" ]; then
                if tar -xzf "$ARCHIVE_PATH" -C "$WORK_DIR/prebuilt" zaiq-window 2>/dev/null \
                   && [ -f "$WORK_DIR/prebuilt/zaiq-window" ] && [ ! -L "$WORK_DIR/prebuilt/zaiq-window" ]; then
                  STAGE_BIN="$(mktemp "$BINDIR/.zaiq-window.tmp.XXXXXX")"
                  cp "$WORK_DIR/prebuilt/zaiq-window" "$STAGE_BIN"
                  chmod 0755 "$STAGE_BIN"
                  mv -f "$STAGE_BIN" "$BINDIR/zaiq-window"
                  STAGE_BIN=""
                fi
              fi
              INSTALLED_PREBUILT="1"
              log "verified SHA-256 and installed prebuilt binary (${OS_TAG}-${ARCH_TAG})"
            else
              log "note: prebuilt binary could not run on this host; falling back to source build"
            fi
          else
            log "note: archive layout unexpected; falling back to source build"
          fi
        fi
      else
        log "note: failed to download $ASSET_NAME; falling back to source build"
      fi
    else
      log "note: no prebuilt asset for ${OS_TAG}-${ARCH_TAG} in release; falling back to source build"
    fi
  else
    log "note: prebuilt release checksums unavailable; falling back to source build"
  fi
fi

if [ "$INSTALLED_PREBUILT" != "1" ]; then
  CC_BIN="${CC:-}"
  if [ -z "$CC_BIN" ]; then
    if command -v cc >/dev/null 2>&1; then
      CC_BIN="cc"
    elif command -v clang >/dev/null 2>&1; then
      CC_BIN="clang"
    elif command -v gcc >/dev/null 2>&1; then
      CC_BIN="gcc"
    fi
  fi

  if [ -z "$CC_BIN" ] || ! command -v make >/dev/null 2>&1; then
    if [ "$OS" = "Darwin" ]; then
      fail "Missing C compiler or make for source fallback. Install Xcode Command Line Tools first: xcode-select --install"
    else
      fail "Missing C compiler or make for source fallback. Install build tools first (e.g. 'sudo apt install -y build-essential' or 'sudo dnf install -y gcc make')."
    fi
  fi

  SRC_DIR="$WORK_DIR/src"
  SRC_REF="$REF"
  [ -n "$REQ_VERSION" ] && SRC_REF="$REQ_VERSION"
  if command -v git >/dev/null 2>&1; then
    log "cloning $REPO ($SRC_REF)..."
    git clone --depth 1 --branch "$SRC_REF" -- "$REPO" "$SRC_DIR" >/dev/null 2>&1 \
      || fail "git clone failed for $REPO ($SRC_REF)"
  elif command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
    if [ -n "$REQ_VERSION" ]; then
      SRC_URL="$TAG_TARBALL_BASE/$REQ_VERSION.tar.gz"
    else
      SRC_URL="$TARBALL_BASE/$REF.tar.gz"
    fi
    log "downloading source tarball ($SRC_REF)..."
    mkdir -p "$SRC_DIR"
    curl -fsSL --proto '=https' "$SRC_URL" | tar -xz --strip-components=1 -C "$SRC_DIR" \
      || fail "failed downloading or extracting $SRC_URL"
  else
    fail "Need either 'git' or 'curl' + 'tar' to download ZaiQ source."
  fi

  log "building ZaiQ with $CC_BIN..."
  if [ -n "${OPT:-}" ]; then
    make -C "$SRC_DIR" CC="$CC_BIN" OPT="$OPT" >/dev/null
  else
    make -C "$SRC_DIR" CC="$CC_BIN" >/dev/null
  fi
  if [ "$OS_TAG" = "linux" ] && [ "$INSTALL_DESKTOP" = "1" ]; then
    make -C "$SRC_DIR" WIN_CC="$CC_BIN" desktop-window >/dev/null 2>&1 || true
  fi

  log "installing to $BINDIR/zaiq..."
  make -C "$SRC_DIR" install PREFIX="$PREFIX" >/dev/null
fi

VER="$("$BINDIR/zaiq" --version)"
log "installed $VER -> $BINDIR/zaiq"

if [ "$INSTALL_DESKTOP" = "1" ]; then
  if [ "$OS_TAG" = "linux" ]; then
    if "$BINDIR/zaiq" app --install-desktop >/dev/null 2>&1; then
      log "desktop launcher & Memory Ribbon Fold icon installed (use --no-desktop to skip)"
    fi
  elif [ "$OS_TAG" = "darwin" ] && [ -f "${SUMS_FILE:-}" ] && [ -n "${DL_BASE:-}" ]; then
    APP_MATCH="$(tr -d '\r' < "$SUMS_FILE" | LC_ALL=C awk -v req="$REQ_VERSION" '
      NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ {
        f = $2
        if (index(f, "/") || index(f, "..")) next
        if (req != "") {
          if (f == "ZaiQ-" req "-universal.app.tar.gz") { print tolower($1) " " f; exit }
        } else if (f ~ /^ZaiQ-v[0-9A-Za-z._+-]+-universal\.app\.tar\.gz$/) {
          print tolower($1) " " f; exit
        }
      }')"
    if [ -n "$APP_MATCH" ]; then
      APP_SHA="$(printf '%s\n' "$APP_MATCH" | LC_ALL=C awk '{print $1}')"
      APP_ASSET="$(printf '%s\n' "$APP_MATCH" | LC_ALL=C awk '{print $2}')"
      APP_ARC="$WORK_DIR/$APP_ASSET"
      log "downloading macOS desktop bundle $APP_ASSET..."
      if curl -fsSL --proto '=https' --max-time 120 "$DL_BASE/$APP_ASSET" -o "$APP_ARC"; then
        APP_ACTUAL="$(sha256_file "$APP_ARC" || true)"
        if [ -n "$APP_ACTUAL" ] && [ "$APP_ACTUAL" != "$APP_SHA" ]; then
          fail "SHA-256 mismatch for $APP_ASSET (expected $APP_SHA, got $APP_ACTUAL)"
        elif [ -n "$APP_ACTUAL" ]; then
          # Verify archive entries strictly live inside ZaiQ.app/ with no traversal, empty archives, or symlinks/hardlinks
          if tar -tzf "$APP_ARC" | LC_ALL=C awk '
            { n++ }
            /^\// || /\.\./ || $0 !~ /^ZaiQ\.app(\/|$)/ { bad = 1; exit }
            END { exit (bad || n == 0) ? 1 : 0 }
          ' && tar -tvzf "$APP_ARC" | LC_ALL=C awk '
            { n++ }
            $0 !~ /^[-d]/ { bad = 1; exit }
            END { exit (bad || n == 0) ? 1 : 0 }
          '; then
            APP_DEST="/Applications"
            if [ ! -w "$APP_DEST" ]; then
              APP_DEST="$HOME/Applications"
              mkdir -p "$APP_DEST"
            fi
            rm -rf "$WORK_DIR/macapp"
            mkdir -p "$WORK_DIR/macapp"
            if tar -xzf "$APP_ARC" -C "$WORK_DIR/macapp" && [ -d "$WORK_DIR/macapp/ZaiQ.app" ] && [ ! -L "$WORK_DIR/macapp/ZaiQ.app" ]; then
              rm -rf "$APP_DEST/ZaiQ.app"
              mv "$WORK_DIR/macapp/ZaiQ.app" "$APP_DEST/ZaiQ.app"
              log "installed native macOS app -> $APP_DEST/ZaiQ.app (verified SHA-256, zero quarantine)"
            else
              log "warning: failed extracting $APP_ASSET into $APP_DEST/ZaiQ.app (CLI install succeeded)"
            fi
          else
            log "warning: skipped $APP_ASSET (failed archive structure/symlink safety check)"
          fi
        fi
      fi
    fi
  fi
fi

if [ "$INSTALL_BROWSER" = "1" ]; then
  if [ -x "$BINDIR/lightpanda" ] || command -v lightpanda >/dev/null 2>&1; then
    log "Lightpanda micro-browser already installed"
  else
    log "installing plug-and-play Lightpanda micro-browser (use --no-browser to skip)..."
    if "$BINDIR/zaiq" browser install --dest "$BINDIR"; then
      log "micro-browser ready (Lightpanda)"
    else
      log "note: Lightpanda download skipped/unavailable; ZaiQ will auto-use system Chrome/Chromium if installed"
    fi
  fi
fi

case ":$PATH:" in
  *":$BINDIR:"*) ;;
  *)
    RC_FILE="~/.bashrc"
    [ "$OS" = "Darwin" ] && RC_FILE="~/.zshrc"
    printf '\nAdd %s to your PATH:\n' "$BINDIR"
    printf '  echo '\''export PATH="%s:$PATH"'\'' >> %s && source %s\n' "$BINDIR" "$RC_FILE" "$RC_FILE"
    ;;
esac

printf '\nQuick start:\n'
printf '  zaiq app                                # launch modern pastel-blue dark Desktop App\n'
printf '  zaiq search "ISO C11"                   # zero-key native federated C11 search\n'
printf '  zaiq migrate all --dry-run              # preview migration from Engram/Claude/Codex/Antigravity\n'
printf '  zaiq auth set openai                    # or zaiq auth openai-device / OPENROUTER_API_KEY\n'
printf '  zaiq\n'
