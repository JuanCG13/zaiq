#!/usr/bin/env sh
set -eu

REPO="${ZAIQ_REPO:-https://github.com/JuanCG13/zaiq.git}"
TARBALL_BASE="${ZAIQ_TARBALL_BASE:-https://github.com/JuanCG13/zaiq/archive/refs/heads}"
REF="${ZAIQ_REF:-main}"
PREFIX="${PREFIX:-$HOME/.local}"
BINDIR="$PREFIX/bin"
INSTALL_BROWSER="${ZAIQ_INSTALL_BROWSER:-1}"
for arg in "$@"; do
  case "$arg" in
    --no-browser) INSTALL_BROWSER="0" ;;
    --with-browser) INSTALL_BROWSER="1" ;;
  esac
done

log()  { printf 'zaiq-install: %s\n' "$*"; }
fail() { printf 'zaiq-install: error: %s\n' "$*" >&2; exit 1; }

OS="$(uname -s 2>/dev/null || echo unknown)"
case "$OS" in
  Linux|Darwin) ;;
  MINGW*|MSYS*|CYGWIN*)
    fail "Native Windows shells are not supported. Install inside WSL2 (run 'wsl --install' in PowerShell, then re-run this installer inside Ubuntu/WSL2)."
    ;;
  *)
    log "warning: untested OS '$OS' — attempting POSIX C11 build"
    ;;
esac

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
    fail "Missing C compiler or make. Install Xcode Command Line Tools first: xcode-select --install"
  else
    fail "Missing C compiler or make. Install build tools first (e.g. 'sudo apt install -y build-essential' or 'sudo dnf install -y gcc make')."
  fi
fi

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/zaiq-install.XXXXXX")"
cleanup() { [ -n "${TMPDIR:-}" ] && rm -rf "$TMPDIR"; TMPDIR=""; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

SRC_DIR="$TMPDIR/src"
if command -v git >/dev/null 2>&1; then
  log "cloning $REPO ($REF)..."
  git clone --depth 1 --branch "$REF" "$REPO" "$SRC_DIR" >/dev/null 2>&1 \
    || fail "git clone failed for $REPO ($REF)"
elif command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
  log "downloading source tarball ($REF)..."
  mkdir -p "$SRC_DIR"
  curl -fsSL --proto '=https' "$TARBALL_BASE/$REF.tar.gz" | tar -xz --strip-components=1 -C "$SRC_DIR" \
    || fail "failed downloading or extracting $TARBALL_BASE/$REF.tar.gz"
else
  fail "Need either 'git' or 'curl' + 'tar' to download ZaiQ source."
fi

log "building ZaiQ with $CC_BIN..."
if [ -n "${OPT:-}" ]; then
  make -C "$SRC_DIR" CC="$CC_BIN" OPT="$OPT" >/dev/null
else
  make -C "$SRC_DIR" CC="$CC_BIN" >/dev/null
fi

log "installing to $BINDIR/zaiq..."
make -C "$SRC_DIR" install PREFIX="$PREFIX" >/dev/null

VER="$("$BINDIR/zaiq" --version)"
log "installed $VER -> $BINDIR/zaiq"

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
printf '  zaiq search "ISO C11"                   # zero-key native federated C11 search\n'
printf '  zaiq browser status                     # verify Lightpanda / Chrome CDP micro-browser\n'
printf '  zaiq auth set openai                    # or zaiq auth openai-device / OPENROUTER_API_KEY\n'
printf '  zaiq\n'
