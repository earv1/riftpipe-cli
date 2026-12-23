#!/bin/sh
# Portable POSIX installer for the standalone riftpipe CLI.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/earv1/riftpipe-cli/main/install.sh | sh
#
# Environment overrides:
#   RIFTPIPE_INSTALL_DIR       Install destination (default: "$HOME/.local/bin")
#   RIFTPIPE_VERSION           Release tag to install (default: "latest", e.g. "v0.2.1")
#   RIFTPIPE_RELEASE_BASE_URL  Override release download base URL (for mirrors/tests)
set -eu

REPO="earv1/riftpipe-cli"
INSTALL_DIR="${RIFTPIPE_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${RIFTPIPE_VERSION:-latest}"

say() {
  printf '%s\n' "$*"
}

die() {
  printf 'riftpipe install: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

detect_target() {
  _os="$(uname -s)"
  _arch="$(uname -m)"
  case "$_os" in
    Darwin)
      case "$_arch" in
        arm64|aarch64) printf '%s\n' "aarch64-apple-darwin" ;;
        x86_64|amd64) printf '%s\n' "x86_64-apple-darwin" ;;
        *) die "unsupported macOS architecture: $_arch" ;;
      esac
      ;;
    Linux)
      case "$_arch" in
        x86_64|amd64) printf '%s\n' "x86_64-unknown-linux-musl" ;;
        aarch64|arm64) printf '%s\n' "aarch64-unknown-linux-musl" ;;
        *) die "unsupported Linux architecture: $_arch" ;;
      esac
      ;;
    *)
      die "unsupported OS: $_os (supported: macOS, Linux)"
      ;;
  esac
}

download() {
  _url="$1"
  _dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$_url" -o "$_dest" 2>/dev/null \
      || {
        case "$_url" in
          http://*|file://*)
            curl -fsSL "$_url" -o "$_dest"
            ;;
          *)
            curl -fsSL --proto '=https' --tlsv1.2 "$_url" -o "$_dest"
            ;;
        esac
      }
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$_dest" "$_url"
  else
    die "neither curl nor wget found"
  fi
}

sha256_file() {
  _file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$_file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$_file" | awk '{print $1}'
  else
    die "neither sha256sum nor shasum found; cannot verify checksum"
  fi
}

need_cmd tar
need_cmd awk
need_cmd mktemp
need_cmd uname

TARGET="$(detect_target)"
ARCHIVE="riftpipe-${TARGET}.tar.gz"

if [ -n "${RIFTPIPE_RELEASE_BASE_URL:-}" ]; then
  BASE_URL="${RIFTPIPE_RELEASE_BASE_URL%/}"
elif [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *) TAG="v$VERSION" ;;
  esac
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMPDIR_WORK="$(mktemp -d)"
cleanup() {
  rm -rf "$TMPDIR_WORK"
}
trap cleanup EXIT HUP INT TERM

ARCHIVE_PATH="${TMPDIR_WORK}/${ARCHIVE}"
SUMS_PATH="${TMPDIR_WORK}/SHA256SUMS.txt"

say "Downloading ${ARCHIVE}..."
download "${BASE_URL}/${ARCHIVE}" "$ARCHIVE_PATH" \
  || die "failed to download ${BASE_URL}/${ARCHIVE}"
download "${BASE_URL}/SHA256SUMS.txt" "$SUMS_PATH" \
  || die "failed to download ${BASE_URL}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '
  {
    name = $2
    sub(/^\*/, "", name)
    sub(/^\.\//, "", name)
    if (name == f) {
      print tolower($1)
      exit
    }
  }
' "$SUMS_PATH")"

[ -n "$EXPECTED_SHA" ] || die "checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt"
case "$EXPECTED_SHA" in
  *[!0-9a-f]*) die "invalid SHA-256 entry in SHA256SUMS.txt for ${ARCHIVE}" ;;
esac
if [ "${#EXPECTED_SHA}" -ne 64 ]; then
  die "unexpected SHA-256 length in SHA256SUMS.txt for ${ARCHIVE}"
fi

ACTUAL_SHA="$(sha256_file "$ARCHIVE_PATH" | tr '[:upper:]' '[:lower:]')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  die "SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
fi
say "Verified SHA-256 (${EXPECTED_SHA})"

EXTRACT_DIR="${TMPDIR_WORK}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

SRC_BIN="${EXTRACT_DIR}/riftpipe-${TARGET}/riftpipe"
[ -f "$SRC_BIN" ] || die "expected binary not found in archive: riftpipe-${TARGET}/riftpipe"

mkdir -p "$INSTALL_DIR"
STAGE_BIN="${INSTALL_DIR}/.riftpipe.install.$$"
cp "$SRC_BIN" "$STAGE_BIN"
chmod 755 "$STAGE_BIN"
mv -f "$STAGE_BIN" "${INSTALL_DIR}/riftpipe"

INSTALLED_VERSION="$("${INSTALL_DIR}/riftpipe" --version 2>/dev/null || printf 'riftpipe')"
say "Installed ${INSTALLED_VERSION} to ${INSTALL_DIR}/riftpipe"

case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    say ""
    say "Note: ${INSTALL_DIR} is not on your PATH. Add it with:"
    say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
