#!/usr/bin/env bash
# Hermetic tests for install.sh and deploy/render-homebrew-formula.sh.
# Runs on both macOS and Linux with no network access.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

detect_target() {
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64|Darwin-aarch64) echo "aarch64-apple-darwin" ;;
    Darwin-x86_64|Darwin-amd64) echo "x86_64-apple-darwin" ;;
    Linux-x86_64|Linux-amd64) echo "x86_64-unknown-linux-musl" ;;
    Linux-aarch64|Linux-arm64) echo "aarch64-unknown-linux-musl" ;;
    *) echo "unsupported host: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

TARGET="$(detect_target)"
ARCHIVE="riftpipe-${TARGET}.tar.gz"
DIST="$WORK/dist"
mkdir -p "$DIST/riftpipe-${TARGET}"

cat >"$DIST/riftpipe-${TARGET}/riftpipe" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
  echo "riftpipe 0.2.1-test"
  exit 0
fi
echo "ok:$*"
EOF
chmod 755 "$DIST/riftpipe-${TARGET}/riftpipe"

tar -C "$DIST" -czf "$DIST/$ARCHIVE" "riftpipe-${TARGET}"
SHA="$(sha256_file "$DIST/$ARCHIVE")"

# Write a full 4-target SHA256SUMS.txt (real hash for host target, valid dummy hashes for others).
DUMMY_A="1111111111111111111111111111111111111111111111111111111111111111"
DUMMY_B="2222222222222222222222222222222222222222222222222222222222222222"
DUMMY_C="3333333333333333333333333333333333333333333333333333333333333333"
DUMMY_D="4444444444444444444444444444444444444444444444444444444444444444"
cat >"$DIST/SHA256SUMS.txt" <<EOF
${DUMMY_A}  riftpipe-aarch64-apple-darwin.tar.gz
${DUMMY_B}  riftpipe-aarch64-unknown-linux-musl.tar.gz
${DUMMY_C}  riftpipe-x86_64-apple-darwin.tar.gz
${DUMMY_D}  riftpipe-x86_64-unknown-linux-musl.tar.gz
EOF
# Replace the host target's line with the real SHA-256.
awk -v f="$ARCHIVE" -v s="$SHA" '$2 == f { $1 = s } { print $1 "  " $2 }' "$DIST/SHA256SUMS.txt" >"$DIST/SHA256SUMS.tmp"
mv "$DIST/SHA256SUMS.tmp" "$DIST/SHA256SUMS.txt"

INSTALL_DIR="$WORK/bin"

echo "[1/5] install.sh happy path via file:// base URL"
out="$(RIFTPIPE_RELEASE_BASE_URL="file://$DIST" RIFTPIPE_INSTALL_DIR="$INSTALL_DIR" sh "$ROOT/install.sh")"
grep -qF "Verified SHA-256 ($SHA)" <<<"$out"
grep -qF "riftpipe 0.2.1-test" <<<"$out"
test -x "$INSTALL_DIR/riftpipe"
test "$("$INSTALL_DIR/riftpipe" --version)" = "riftpipe 0.2.1-test"

echo "[2/5] install.sh idempotent reinstall over existing binary"
RIFTPIPE_RELEASE_BASE_URL="file://$DIST" RIFTPIPE_INSTALL_DIR="$INSTALL_DIR" sh "$ROOT/install.sh" >/dev/null
test "$("$INSTALL_DIR/riftpipe" --version)" = "riftpipe 0.2.1-test"

echo "[3/5] install.sh rejects SHA-256 mismatch"
BAD_DIST="$WORK/bad-dist"
mkdir -p "$BAD_DIST"
cp "$DIST/$ARCHIVE" "$BAD_DIST/$ARCHIVE"
sed "s/$SHA/0000000000000000000000000000000000000000000000000000000000000000/" "$DIST/SHA256SUMS.txt" >"$BAD_DIST/SHA256SUMS.txt"
BAD_BIN="$WORK/bad-bin"
if err="$(RIFTPIPE_RELEASE_BASE_URL="file://$BAD_DIST" RIFTPIPE_INSTALL_DIR="$BAD_BIN" sh "$ROOT/install.sh" 2>&1)"; then
  echo "expected checksum failure, but succeeded" >&2
  exit 1
fi
grep -qF "SHA-256 mismatch" <<<"$err"
test ! -e "$BAD_BIN/riftpipe"

echo "[4/5] install.sh rejects missing entry in SHA256SUMS.txt"
MISS_DIST="$WORK/miss-dist"
mkdir -p "$MISS_DIST"
cp "$DIST/$ARCHIVE" "$MISS_DIST/$ARCHIVE"
grep -vF "$ARCHIVE" "$DIST/SHA256SUMS.txt" >"$MISS_DIST/SHA256SUMS.txt"
if err="$(RIFTPIPE_RELEASE_BASE_URL="file://$MISS_DIST" RIFTPIPE_INSTALL_DIR="$BAD_BIN" sh "$ROOT/install.sh" 2>&1)"; then
  echo "expected missing checksum failure, but succeeded" >&2
  exit 1
fi
grep -qF "not found in SHA256SUMS.txt" <<<"$err"

echo "[5/5] render-homebrew-formula.sh produces valid Ruby with all 4 targets"
FORMULA="$WORK/riftpipe.rb"
"$ROOT/deploy/render-homebrew-formula.sh" "v0.2.1" "$DIST/SHA256SUMS.txt" >"$FORMULA"
grep -qF 'version "0.2.1"' "$FORMULA"
grep -qF "riftpipe-aarch64-apple-darwin.tar.gz" "$FORMULA"
grep -qF "riftpipe-x86_64-apple-darwin.tar.gz" "$FORMULA"
grep -qF "riftpipe-aarch64-unknown-linux-musl.tar.gz" "$FORMULA"
grep -qF "riftpipe-x86_64-unknown-linux-musl.tar.gz" "$FORMULA"
grep -qF "sha256 \"${SHA}\"" "$FORMULA"
if command -v ruby >/dev/null 2>&1; then
  ruby -c "$FORMULA"
fi

echo "PASS: install.sh and render-homebrew-formula.sh tests succeeded on $TARGET"
