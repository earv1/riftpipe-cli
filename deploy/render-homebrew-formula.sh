#!/usr/bin/env bash
# Render Formula/riftpipe.rb for earv1/homebrew-tap from a release version and SHA256SUMS.txt.
# Usage: deploy/render-homebrew-formula.sh <version> <SHA256SUMS.txt>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <version> <SHA256SUMS.txt>" >&2
  exit 2
fi

VERSION="${1#v}"
SUMS_FILE="$2"
REPO="https://github.com/earv1/riftpipe-cli"

if [ ! -f "$SUMS_FILE" ]; then
  echo "render-homebrew-formula: file not found: $SUMS_FILE" >&2
  exit 1
fi

lookup_sha() {
  local target="$1"
  local archive="riftpipe-${target}.tar.gz"
  local sha
  sha="$(awk -v f="$archive" '
    {
      name = $2
      sub(/^\*/, "", name)
      sub(/^\.\//, "", name)
      if (name == f) {
        print tolower($1)
        exit
      }
    }
  ' "$SUMS_FILE")"
  if [[ ! "$sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo "render-homebrew-formula: missing or invalid SHA-256 for $archive in $SUMS_FILE" >&2
    exit 1
  fi
  printf '%s' "$sha"
}

SHA_MACOS_ARM="$(lookup_sha aarch64-apple-darwin)"
SHA_MACOS_X64="$(lookup_sha x86_64-apple-darwin)"
SHA_LINUX_ARM="$(lookup_sha aarch64-unknown-linux-musl)"
SHA_LINUX_X64="$(lookup_sha x86_64-unknown-linux-musl)"

cat <<EOF
class Riftpipe < Formula
  desc "Peer-to-peer, end-to-end encrypted file and folder sync CLI"
  homepage "${REPO}"
  version "${VERSION}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "${REPO}/releases/download/v${VERSION}/riftpipe-aarch64-apple-darwin.tar.gz"
      sha256 "${SHA_MACOS_ARM}"
    end
    on_intel do
      url "${REPO}/releases/download/v${VERSION}/riftpipe-x86_64-apple-darwin.tar.gz"
      sha256 "${SHA_MACOS_X64}"
    end
  end

  on_linux do
    on_arm do
      url "${REPO}/releases/download/v${VERSION}/riftpipe-aarch64-unknown-linux-musl.tar.gz"
      sha256 "${SHA_LINUX_ARM}"
    end
    on_intel do
      url "${REPO}/releases/download/v${VERSION}/riftpipe-x86_64-unknown-linux-musl.tar.gz"
      sha256 "${SHA_LINUX_X64}"
    end
  end

  def install
    bin.install "riftpipe"
  end

  test do
    assert_match "riftpipe", shell_output("#{bin}/riftpipe --version")
    assert_match "converged: YES", shell_output("#{bin}/riftpipe text")
  end
end
EOF
