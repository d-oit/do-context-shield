#!/usr/bin/env bash
# Generate the macOS Homebrew formula from the release's SHA256SUMS file.
set -euo pipefail

if (($# != 3)); then
    printf 'Usage: %s <vX.Y.Z-tag> <SHA256SUMS> <output-file>\n' "${0##*/}" >&2
    exit 2
fi

TAG_NAME="$1"
CHECKSUMS="$2"
OUTPUT="$3"
if [[ ! "$TAG_NAME" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf 'FAIL: expected a stable vX.Y.Z release tag, got %s.\n' "$TAG_NAME" >&2
    exit 1
fi
if [[ ! -f "$CHECKSUMS" ]]; then
    printf 'FAIL: checksum file does not exist: %s\n' "$CHECKSUMS" >&2
    exit 1
fi

checksum_for() {
    local asset="$1"
    local checksum
    if ! checksum="$(awk -v asset="$asset" '$2 == asset { print $1; count++ } END { if (count != 1) exit 1 }' "$CHECKSUMS")"; then
        printf 'FAIL: expected exactly one checksum for %s in %s.\n' "$asset" "$CHECKSUMS" >&2
        return 1
    fi
    if [[ ! "$checksum" =~ ^[0-9a-f]{64}$ ]]; then
        printf 'FAIL: invalid SHA-256 checksum for %s in %s.\n' "$asset" "$CHECKSUMS" >&2
        return 1
    fi
    printf '%s' "$checksum"
}

VERSION="${TAG_NAME#v}"
ARM_ASSET="do-context-shield-${TAG_NAME}-aarch64-apple-darwin.tar.gz"
INTEL_ASSET="do-context-shield-${TAG_NAME}-x86_64-apple-darwin.tar.gz"
ARM_SHA256="$(checksum_for "$ARM_ASSET")"
INTEL_SHA256="$(checksum_for "$INTEL_ASSET")"

mkdir -p "$(dirname -- "$OUTPUT")"
cat > "$OUTPUT" <<EOF
# Generated from the upstream GitHub Release SHA256SUMS file.
class DoContextShield < Formula
  desc "Local privacy boundary for coding agents"
  homepage "https://github.com/d-oit/do-context-shield"
  license "PolyForm-Noncommercial-1.0.0"
  version "$VERSION"
  depends_on :macos

  on_macos do
    on_arm do
      url "https://github.com/d-oit/do-context-shield/releases/download/$TAG_NAME/$ARM_ASSET"
      sha256 "$ARM_SHA256"
    end
    on_intel do
      url "https://github.com/d-oit/do-context-shield/releases/download/$TAG_NAME/$INTEL_ASSET"
      sha256 "$INTEL_SHA256"
    end
  end

  def install
    bin.install "do-context-shield"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/do-context-shield --version")
  end
end
EOF
