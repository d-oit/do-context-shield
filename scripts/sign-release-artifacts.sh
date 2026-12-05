#!/usr/bin/env bash
# Sign release archives with the public key in the CLI crate's Binstall metadata.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if (($# != 1)); then
    printf 'Usage: %s <release-artifacts-directory>\n' "${0##*/}" >&2
    exit 2
fi

ARTIFACT_DIR="$1"
if [[ ! -d "$ARTIFACT_DIR" ]]; then
    printf 'FAIL: artifact directory does not exist: %s\n' "$ARTIFACT_DIR" >&2
    exit 1
fi

: "${BINSTALL_SIGNING_SECRET_KEY:?BINSTALL_SIGNING_SECRET_KEY must be configured}"
command -v minisign >/dev/null 2>&1 || {
    echo 'FAIL: minisign is required to sign release archives.' >&2
    exit 1
}
command -v python3 >/dev/null 2>&1 || {
    echo 'FAIL: python3 is required to read the Binstall public key.' >&2
    exit 1
}

PUBKEY="$(python3 - "$ROOT/crates/do-context-shield-cli/Cargo.toml" <<'PY'
import pathlib
import sys
import tomllib

manifest = tomllib.loads(pathlib.Path(sys.argv[1]).read_text())
signing = (
    manifest.get("package", {})
    .get("metadata", {})
    .get("binstall", {})
    .get("signing", {})
)
if signing.get("algorithm") != "minisign":
    raise SystemExit("FAIL: Binstall minisign algorithm is not configured.")
pubkey = signing.get("pubkey")
if not isinstance(pubkey, str) or not pubkey:
    raise SystemExit("FAIL: Binstall minisign public key is missing.")
print(pubkey)
PY
)"
if [[ ! "$PUBKEY" =~ ^[A-Za-z0-9+/]+$ ]]; then
    echo 'FAIL: Binstall minisign public key has an invalid format.' >&2
    exit 1
fi

umask 077
KEY_FILE="$(mktemp "${TMPDIR:-/tmp}/do-context-shield-minisign.XXXXXX")"
trap 'rm -f "$KEY_FILE"' EXIT
printf '%s' "$BINSTALL_SIGNING_SECRET_KEY" > "$KEY_FILE"

shopt -s nullglob
ARCHIVES=("$ARTIFACT_DIR"/*.tar.gz "$ARTIFACT_DIR"/*.zip)
if ((${#ARCHIVES[@]} == 0)); then
    printf 'FAIL: no release archives found in %s.\n' "$ARTIFACT_DIR" >&2
    exit 1
fi

for archive in "${ARCHIVES[@]}"; do
    minisign -S -W -s "$KEY_FILE" -m "$archive" -x "${archive}.sig"
    minisign -V -P "$PUBKEY" -m "$archive" -x "${archive}.sig" -q
done

printf 'Signed and verified %d release archive(s).\n' "${#ARCHIVES[@]}"
