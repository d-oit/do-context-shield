#!/usr/bin/env bash
# setup-crates-io-trusted-publishers.sh — register a crates.io Trusted
# Publisher for every publishable workspace crate.
#
# The release workflow publishes through crates.io Trusted Publishing (OIDC):
# the `Publish to crates.io` job exchanges its GitHub OIDC token for a
# short-lived registry token via `rust-lang/crates-io-auth-action` and never
# holds a long-lived secret. That exchange only succeeds when the crate has a
# registered publisher naming this repository and `release.yml`, and a
# publisher can only be created once the crate exists — which is why a new
# crate's first publish needs a real registry token (`cargo login` locally),
# and the publisher configuration happens after that bootstrap.
#
# This script closes that gap idempotently: it reads the crate list from
# `scripts/publish-crates.sh` (the same order the publish job uses), queries
# the crates.io trusted-publishing API for each crate, and registers the
# GitHub publisher (`d-oit/do-context-shield`, `release.yml`, no environment)
# only when it is missing. Re-running it is always safe.
#
# The token is read from `CARGO_REGISTRY_TOKEN` when set, otherwise from the
# credentials stored by `cargo login` (`~/.cargo/credentials.toml`). The token
# value is never printed; it is only sent to `https://crates.io`. The token
# needs the trusted-publishing scope and must own every crate.
#
# Usage:
#   scripts/setup-crates-io-trusted-publishers.sh            # survey + create missing
#   scripts/setup-crates-io-trusted-publishers.sh --dry-run  # survey only, no writes
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DRY_RUN=false
if [ "${1:-}" = "--dry-run" ]; then
    DRY_RUN=true
elif [ -n "${1:-}" ]; then
    printf 'unknown argument: %s\n' "$1" >&2
    printf 'usage: %s [--dry-run]\n' "${BASH_SOURCE[0]}" >&2
    exit 2
fi

REPO_OWNER="d-oit"
REPO_NAME="do-context-shield"
WORKFLOW="release.yml"
# The publish job declares no GitHub environment; a recorded environment that
# the job does not use fails the OIDC exchange (see docs/releasing.md).
ENVIRONMENT=""

api() {
    # api <method> <path> [json-body]
    local method="$1" path="$2" body="${3:-}"
    if [ -n "$body" ]; then
        curl -sS -X "$method" \
            -A "do-context-shield-trusted-publisher-setup (https://github.com/$REPO_OWNER/$REPO_NAME)" \
            -H "Authorization: Bearer $REGISTRY_TOKEN" \
            -H "Content-Type: application/json" \
            -d "$body" \
            "https://crates.io${path}"
    else
        curl -sS -X "$method" \
            -A "do-context-shield-trusted-publisher-setup (https://github.com/$REPO_OWNER/$REPO_NAME)" \
            -H "Authorization: Bearer $REGISTRY_TOKEN" \
            "https://crates.io${path}"
    fi
}

# The token comes from the environment or from cargo's own credential store, so
# the same login 'cargo publish' uses locally configures the trust. It is
# exported for `api` and never echoed.
if [ -z "${REGISTRY_TOKEN:-}" ]; then
    CREDENTIALS="${CARGO_HOME:-$HOME/.cargo}/credentials.toml"
    if [ ! -f "$CREDENTIALS" ]; then
        printf 'FAIL: no CARGO_REGISTRY_TOKEN and no credentials at %s; run cargo login first.\n' "$CREDENTIALS" >&2
        exit 1
    fi
    REGISTRY_TOKEN="$(python3 -c '
import re
s = open("'"$CREDENTIALS"'").read()
m = re.search(r"registry_token\s*=\s*\"([^\"]+)\"", s) or re.search(r"token\s*=\s*\"([^\"]+)\"", s)
print(m.group(1) if m else "")
')"
    if [ -z "$REGISTRY_TOKEN" ]; then
        printf 'FAIL: %s carries no registry token; run cargo login first.\n' "$CREDENTIALS" >&2
        exit 1
    fi
fi
export REGISTRY_TOKEN

crates="$(bash "$ROOT/scripts/publish-crates.sh" --list-crates)"
[ -n "$crates" ] || { printf 'FAIL: no crates listed by publish-crates.sh\n' >&2; exit 1; }

missing=0
created=0
existing=0
for crate in $crates; do
    body="$(printf '{"github_config":{"crate":"%s","repository_owner":"%s","repository_name":"%s","workflow_filename":"%s","environment":%s}}' \
        "$crate" "$REPO_OWNER" "$REPO_NAME" "$WORKFLOW" "${ENVIRONMENT:-null}")"
    # A config for this exact repository/workflow/environment tuple: foreign
    # publishers (mirrors, forks) must not make the crate look covered.
    count="$(api GET "/api/v1/trusted_publishing/github_configs?crate=$crate" |
        python3 -c '
import json, sys
data = json.load(sys.stdin)
want = ["'"$REPO_OWNER"'", "'"$REPO_NAME"'", "'"$WORKFLOW"'"]
hits = 0
for cfg in data.get("github_configs", []):
    if (cfg.get("repository_owner"), cfg.get("repository_name"),
            cfg.get("workflow_filename")) == tuple(want):
        hits += 1
print(hits)
' 2>/dev/null || echo 0)"
    if [ "$count" -gt 0 ]; then
        printf 'ok       %s (trusted publisher already registered)\n' "$crate"
        existing=$((existing + 1))
        continue
    fi
    missing=$((missing + 1))
    if [ "$DRY_RUN" = true ]; then
        printf 'missing  %s (would register %s/%s, workflow %s)\n' \
            "$crate" "$REPO_OWNER" "$REPO_NAME" "$WORKFLOW"
        continue
    fi
    response="$(api POST "/api/v1/trusted_publishing/github_configs" "$body")"
    if printf '%s' "$response" | python3 -c '
import json, sys
data = json.load(sys.stdin)
sys.exit(0 if data.get("github_config") else 1)
' 2>/dev/null; then
        printf 'created  %s (trusted publisher registered)\n' "$crate"
        created=$((created + 1))
    else
        printf 'FAIL     %s: %s\n' "$crate" "$response" >&2
        exit 1
    fi
done

printf '\n%d crate(s): %d already registered, %d created, %d missing.\n' \
    "$((existing + created + missing))" "$existing" "$created" "$missing"
if [ "$missing" -gt 0 ] && [ "$DRY_RUN" = true ]; then
    printf 'Re-run without --dry-run to register the missing publishers.\n' >&2
    exit 1
fi
