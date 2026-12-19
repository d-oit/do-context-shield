#!/usr/bin/env bash
# check-shared-skills.sh — validation script for exported skills and adopter manifest pins
#
# Sensor: scripts/check-shared-skills.sh (do-harness.toml name: shared-skills)
# Checks:
#   1. .agents/exported-skills.json exists, is valid JSON, schema_version is "1.0",
#      and its exported skill IDs are unique
#   2. every exported skill canonical_path exists and matches declared digest (drift check)
#   3. every pinned_commit is a 40-hex commit SHA (moving refs fail closed)
#   4. adopter manifests (if supplied via --adopter) are validated:
#      local checks (missing paths, digest drift, unknown schema versions, unpinned
#      moving refs, duplicate pin IDs, missing adaptations) are separated from
#      provenance verification against reviewed export records:
#        - source repository, skill ID, canonical path, digest, and declared revision
#          must match a reviewed record in .agents/exported-skills.json
#        - a historical pin with a revision that has no reviewed record passes only
#          with an explicit local_snapshot {path, digest} kept inside the repository
#        - an unavailable revision with no local snapshot fails strict verification
#          (default); --allow-unverified-provenance downgrades only that case to a
#          WARN and never fetches the network
#
# Offline trust boundary: no network calls are made. The reviewed export manifest
# and repository-local snapshots are the only provenance sources; a revision that
# is not recorded locally is reported as unverified, never as verified.
set -euo pipefail

require_tools() { [[ "${CI:-}" == "true" || "${DO_HARNESS_REQUIRE_TOOLS:-}" == "1" ]]; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v python3 >/dev/null 2>&1; then
    if require_tools; then
        echo "FAIL: python3 is required when CI=true or DO_HARNESS_REQUIRE_TOOLS=1."
        exit 1
    fi
    echo "SKIP: python3 not installed; shared-skills gate unavailable."
    exit 0
fi

python3 - "$@" <<'PY'
import hashlib
import json
import pathlib
import re
import sys

root = pathlib.Path(".").resolve()
failures = []
drift_reports = []
provenance_warnings = []

HEX_40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SUPPORTED_SCHEMA_VERSIONS = {"1.0"}
EXPORT_MANIFEST = root / ".agents" / "exported-skills.json"


def validate_commit_pin(ref, context):
    if not HEX_40_RE.match(ref):
        return f"{context}: moving ref or unpinned commit '{ref}' is invalid; must be a 40-hex commit hash"
    return None


def content_digest(path):
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def validate_export_manifest(manifest_path):
    if not manifest_path.is_file():
        return [f"Missing export manifest: {manifest_path}"], [], ""
    try:
        data = json.loads(manifest_path.read_text())
    except Exception as err:
        return [f"Export manifest {manifest_path} is not valid JSON: {err}"], [], ""

    schema = str(data.get("$schema_version") or data.get("schema_version") or "")
    if schema not in SUPPORTED_SCHEMA_VERSIONS:
        return [f"{manifest_path}: unknown or unsupported schema_version '{schema}'"], [], ""

    repository = str(data.get("repository") or "")
    errs = []
    if not repository:
        errs.append(f"{manifest_path}: missing source repository name")
    skills = data.get("exported_skills") or []
    if not skills:
        errs.append(f"{manifest_path}: no exported skills found")

    records = []
    seen_ids = set()
    for skill in skills:
        skill_id = skill.get("id", "<unknown>")
        if skill_id in seen_ids:
            errs.append(f"{manifest_path}: duplicate exported skill id '{skill_id}'")
        seen_ids.add(skill_id)
        path_str = skill.get("canonical_path")
        if not path_str:
            errs.append(f"{manifest_path}: skill {skill_id} missing canonical_path")
            continue
        canon_path = root / path_str
        if not canon_path.is_file():
            errs.append(f"{manifest_path}: skill {skill_id} canonical_path '{path_str}' does not exist")
            continue

        commit = skill.get("pinned_commit", "")
        commit_err = validate_commit_pin(commit, f"{manifest_path} skill {skill_id}")
        if commit_err:
            errs.append(commit_err)

        declared_digest = skill.get("digest", "")
        if not declared_digest.startswith("sha256:"):
            errs.append(f"{manifest_path}: skill {skill_id} digest '{declared_digest}' must start with sha256:")
            continue

        expected_digest = content_digest(canon_path)
        if declared_digest != expected_digest:
            drift_reports.append(
                f"DRIFT: {manifest_path} skill {skill_id} digest mismatch! Declared '{declared_digest}', computed '{expected_digest}'"
            )
            errs.append(f"{manifest_path}: skill {skill_id} content drift detected")

        records.append(
            {
                "id": skill_id,
                "canonical_path": path_str,
                "pinned_commit": commit,
                "digest": declared_digest,
            }
        )

    return errs, records, repository


def resolve_local_snapshot(pin, manifest_path, skill_id):
    """Validate an explicit local snapshot; return (error, path, digest)."""
    snapshot = pin.get("local_snapshot")
    if not isinstance(snapshot, dict):
        return (
            f"{manifest_path}: pin {skill_id} local_snapshot must be an object with path and digest",
            None,
            None,
        )
    rel_path = snapshot.get("path")
    declared_digest = snapshot.get("digest", "")
    if not isinstance(rel_path, str) or not rel_path:
        return f"{manifest_path}: pin {skill_id} local_snapshot missing path", None, None
    snapshot_path = (root / rel_path).resolve()
    if snapshot_path != root and root not in snapshot_path.parents:
        return (
            f"{manifest_path}: pin {skill_id} local_snapshot path '{rel_path}' must stay inside the repository",
            None,
            None,
        )
    if not snapshot_path.is_file():
        return (
            f"{manifest_path}: pin {skill_id} local_snapshot '{rel_path}' does not exist",
            None,
            None,
        )
    if not isinstance(declared_digest, str) or not declared_digest.startswith("sha256:"):
        return (
            f"{manifest_path}: pin {skill_id} local_snapshot digest '{declared_digest}' must start with sha256:",
            None,
            None,
        )
    actual_digest = content_digest(snapshot_path)
    if declared_digest != actual_digest:
        return (
            f"{manifest_path}: pin {skill_id} local_snapshot digest mismatch (declared '{declared_digest}', computed '{actual_digest}')",
            None,
            None,
        )
    return None, snapshot_path, actual_digest


def validate_local_pin(pin, manifest_path, skill_id, path_str, declared_digest):
    """Local checksum validation, independent of provenance."""
    errs = []
    canon_path = root / path_str
    if not canon_path.is_file():
        errs.append(f"{manifest_path}: pin {skill_id} canonical_path '{path_str}' does not exist")
        return errs, None

    snapshot_error, snapshot_path, snapshot_digest = (None, None, None)
    if "local_snapshot" in pin:
        snapshot_error, snapshot_path, snapshot_digest = resolve_local_snapshot(
            pin, manifest_path, skill_id
        )
        if snapshot_error:
            errs.append(snapshot_error)
            return errs, None

    if snapshot_path is not None:
        if declared_digest != snapshot_digest:
            drift_reports.append(
                f"DRIFT: {manifest_path} pin {skill_id} digest mismatch! Declared '{declared_digest}', snapshot '{snapshot_digest}'"
            )
            errs.append(f"{manifest_path}: pin {skill_id} content drift detected")
    else:
        expected_digest = content_digest(canon_path)
        if declared_digest != expected_digest:
            drift_reports.append(
                f"DRIFT: {manifest_path} pin {skill_id} digest mismatch! Declared '{declared_digest}', computed '{expected_digest}'"
            )
            errs.append(f"{manifest_path}: pin {skill_id} content drift detected")

    adaptations = pin.get("adaptations")
    if adaptations is None:
        errs.append(f"{manifest_path}: pin {skill_id} missing explicit local adaptations field")

    return errs, {"has_snapshot": snapshot_path is not None}


def verify_provenance(
    pin,
    manifest_path,
    skill_id,
    path_str,
    declared_digest,
    commit,
    local,
    records,
    repository,
    strict_provenance,
):
    """Match source repository, id, path, digest, and revision to reviewed export records."""
    errs = []
    source_repo = pin.get("source_repo", "")
    if not isinstance(source_repo, str) or not source_repo:
        errs.append(f"{manifest_path}: pin {skill_id} missing source_repo for provenance verification")
        return errs
    if source_repo != repository:
        errs.append(
            f"{manifest_path}: pin {skill_id} provenance mismatch: source repository '{source_repo}' does not match reviewed export repository '{repository}'"
        )
        return errs

    id_records = [record for record in records if record["id"] == skill_id]
    if not id_records:
        errs.append(
            f"{manifest_path}: pin {skill_id} provenance mismatch: no reviewed export record for skill id '{skill_id}'"
        )
        return errs

    path_records = [record for record in id_records if record["canonical_path"] == path_str]
    if not path_records:
        errs.append(
            f"{manifest_path}: pin {skill_id} provenance mismatch: canonical_path '{path_str}' does not match the reviewed export record"
        )
        return errs

    revision_records = [record for record in path_records if record["pinned_commit"] == commit]
    if revision_records:
        record = revision_records[0]
        if record["digest"] != declared_digest:
            errs.append(
                f"{manifest_path}: pin {skill_id} provenance mismatch: digest does not match the reviewed export record for revision {commit}"
            )
        return errs

    if local.get("has_snapshot"):
        # Historical pin: the reviewed record confirms identity, and the explicit
        # repository-local snapshot pins the historical bytes without a network fetch.
        return errs

    message = (
        f"{manifest_path}: pin {skill_id} provenance unverified: no reviewed export record for revision {commit} and no explicit local_snapshot"
    )
    if strict_provenance:
        errs.append(message)
    else:
        provenance_warnings.append(f"WARN: {message}")
    return errs


def validate_adopter_manifest(manifest_path, strict_provenance):
    if not manifest_path.is_file():
        return [f"Missing adopter manifest: {manifest_path}"]
    try:
        data = json.loads(manifest_path.read_text())
    except Exception as err:
        return [f"Adopter manifest {manifest_path} is not valid JSON: {err}"]

    schema = str(data.get("$schema_version") or data.get("schema_version") or "")
    if schema not in SUPPORTED_SCHEMA_VERSIONS:
        return [f"{manifest_path}: unknown or unsupported schema_version '{schema}'"]

    export_errs, records, repository = validate_export_manifest(EXPORT_MANIFEST)
    if export_errs:
        return [f"{manifest_path}: cannot verify provenance: {error}" for error in export_errs]

    errs = []
    pins = data.get("shared_skills") or []
    if not pins:
        errs.append(f"{manifest_path}: no shared_skills pins found")

    seen_ids = set()
    for pin in pins:
        skill_id = pin.get("id", "<unknown>")
        if skill_id in seen_ids:
            errs.append(f"{manifest_path}: duplicate pin id '{skill_id}'")
        seen_ids.add(skill_id)
        path_str = pin.get("canonical_path")
        if not path_str:
            errs.append(f"{manifest_path}: pin {skill_id} missing canonical_path")
            continue

        commit = pin.get("pinned_commit", "")
        commit_err = validate_commit_pin(commit, f"{manifest_path} pin {skill_id}")
        if commit_err:
            errs.append(commit_err)

        declared_digest = pin.get("digest", "")
        if not declared_digest.startswith("sha256:"):
            errs.append(f"{manifest_path}: pin {skill_id} digest '{declared_digest}' must start with sha256:")
            continue

        local_errs, local = validate_local_pin(pin, manifest_path, skill_id, path_str, declared_digest)
        errs.extend(local_errs)
        if local is None:
            continue

        errs.extend(
            verify_provenance(
                pin,
                manifest_path,
                skill_id,
                path_str,
                declared_digest,
                commit,
                local,
                records,
                repository,
                strict_provenance,
            )
        )

    return errs


args = sys.argv[1:]
strict_provenance = "--allow-unverified-provenance" not in args
if "--adopter" in args:
    idx = args.index("--adopter")
    if idx + 1 < len(args):
        adopter_file = pathlib.Path(args[idx + 1])
        errs = validate_adopter_manifest(adopter_file, strict_provenance)
        failures.extend(errs)
    else:
        failures.append("--adopter flag requires a manifest file path argument")
else:
    # Default execution: check repo export manifest
    errs, _, _ = validate_export_manifest(EXPORT_MANIFEST)
    failures.extend(errs)

for drift in drift_reports:
    print(f"WARN: {drift}")

for warning in provenance_warnings:
    print(warning)

for failure in failures:
    print(f"FAIL: {failure}")

if failures:
    sys.exit(1)

if provenance_warnings:
    print("shared-skills local check OK; provenance unverified for at least one pin.")
else:
    print("shared-skills check OK.")
sys.exit(0)
PY
