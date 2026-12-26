#!/usr/bin/env python3
"""Bind a release run to the requested tag commit and reconcile its signed bundle."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess  # nosec B404
import sys
from pathlib import Path
from typing import Any

REPO_PATTERN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
TAG_PATTERN = re.compile(
    r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", re.ASCII
)
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
MAX_TAG_DEPTH = 32
TARGETS = (
    ("x86_64-unknown-linux-gnu", "tar.gz"),
    ("x86_64-apple-darwin", "tar.gz"),
    ("aarch64-apple-darwin", "tar.gz"),
    ("x86_64-pc-windows-msvc", "zip"),
)


class GuardError(Exception):
    pass


def validate_repo(repo: str) -> str:
    if not REPO_PATTERN.fullmatch(repo):
        raise GuardError("GITHUB_REPOSITORY must be OWNER/REPO")
    return repo


def validate_tag(tag: str) -> str:
    if not TAG_PATTERN.fullmatch(tag):
        raise GuardError(f"invalid release tag {tag!r}")
    return tag


def validate_sha(value: str, label: str) -> str:
    if not SHA_PATTERN.fullmatch(value):
        raise GuardError(f"{label} must be a full 40-character lowercase hex SHA")
    return value


def require_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise GuardError(f"{name} is required")
    return value


def gh_json(endpoint: str) -> Any:
    process = subprocess.run(  # nosec B603
        ["gh", "api", endpoint],
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode != 0:
        raise GuardError(f"gh api {endpoint} failed with exit code {process.returncode}")
    try:
        return json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise GuardError(f"invalid JSON from {endpoint}: {error.msg}") from error


def gh_json_paginated(endpoint: str) -> list[Any]:
    process = subprocess.run(  # nosec B603
        ["gh", "api", "--paginate", "--slurp", endpoint],
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode != 0:
        raise GuardError(f"gh api {endpoint} failed with exit code {process.returncode}")
    try:
        pages = json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise GuardError(f"invalid JSON from {endpoint}: {error.msg}") from error
    if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
        raise GuardError(f"invalid paginated JSON from {endpoint}: expected a list of pages")
    return pages


def run_gh(arguments: list[str]) -> None:
    process = subprocess.run(  # nosec B603
        ["gh", *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode != 0:
        verb = arguments[0] if arguments else "gh"
        raise GuardError(f"gh release {verb} failed with exit code {process.returncode}")


def fetch_tag_ref(repo: str, tag: str) -> tuple[str, str]:
    endpoint = f"repos/{repo}/git/ref/tags/{tag}"
    document = gh_json(endpoint)
    if not isinstance(document, dict):
        raise GuardError(f"{endpoint}: expected a JSON object")
    if document.get("ref") != f"refs/tags/{tag}":
        raise GuardError(f"{endpoint}: unexpected ref identity")
    obj = document.get("object")
    if not isinstance(obj, dict):
        raise GuardError(f"{endpoint}: missing tag object")
    oid = obj.get("sha")
    object_type = obj.get("type")
    if not isinstance(oid, str) or not SHA_PATTERN.fullmatch(oid):
        raise GuardError(f"{endpoint}: invalid object SHA")
    if not isinstance(object_type, str) or not object_type:
        raise GuardError(f"{endpoint}: missing object type")
    return oid, object_type


def resolve_tag(repo: str, tag: str) -> tuple[str, str]:
    """Return (direct tag object SHA, peeled commit SHA)."""
    validate_repo(repo)
    validate_tag(tag)
    direct_oid, object_type = fetch_tag_ref(repo, tag)
    seen: set[str] = {direct_oid}
    current_oid = direct_oid
    current_type = object_type
    depth = 0
    while current_type == "tag":
        depth += 1
        if depth > MAX_TAG_DEPTH:
            raise GuardError(f"tag object chain for {tag} exceeds {MAX_TAG_DEPTH}")
        endpoint = f"repos/{repo}/git/tags/{current_oid}"
        document = gh_json(endpoint)
        if not isinstance(document, dict):
            raise GuardError(f"{endpoint}: expected a JSON object")
        if document.get("sha") != current_oid:
            raise GuardError(f"{endpoint}: tag response identity mismatch")
        if document.get("tag") != tag:
            raise GuardError(f"{endpoint}: tag response name mismatch")
        obj = document.get("object")
        if not isinstance(obj, dict):
            raise GuardError(f"{endpoint}: missing target object")
        target_oid = obj.get("sha")
        target_type = obj.get("type")
        if not isinstance(target_oid, str) or not SHA_PATTERN.fullmatch(target_oid):
            raise GuardError(f"{endpoint}: invalid target SHA")
        if not isinstance(target_type, str) or not target_type:
            raise GuardError(f"{endpoint}: missing target type")
        if target_oid in seen:
            raise GuardError(f"{endpoint}: repeated or cyclic tag object {target_oid}")
        seen.add(target_oid)
        current_oid = target_oid
        current_type = target_type
    if current_type != "commit":
        raise GuardError(f"tag {tag} resolves to {current_type}, not a commit")
    return direct_oid, current_oid


def append_output(path: str, values: list[tuple[str, str]]) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in values:
            handle.write(f"{key}={value}\n")


def command_resolve() -> None:
    repo = validate_repo(require_env("GITHUB_REPOSITORY"))
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    if event == "workflow_dispatch":
        tag = validate_tag(os.environ.get("INPUT_TAG", ""))
    elif event == "push":
        if os.environ.get("GITHUB_REF_TYPE", "") != "tag":
            raise GuardError("push events must reference a tag")
        if os.environ.get("EVENT_DELETED", "") != "false":
            raise GuardError("deleted tag push is not releasable")
        tag = validate_tag(os.environ.get("GITHUB_REF_NAME", ""))
    else:
        raise GuardError(f"unsupported event {event!r}")
    tag_oid, commit_sha = resolve_tag(repo, tag)
    if event == "push":
        event_sha = validate_sha(os.environ.get("GITHUB_SHA", ""), "GITHUB_SHA")
        if event_sha != commit_sha:
            raise GuardError(
                f"push event commit {event_sha} does not match tag {tag} commit {commit_sha}"
            )
    append_output(
        require_env("GITHUB_OUTPUT"),
        [("tag", tag), ("tag_oid", tag_oid), ("sha", commit_sha)],
    )
    print(f"release: {tag} -> {commit_sha} (tag object {tag_oid})")


def command_check() -> None:
    repo = validate_repo(require_env("GITHUB_REPOSITORY"))
    tag = validate_tag(require_env("TAG_NAME"))
    pinned_oid = validate_sha(require_env("TAG_OID"), "TAG_OID")
    live_oid, _ = fetch_tag_ref(repo, tag)
    if live_oid != pinned_oid:
        raise GuardError(
            f"tag {tag} object changed: expected {pinned_oid}, live {live_oid}"
        )
    print(f"release: tag {tag} still points to {live_oid}")


def expected_bundle(tag: str) -> list[str]:
    names: list[str] = []
    for target, extension in TARGETS:
        archive = f"do-context-shield-{tag}-{target}.{extension}"
        names.extend([archive, f"{archive}.sig"])
    names.append("SHA256SUMS")
    return sorted(names)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_local_bundle(directory: Path, tag: str) -> dict[str, str]:
    if not directory.is_dir() or directory.is_symlink():
        raise GuardError(f"artifact directory is not a regular directory: {directory}")
    expected = expected_bundle(tag)
    entries: dict[str, Path] = {}
    for entry in directory.iterdir():
        if entry.name not in expected:
            raise GuardError(f"unexpected bundle entry: {entry.name}")
        if entry.is_symlink():
            raise GuardError(f"bundle entry is a symlink: {entry.name}")
        info = entry.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise GuardError(f"bundle entry is not a regular file: {entry.name}")
        if info.st_size <= 0:
            raise GuardError(f"bundle entry is empty: {entry.name}")
        entries[entry.name] = entry
    missing = [name for name in expected if name not in entries]
    if missing:
        raise GuardError(f"missing bundle entries: {', '.join(missing)}")
    return {name: sha256_file(entries[name]) for name in expected}


def parse_releases(pages: list[Any]) -> list[dict[str, Any]]:
    releases: list[dict[str, Any]] = []
    for page in pages:
        for record in page:
            if not isinstance(record, dict):
                raise GuardError("malformed release record")
            release_id = record.get("id")
            if not isinstance(release_id, int) or isinstance(release_id, bool) or release_id <= 0:
                raise GuardError("malformed release record id")
            if not isinstance(record.get("tag_name"), str):
                raise GuardError("malformed release record tag_name")
            if not isinstance(record.get("draft"), bool):
                raise GuardError("malformed release record draft flag")
            releases.append(record)
    return releases


def parse_assets(pages: list[Any]) -> list[dict[str, Any]]:
    assets: list[dict[str, Any]] = []
    for page in pages:
        for record in page:
            if not isinstance(record, dict):
                raise GuardError("malformed release asset record")
            if not isinstance(record.get("name"), str) or not record["name"]:
                raise GuardError("malformed release asset record name")
            if not isinstance(record.get("state"), str):
                raise GuardError("malformed release asset record state")
            digest = record.get("digest")
            if digest is not None and not isinstance(digest, str):
                raise GuardError("malformed release asset record digest")
            assets.append(record)
    return assets


def publish_github(repo: str, tag: str, tag_oid: str, directory: Path) -> None:
    validate_repo(repo)
    validate_tag(tag)
    validate_sha(tag_oid, "TAG_OID")
    local_digests = read_local_bundle(directory, tag)
    expected = expected_bundle(tag)

    releases = parse_releases(
        gh_json_paginated(f"repos/{repo}/releases?per_page=100")
    )
    matches = [record for record in releases if record["tag_name"] == tag]
    if len(matches) > 1:
        raise GuardError(f"multiple releases found for tag {tag}")
    if matches:
        if matches[0]["draft"]:
            raise GuardError(f"release for {tag} is a draft; refusing to promote it")
        release_id = matches[0]["id"]
        assets = parse_assets(
            gh_json_paginated(
                f"repos/{repo}/releases/{release_id}/assets?per_page=100"
            )
        )
        counts: dict[str, int] = {}
        for asset in assets:
            name = asset["name"]
            if name not in local_digests:
                continue
            counts[name] = counts.get(name, 0) + 1
        for name in expected:
            if counts.get(name, 0) > 1:
                raise GuardError(f"cannot verify asset {name}")
        present: dict[str, str] = {}
        for asset in assets:
            name = asset["name"]
            if name not in local_digests:
                continue
            state = asset["state"]
            digest = asset.get("digest")
            if state != "uploaded" or not isinstance(digest, str):
                raise GuardError(f"cannot verify asset {name}")
            if not DIGEST_PATTERN.fullmatch(digest):
                raise GuardError(f"cannot verify asset {name}")
            if digest != f"sha256:{local_digests[name]}":
                raise GuardError(f"digest mismatch for {name}")
            present[name] = digest
        missing = [name for name in expected if name not in present]
        live_oid, _ = fetch_tag_ref(repo, tag)
        if live_oid != tag_oid:
            raise GuardError(
                f"tag {tag} object changed: expected {tag_oid}, live {live_oid}"
            )
        if not missing:
            print(f"release: {tag} already has the complete verified bundle; no changes")
            return
        run_gh(
            [
                "release",
                "upload",
                tag,
                *[str(directory / name) for name in sorted(missing)],
                "--repo",
                repo,
            ]
        )
        print(f"release: uploaded {len(missing)} missing asset(s) for {tag}")
        return

    live_oid, _ = fetch_tag_ref(repo, tag)
    if live_oid != tag_oid:
        raise GuardError(
            f"tag {tag} object changed: expected {tag_oid}, live {live_oid}"
        )
    run_gh(
        [
            "release",
            "create",
            tag,
            *[str(directory / name) for name in expected],
            "--repo",
            repo,
            "--verify-tag",
            "--title",
            tag,
            "--notes",
            f"Release {tag}",
            "--draft=false",
        ]
    )
    print(f"release: created GitHub Release {tag} with {len(expected)} verified files")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("resolve")
    subparsers.add_parser("check")
    publish_parser = subparsers.add_parser("publish-github")
    publish_parser.add_argument("directory", type=Path)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "resolve":
            command_resolve()
        elif arguments.command == "check":
            command_check()
        else:
            repo = require_env("GITHUB_REPOSITORY")
            tag = require_env("TAG_NAME")
            tag_oid = require_env("TAG_OID")
            publish_github(repo, tag, tag_oid, arguments.directory)
    except GuardError as error:
        print(f"release: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"release: file operation failed: {error.strerror}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
