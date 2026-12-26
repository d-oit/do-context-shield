from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess  # nosec B404
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "scripts" / "release_guard.py"
REPO = "d-oit/do-context-shield"
TAG = "v0.5.0"
TARGETS = (
    "x86_64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
)

FAKE_GH = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json
    import os
    import sys

    args = sys.argv[1:]
    with open(os.environ["GH_CALL_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps(args) + "\\n")
    with open(os.environ["GH_FAKE_STATE"], encoding="utf-8") as handle:
        state = json.load(handle)

    def emit(response):
        if "raw" in response:
            sys.stdout.write(response["raw"])
        elif "body" in response:
            sys.stdout.write(json.dumps(response["body"]))
        sys.stderr.write(response.get("stderr", ""))
        return int(response.get("returncode", 0))

    if args[:1] == ["api"]:
        endpoint = args[-1]
        table = state.get("paginated" if "--paginate" in args else "api", {})
        if endpoint not in table:
            sys.stderr.write("fake gh: unconfigured endpoint\\n")
            sys.exit(99)
        sys.exit(emit(table[endpoint]))
    if args[:1] == ["release"]:
        command = args[1] if len(args) > 1 else ""
        response = state.get("release", {}).get(command, {"returncode": 0})
        sys.exit(emit(response))
    sys.stderr.write("fake gh: unsupported command\\n")
    sys.exit(98)
    """
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_git(args: list[str], cwd: Path) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Release Fixture",
            "GIT_AUTHOR_EMAIL": "release-fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Release Fixture",
            "GIT_COMMITTER_EMAIL": "release-fixture@example.invalid",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
        }
    )
    result = subprocess.run(  # nosec B603
        ["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


def make_repo(path: Path, marker: str, tag: str | None = None, annotated: bool = False) -> str:
    path.mkdir(parents=True)
    run_git(["init", "-q", "-b", "main"], path)
    (path / "version.txt").write_text("0.5.0\n", encoding="utf-8")
    (path / marker).write_text(f"{marker}\n", encoding="utf-8")
    run_git(["add", "version.txt", marker], path)
    run_git(["commit", "-q", "-m", f"fixture {marker}"], path)
    if tag is not None:
        if annotated:
            run_git(["tag", "-a", tag, "-m", f"fixture {tag}"], path)
        else:
            run_git(["tag", tag], path)
    return run_git(["rev-parse", "HEAD"], path)


def expected_names(tag: str = TAG) -> list[str]:
    names: list[str] = []
    for target in TARGETS:
        extension = ".zip" if target.endswith("windows-msvc") else ".tar.gz"
        archive = f"do-context-shield-{tag}-{target}{extension}"
        names.extend([archive, f"{archive}.sig"])
    names.append("SHA256SUMS")
    return sorted(names)


def write_bundle(directory: Path, tag: str = TAG) -> dict[str, str]:
    directory.mkdir(parents=True, exist_ok=True)
    digests: dict[str, str] = {}
    for index, name in enumerate(expected_names(tag)):
        path = directory / name
        path.write_bytes(f"fixture asset {index}: {name}\n".encode())
        digests[name] = sha256_file(path)
    return digests


def remote_asset(name: str, digest: str, state: str = "uploaded") -> dict[str, Any]:
    return {"name": name, "state": state, "digest": f"sha256:{digest}"}


class GuardCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        fake = self.bin / "gh"
        fake.write_text(FAKE_GH, encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.state_path = self.root / "gh-state.json"
        self.log_path = self.root / "gh-calls.jsonl"
        self.state: dict[str, Any] = {"api": {}, "paginated": {}, "release": {}}
        self.write_state()
        self.output_path = self.root / "github-output"
        self.output_path.write_text("", encoding="utf-8")

    def write_state(self) -> None:
        self.state_path.write_text(json.dumps(self.state), encoding="utf-8")

    def calls(self) -> list[list[str]]:
        if not self.log_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def release_calls(self) -> list[list[str]]:
        return [call for call in self.calls() if call[:1] == ["release"]]

    def outputs(self) -> str:
        return self.output_path.read_text(encoding="utf-8")

    def base_env(self) -> dict[str, str]:
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("GITHUB_")
            and key not in {
                "INPUT_TAG",
                "EVENT_DELETED",
                "TAG_NAME",
                "TAG_OID",
                "RELEASE_SHA",
                "GH_TOKEN",
                "GH_HOST",
            }
        }
        env["PATH"] = f"{self.bin}{os.pathsep}{env.get('PATH', '')}"
        env["GH_FAKE_STATE"] = str(self.state_path)
        env["GH_CALL_LOG"] = str(self.log_path)
        env["GITHUB_OUTPUT"] = str(self.output_path)
        env["GITHUB_REPOSITORY"] = REPO
        return env

    def run_guard(
        self, args: list[str], env_overrides: dict[str, str] | None = None, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = self.base_env()
        if env_overrides:
            env.update(env_overrides)
        # The executable and all fixed arguments are literals; only the isolated test cases vary.
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
        return subprocess.run(  # nosec B603
            ["python3", "-I", str(GUARD), *args],
            env=env,
            cwd=cwd or self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def set_ref(self, tag: str, oid: str, object_type: str = "commit") -> str:
        endpoint = f"repos/{REPO}/git/ref/tags/{tag}"
        self.state["api"][endpoint] = {
            "body": {"ref": f"refs/tags/{tag}", "object": {"sha": oid, "type": object_type}}
        }
        self.write_state()
        return endpoint

    def set_annotated(self, tag: str, tag_oid: str, commit_sha: str) -> None:
        endpoint = self.set_ref(tag, tag_oid, "tag")
        self.state["api"][f"repos/{REPO}/git/tags/{tag_oid}"] = {
            "body": {
                "sha": tag_oid,
                "tag": tag,
                "object": {"sha": commit_sha, "type": "commit"},
            }
        }
        self.state["api"][endpoint]["body"]["ref"] = f"refs/tags/{tag}"
        self.write_state()

    def set_releases(self, pages: list[list[dict[str, Any]]]) -> None:
        self.state["paginated"][f"repos/{REPO}/releases?per_page=100"] = {"body": pages}
        self.write_state()

    def set_assets(self, release_id: int, pages: list[list[dict[str, Any]]]) -> None:
        self.state["paginated"][
            f"repos/{REPO}/releases/{release_id}/assets?per_page=100"
        ] = {"body": pages}
        self.write_state()


class ResolveTests(GuardCase):
    def test_dispatch_resolves_lightweight_tag_to_commit_not_dispatch_sha(self) -> None:
        repo_a = self.root / "a"
        repo_b = self.root / "b"
        commit_a = make_repo(repo_a, "marker-a", TAG)
        commit_b = make_repo(repo_b, "marker-b")
        self.set_ref(TAG, commit_a)
        self.state["paginated"] = {}
        self.write_state()

        result = self.run_guard(
            ["resolve"],
            {
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "INPUT_TAG": TAG,
                "GITHUB_SHA": commit_b,
            },
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.outputs(),
            f"tag={TAG}\ntag_oid={commit_a}\nsha={commit_a}\n",
        )
        self.assertEqual(
            self.calls(), [["api", f"repos/{REPO}/git/ref/tags/{TAG}"]]
        )

    def test_dispatch_resolves_annotated_tag_through_tag_object(self) -> None:
        repo_a = self.root / "a"
        commit_a = make_repo(repo_a, "marker-a", TAG, annotated=True)
        tag_oid = run_git(["rev-parse", f"refs/tags/{TAG}"], repo_a)
        self.assertNotEqual(tag_oid, commit_a)
        self.set_annotated(TAG, tag_oid, commit_a)

        result = self.run_guard(
            ["resolve"],
            {
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "INPUT_TAG": TAG,
                "GITHUB_SHA": "f" * 40,
            },
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.outputs(), f"tag={TAG}\ntag_oid={tag_oid}\nsha={commit_a}\n"
        )
        self.assertEqual(
            self.calls(),
            [
                ["api", f"repos/{REPO}/git/ref/tags/{TAG}"],
                ["api", f"repos/{REPO}/git/tags/{tag_oid}"],
            ],
        )

    def test_push_requires_event_commit_not_tag_object(self) -> None:
        repo_a = self.root / "a"
        commit_a = make_repo(repo_a, "marker-a", TAG, annotated=True)
        tag_oid = run_git(["rev-parse", f"refs/tags/{TAG}"], repo_a)
        self.set_annotated(TAG, tag_oid, commit_a)

        result = self.run_guard(
            ["resolve"],
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF_TYPE": "tag",
                "GITHUB_REF_NAME": TAG,
                "EVENT_DELETED": "false",
                "GITHUB_SHA": commit_a,
            },
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.outputs(), f"tag={TAG}\ntag_oid={tag_oid}\nsha={commit_a}\n"
        )

    def test_push_rejects_event_commit_mismatch(self) -> None:
        repo_a = self.root / "a"
        repo_b = self.root / "b"
        commit_a = make_repo(repo_a, "marker-a", TAG)
        commit_b = make_repo(repo_b, "marker-b")
        self.set_ref(TAG, commit_a)

        result = self.run_guard(
            ["resolve"],
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF_TYPE": "tag",
                "GITHUB_REF_NAME": TAG,
                "EVENT_DELETED": "false",
                "GITHUB_SHA": commit_b,
            },
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.outputs(), "")
        self.assertIn("release:", result.stderr)

    def test_push_rejects_deleted_or_non_tag_events(self) -> None:
        repo_a = self.root / "a"
        commit_a = make_repo(repo_a, "marker-a", TAG)
        self.set_ref(TAG, commit_a)
        variants = [
            {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": TAG, "EVENT_DELETED": "true"},
            {"GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": TAG, "EVENT_DELETED": "false"},
            {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": TAG},
        ]
        for variant in variants:
            with self.subTest(variant=variant):
                self.output_path.write_text("", encoding="utf-8")
                result = self.run_guard(
                    ["resolve"],
                    {
                        "GITHUB_EVENT_NAME": "push",
                        "GITHUB_SHA": commit_a,
                        **variant,
                    },
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.outputs(), "")

    def test_rejects_unsupported_event_and_empty_or_invalid_tags(self) -> None:
        cases = [
            ("pull_request", {"INPUT_TAG": TAG}),
            ("workflow_dispatch", {"INPUT_TAG": ""}),
            ("workflow_dispatch", {"INPUT_TAG": "0.5.0"}),
            ("workflow_dispatch", {"INPUT_TAG": "v01.2.3"}),
            ("workflow_dispatch", {"INPUT_TAG": "v1.2"}),
            ("workflow_dispatch", {"INPUT_TAG": "v1.2.3\n"}),
            ("workflow_dispatch", {"INPUT_TAG": "v1.2.3 "}),
            ("workflow_dispatch", {"INPUT_TAG": " v1.2.3"}),
            ("workflow_dispatch", {"INPUT_TAG": "v1.2.3x"}),
            ("workflow_dispatch", {}),
        ]
        for event, extra in cases:
            with self.subTest(event=event, extra=extra):
                self.output_path.write_text("", encoding="utf-8")
                result = self.run_guard(
                    ["resolve"], {"GITHUB_EVENT_NAME": event, **extra}
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.outputs(), "")
                self.assertIn("release:", result.stderr)

    def test_rejects_missing_tag_and_api_errors_without_echoing_body(self) -> None:
        missing = {
            "returncode": 1,
            "raw": '{"message": "Not Found SECRET-RESPONSE-BODY"}',
        }
        self.state["api"][f"repos/{REPO}/git/ref/tags/{TAG}"] = missing
        self.write_state()

        result = self.run_guard(
            ["resolve"], {"GITHUB_EVENT_NAME": "workflow_dispatch", "INPUT_TAG": TAG}
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.outputs(), "")
        self.assertNotIn("SECRET-RESPONSE-BODY", result.stdout + result.stderr)

    def test_rejects_malformed_ref_identity_and_sha(self) -> None:
        endpoint = f"repos/{REPO}/git/ref/tags/{TAG}"
        bad_bodies = [
            {"body": {"ref": "refs/tags/other", "object": {"sha": "a" * 40, "type": "commit"}}},
            {"body": {"ref": f"refs/tags/{TAG}", "object": {"sha": "a" * 39, "type": "commit"}}},
            {"body": {"ref": f"refs/tags/{TAG}", "object": {"sha": "g" * 40, "type": "commit"}}},
            {"body": {"ref": f"refs/tags/{TAG}", "object": {"type": "commit"}}},
            {"body": {"ref": f"refs/tags/{TAG}", "object": {"sha": "a" * 40}}},
            {"body": {"ref": f"refs/tags/{TAG}"}},
            {"body": []},
            {"raw": "not-json"},
        ]
        for response in bad_bodies:
            with self.subTest(response=response):
                self.output_path.write_text("", encoding="utf-8")
                self.state["api"][endpoint] = response
                self.write_state()
                result = self.run_guard(
                    ["resolve"],
                    {"GITHUB_EVENT_NAME": "workflow_dispatch", "INPUT_TAG": TAG},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.outputs(), "")

    def test_rejects_non_commit_targets_and_bad_tag_objects(self) -> None:
        commit = "a" * 40
        tag_oid = "b" * 40
        other = "c" * 40
        ref_endpoint = f"repos/{REPO}/git/ref/tags/{TAG}"
        tag_endpoint = f"repos/{REPO}/git/tags/{tag_oid}"
        cases = [
            (
                {"ref": f"refs/tags/{TAG}", "object": {"sha": commit, "type": "tree"}},
                None,
            ),
            (
                {"ref": f"refs/tags/{TAG}", "object": {"sha": commit, "type": "blob"}},
                None,
            ),
            (
                {"ref": f"refs/tags/{TAG}", "object": {"sha": tag_oid, "type": "tag"}},
                {"tag": TAG, "object": {"sha": commit, "type": "tree"}},
            ),
            (
                {"ref": f"refs/tags/{TAG}", "object": {"sha": tag_oid, "type": "tag"}},
                {"tag": "wrong", "object": {"sha": commit, "type": "commit"}},
            ),
            (
                {"ref": f"refs/tags/{TAG}", "object": {"sha": tag_oid, "type": "tag"}},
                {"sha": other, "tag": TAG, "object": {"sha": commit, "type": "commit"}},
            ),
            (
                {"ref": f"refs/tags/{TAG}", "object": {"sha": tag_oid, "type": "tag"}},
                {"tag": TAG, "object": {"sha": "a" * 39, "type": "commit"}},
            ),
            (
                {"ref": f"refs/tags/{TAG}", "object": {"sha": tag_oid, "type": "tag"}},
                {"tag": TAG, "object": {"sha": tag_oid, "type": "tag"}},
            ),
        ]
        for ref_body, tag_body in cases:
            with self.subTest(ref=ref_body, tag=tag_body):
                self.output_path.write_text("", encoding="utf-8")
                self.state["api"] = {ref_endpoint: {"body": ref_body}}
                if tag_body is not None:
                    self.state["api"][tag_endpoint] = {"body": tag_body}
                self.write_state()
                result = self.run_guard(
                    ["resolve"],
                    {"GITHUB_EVENT_NAME": "workflow_dispatch", "INPUT_TAG": TAG},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.outputs(), "")


class CheckTests(GuardCase):
    def test_check_accepts_pinned_tag_object_without_re_peeling(self) -> None:
        tag_oid = "b" * 40
        self.set_annotated(TAG, tag_oid, "a" * 40)

        result = self.run_guard(
            ["check"],
            {"TAG_NAME": TAG, "TAG_OID": tag_oid},
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.calls(), [["api", f"repos/{REPO}/git/ref/tags/{TAG}"]]
        )

    def test_check_rejects_moved_tag_even_when_commit_is_identical(self) -> None:
        commit = "a" * 40
        old_oid = "b" * 40
        new_oid = "c" * 40
        self.set_annotated(TAG, new_oid, commit)

        result = self.run_guard(
            ["check"], {"TAG_NAME": TAG, "TAG_OID": old_oid}
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release:", result.stderr)
        self.assertEqual(
            self.calls(), [["api", f"repos/{REPO}/git/ref/tags/{TAG}"]]
        )

    def test_check_rejects_missing_ref_and_invalid_inputs(self) -> None:
        self.state["api"][f"repos/{REPO}/git/ref/tags/{TAG}"] = {
            "returncode": 1,
            "raw": '{"message": "Not Found SECRET"}',
        }
        self.write_state()
        for overrides in [
            {"TAG_NAME": TAG, "TAG_OID": "b" * 40},
            {"TAG_NAME": TAG, "TAG_OID": "not-a-sha"},
            {"TAG_NAME": "0.5.0", "TAG_OID": "b" * 40},
            {"TAG_NAME": "", "TAG_OID": "b" * 40},
        ]:
            with self.subTest(overrides=overrides):
                result = self.run_guard(["check"], overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("SECRET", result.stdout + result.stderr)


class PublishGithubTests(GuardCase):
    def setUp(self) -> None:
        super().setUp()
        self.tag_oid = "b" * 40
        self.commit = "a" * 40
        self.set_ref(TAG, self.tag_oid)
        self.artifacts = self.root / "release-artifacts"
        self.digests = write_bundle(self.artifacts)

    def base_env(self) -> dict[str, str]:
        env = super().base_env()
        env["TAG_NAME"] = TAG
        env["TAG_OID"] = self.tag_oid
        return env

    def asset_pages(self, **changes: str | None) -> list[list[dict[str, Any]]]:
        names = expected_names()
        assets: list[dict[str, Any]] = []
        for name in names:
            if name in changes:
                replacement = changes[name]
                if replacement is None:
                    continue
                assets.append(json.loads(replacement))
                continue
            assets.append(remote_asset(name, self.digests[name]))
        assets.append(
            {"name": "unrelated-asset.txt", "state": "uploaded", "digest": "sha256:" + "0" * 64}
        )
        midpoint = max(1, len(assets) // 2)
        return [assets[:midpoint], assets[midpoint:]]

    def test_absent_release_creates_once_with_verify_tag_and_sorted_files(self) -> None:
        self.set_releases([[{"id": 1, "tag_name": "v0.4.0", "draft": False}], []])

        result = self.run_guard(["publish-github", str(self.artifacts)])

        self.assertEqual(result.returncode, 0, result.stderr)
        creates = self.release_calls()
        self.assertEqual(len(creates), 1)
        create = creates[0]
        self.assertEqual(create[:3], ["release", "create", TAG])
        self.assertIn("--verify-tag", create)
        self.assertIn("--draft=false", create)
        self.assertIn("--repo", create)
        self.assertIn(REPO, create)
        self.assertIn("--title", create)
        self.assertIn("--notes", create)
        self.assertIn(f"Release {TAG}", create)
        files = [arg for arg in create if arg.startswith(str(self.artifacts))]
        self.assertEqual(files, [str(self.artifacts / name) for name in expected_names()])
        self.assertFalse(any(call[1] == "upload" for call in creates))
        api_calls = [call for call in self.calls() if call[:1] == ["api"]]
        self.assertEqual(
            api_calls,
            [
                ["api", "--paginate", "--slurp", f"repos/{REPO}/releases?per_page=100"],
                ["api", f"repos/{REPO}/git/ref/tags/{TAG}"],
            ],
        )

    def test_failed_create_is_terminal(self) -> None:
        self.set_releases([[]])
        self.state["release"] = {"create": {"returncode": 1, "raw": "SECRET-BODY"}}
        self.write_state()

        result = self.run_guard(["publish-github", str(self.artifacts)])

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release:", result.stderr)
        self.assertNotIn("SECRET-BODY", result.stdout + result.stderr)
        self.assertEqual([call[:2] for call in self.release_calls()], [["release", "create"]])

    def test_existing_identical_bundle_is_noop_across_pages(self) -> None:
        self.set_releases(
            [
                [{"id": 1, "tag_name": "v0.4.0", "draft": False}],
                [{"id": 42, "tag_name": TAG, "draft": False}],
            ]
        )
        self.set_assets(42, self.asset_pages())

        result = self.run_guard(["publish-github", str(self.artifacts)])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.release_calls(), [])
        api_calls = [call for call in self.calls() if call[:1] == ["api"]]
        self.assertEqual(
            api_calls,
            [
                ["api", "--paginate", "--slurp", f"repos/{REPO}/releases?per_page=100"],
                ["api", "--paginate", "--slurp", f"repos/{REPO}/releases/42/assets?per_page=100"],
                ["api", f"repos/{REPO}/git/ref/tags/{TAG}"],
            ],
        )

    def test_missing_signature_uploads_only_that_file(self) -> None:
        missing = f"do-context-shield-{TAG}-x86_64-unknown-linux-gnu.tar.gz.sig"
        self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
        self.set_assets(42, self.asset_pages(**{missing: None}))

        result = self.run_guard(["publish-github", str(self.artifacts)])

        self.assertEqual(result.returncode, 0, result.stderr)
        uploads = self.release_calls()
        self.assertEqual(len(uploads), 1)
        self.assertEqual(
            uploads[0],
            ["release", "upload", TAG, str(self.artifacts / missing), "--repo", REPO],
        )
        api_calls = [call for call in self.calls() if call[:1] == ["api"]]
        self.assertEqual(api_calls[-1], ["api", f"repos/{REPO}/git/ref/tags/{TAG}"])

    def test_changed_archive_checksum_or_signature_is_conflict_without_writes(self) -> None:
        for name in [
            f"do-context-shield-{TAG}-x86_64-unknown-linux-gnu.tar.gz",
            "SHA256SUMS",
            f"do-context-shield-{TAG}-aarch64-apple-darwin.tar.gz.sig",
        ]:
            with self.subTest(name=name):
                write_bundle(self.artifacts)
                (self.artifacts / name).write_bytes(b"locally changed bytes\n")
                self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
                self.set_assets(42, self.asset_pages())

                result = self.run_guard(["publish-github", str(self.artifacts)])

                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"release: digest mismatch for {name}", result.stderr)
                self.assertEqual(self.release_calls(), [])

    def test_late_page_conflict_with_missing_file_fails_before_upload(self) -> None:
        conflict = f"do-context-shield-{TAG}-x86_64-pc-windows-msvc.zip"
        missing = f"do-context-shield-{TAG}-x86_64-apple-darwin.tar.gz.sig"
        (self.artifacts / conflict).write_bytes(b"changed archive\n")
        self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
        # Old remote digest for the conflict and no remote entry for missing.
        self.set_assets(42, self.asset_pages(**{missing: None}))

        result = self.run_guard(["publish-github", str(self.artifacts)])

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"release: digest mismatch for {conflict}", result.stderr)
        self.assertNotIn(missing, result.stderr)
        self.assertEqual(self.release_calls(), [])

    def test_invalid_remote_asset_state_digest_or_duplicate_fails(self) -> None:
        name = f"do-context-shield-{TAG}-x86_64-unknown-linux-gnu.tar.gz"
        cases = [
            ("null digest", json.dumps({"name": name, "state": "uploaded", "digest": None})),
            (
                "absent digest",
                json.dumps({"name": name, "state": "uploaded"}),
            ),
            (
                "uppercase digest",
                json.dumps(
                    {"name": name, "state": "uploaded", "digest": f"sha256:{self.digests[name].upper()}"}
                ),
            ),
            (
                "bad digest format",
                json.dumps({"name": name, "state": "uploaded", "digest": "md5:abc"}),
            ),
            (
                "incomplete state",
                json.dumps(
                    {"name": name, "state": "starter", "digest": f"sha256:{self.digests[name]}"}
                ),
            ),
        ]
        for label, replacement in cases:
            with self.subTest(label=label):
                self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
                self.set_assets(42, self.asset_pages(**{name: replacement}))

                result = self.run_guard(["publish-github", str(self.artifacts)])

                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"release: cannot verify asset {name}", result.stderr)
                self.assertEqual(self.release_calls(), [])

    def test_duplicate_matching_remote_asset_fails(self) -> None:
        name = f"do-context-shield-{TAG}-x86_64-unknown-linux-gnu.tar.gz"
        assets = self.asset_pages()[0] + self.asset_pages()[1]
        assets.append(remote_asset(name, self.digests[name]))
        self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
        self.set_assets(42, [assets])

        result = self.run_guard(["publish-github", str(self.artifacts)])

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"release: cannot verify asset {name}", result.stderr)
        self.assertEqual(self.release_calls(), [])

    def test_matching_draft_and_duplicate_releases_are_rejected(self) -> None:
        cases = [
            (
                "draft",
                [[{"id": 42, "tag_name": TAG, "draft": True}]],
            ),
            (
                "duplicate",
                [
                    [{"id": 42, "tag_name": TAG, "draft": False}],
                    [{"id": 43, "tag_name": TAG, "draft": False}],
                ],
            ),
            (
                "malformed record",
                [[{"id": 42, "tag_name": TAG}]],
            ),
            (
                "missing tag name",
                [[{"id": 42, "draft": False}]],
            ),
        ]
        for label, pages in cases:
            with self.subTest(label=label):
                self.set_releases(pages)

                result = self.run_guard(["publish-github", str(self.artifacts)])

                self.assertNotEqual(result.returncode, 0)
                self.assertIn("release:", result.stderr)
                self.assertEqual(self.release_calls(), [])

    def test_unreadable_release_or_asset_inventory_fails(self) -> None:
        self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
        self.state["paginated"][f"repos/{REPO}/releases/42/assets?per_page=100"] = {
            "returncode": 1,
            "raw": "SECRET-ASSET-BODY",
        }
        self.write_state()
        result = self.run_guard(["publish-github", str(self.artifacts)])
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("SECRET-ASSET-BODY", result.stdout + result.stderr)
        self.assertEqual(self.release_calls(), [])

        malformed = [
            {"body": {}},
            {"body": [{"id": 42}]},
            {"raw": "not-json"},
        ]
        for response in malformed:
            with self.subTest(response=response):
                self.state["paginated"][f"repos/{REPO}/releases?per_page=100"] = response
                self.write_state()
                result = self.run_guard(["publish-github", str(self.artifacts)])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.release_calls(), [])

    def test_broken_local_inventory_stops_before_github_calls(self) -> None:
        cases = ["missing", "unexpected", "empty", "symlink", "directory"]
        for case in cases:
            with self.subTest(case=case):
                directory = self.root / f"bundle-{case}"
                write_bundle(directory)
                if case == "missing":
                    (directory / "SHA256SUMS").unlink()
                elif case == "unexpected":
                    (directory / "extra.txt").write_text("extra\n", encoding="utf-8")
                elif case == "empty":
                    (directory / "SHA256SUMS").write_bytes(b"")
                elif case == "symlink":
                    name = f"do-context-shield-{TAG}-x86_64-unknown-linux-gnu.tar.gz.sig"
                    target = self.root / "target-file"
                    target.write_text("x", encoding="utf-8")
                    (directory / name).unlink()
                    (directory / name).symlink_to(target)
                elif case == "directory":
                    (directory / "nested").mkdir()
                self.log_path.unlink(missing_ok=True)

                result = self.run_guard(["publish-github", str(directory)])

                self.assertNotEqual(result.returncode, 0)
                self.assertIn("release:", result.stderr)
                self.assertEqual(self.calls(), [])
                self.assertEqual(self.release_calls(), [])

    def test_failed_upload_is_terminal_and_never_clobbers(self) -> None:
        missing = f"do-context-shield-{TAG}-x86_64-unknown-linux-gnu.tar.gz.sig"
        self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
        self.set_assets(42, self.asset_pages(**{missing: None}))
        self.state["release"] = {"upload": {"returncode": 1, "raw": "SECRET-UPLOAD"}}
        self.write_state()

        result = self.run_guard(["publish-github", str(self.artifacts)])

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release:", result.stderr)
        self.assertNotIn("SECRET-UPLOAD", result.stdout + result.stderr)
        uploads = self.release_calls()
        self.assertEqual(len(uploads), 1)
        self.assertEqual(uploads[0][:2], ["release", "upload"])
        self.assertFalse(any("--clobber" in call for call in self.calls()))

    def test_tag_recheck_blocks_create_upload_and_noop(self) -> None:
        # Create path: tag moved before create.
        self.state["release"] = {}
        self.set_ref(TAG, "c" * 40)
        result = self.run_guard(["publish-github", str(self.artifacts)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.release_calls(), [])

        # Upload path: tag moved after assets were inspected.
        self.log_path.unlink(missing_ok=True)
        missing = f"do-context-shield-{TAG}-x86_64-unknown-linux-gnu.tar.gz.sig"
        self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
        self.set_assets(42, self.asset_pages(**{missing: None}))
        self.set_ref(TAG, "d" * 40)
        result = self.run_guard(["publish-github", str(self.artifacts)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.release_calls(), [])

        # No-op path: recheck still required.
        self.log_path.unlink(missing_ok=True)
        self.set_assets(42, self.asset_pages())
        self.set_ref(TAG, "e" * 40)
        result = self.run_guard(["publish-github", str(self.artifacts)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.release_calls(), [])

    def test_removed_tag_recheck_blocks_upload(self) -> None:
        missing = f"do-context-shield-{TAG}-x86_64-unknown-linux-gnu.tar.gz.sig"
        self.set_releases([[{"id": 42, "tag_name": TAG, "draft": False}]])
        self.set_assets(42, self.asset_pages(**{missing: None}))
        self.state["api"][f"repos/{REPO}/git/ref/tags/{TAG}"] = {"returncode": 1}
        self.write_state()

        result = self.run_guard(["publish-github", str(self.artifacts)])

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.release_calls(), [])


if __name__ == "__main__":
    unittest.main()
