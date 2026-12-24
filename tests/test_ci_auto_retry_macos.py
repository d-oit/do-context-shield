from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess  # nosec B404
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ci_auto_retry_macos.py"
WORKFLOW = ROOT / ".github" / "workflows" / "ci-auto-retry-macos.yml"
REPO = "d-oit/do-context-shield"
RUN_ID = 50375400275
HEAD_SHA = "a" * 40
MACOS_JOB = "Test (macos-latest)"
AGGREGATE_JOB = "CI Success"


def run_document(**overrides: object) -> dict[str, object]:
    document: dict[str, object] = {
        "id": RUN_ID,
        "name": "CI",
        "path": ".github/workflows/ci.yml",
        "status": "completed",
        "conclusion": "failure",
        "event": "push",
        "head_branch": "main",
        "head_sha": HEAD_SHA,
        "run_attempt": 1,
        "repository": {"full_name": REPO},
        "head_repository": {"full_name": REPO, "fork": False},
    }
    document.update(overrides)
    return document


def job(name: str, conclusion: str, steps: int = 1) -> dict[str, object]:
    return {
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "steps": [{"name": f"step-{index}"} for index in range(steps)],
    }


def capacity_jobs() -> list[dict[str, object]]:
    return [
        job("Test", "success"),
        job("Test (windows-latest)", "success"),
        job(MACOS_JOB, "cancelled", steps=0),
        job(AGGREGATE_JOB, "failure"),
    ]


def run_endpoint(run_id: int = RUN_ID) -> str:
    return f"repos/{REPO}/actions/runs/{run_id}"


def jobs_endpoint(run_id: int = RUN_ID) -> str:
    return f"{run_endpoint(run_id)}/jobs?per_page=100"


def latest_endpoint(run: dict[str, object]) -> str:
    if run["event"] == "push":
        return f"repos/{REPO}/actions/workflows/ci.yml/runs?branch={run['head_branch']}&event=push&per_page=1"
    return f"repos/{REPO}/actions/workflows/ci.yml/runs?head_sha={run['head_sha']}&event=pull_request&per_page=1"


def error_response(message: str) -> dict[str, str]:
    return {"__stub_error__": message}


class RetryFixture:
    def __init__(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.calls = self.root / "calls.jsonl"
        self.stub = self.root / "gh.py"
        self.command = (
            [sys.executable, str(self.stub)] if os.name == "nt" else [str(self.stub)]
        )
        self.stub.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['GH_STUB_CALLS'], 'a', encoding='utf-8') as stream:\n"
            "    stream.write(json.dumps(args) + '\\n')\n"
            "if args and args[0] == 'api':\n"
            "    endpoint = args[1]\n"
            "    responses = json.loads(os.environ['GH_STUB_RESPONSES'])\n"
            "    if endpoint not in responses:\n"
            "        print('unstubbed endpoint: ' + endpoint, file=sys.stderr)\n"
            "        raise SystemExit(90)\n"
            "    response = responses[endpoint]\n"
            "    if isinstance(response, dict) and '__stub_error__' in response:\n"
            "        print(response['__stub_error__'], file=sys.stderr)\n"
            "        raise SystemExit(1)\n"
            "    if isinstance(response, dict) and '__stub_stdout__' in response:\n"
            "        print(response['__stub_stdout__'])\n"
            "        raise SystemExit(0)\n"
            "    print(json.dumps(response))\n"
            "    raise SystemExit(0)\n"
            "if len(args) >= 2 and args[:2] == ['run', 'rerun']:\n"
            "    message = os.environ.get('GH_STUB_RERUN_STDERR', '')\n"
            "    if message:\n"
            "        print(message, file=sys.stderr)\n"
            "    raise SystemExit(int(os.environ.get('GH_STUB_RERUN_RC', '0')))\n"
            "print('unexpected gh invocation: ' + repr(args), file=sys.stderr)\n"
            "raise SystemExit(91)\n",
            encoding="utf-8",
        )
        self.stub.chmod(self.stub.stat().st_mode | stat.S_IXUSR)

    def close(self) -> None:
        self.temporary.cleanup()

    def invoke(
        self,
        responses: dict[str, object],
        arguments: list[str],
        rerun_rc: int = 0,
        rerun_stderr: str = "",
    ) -> subprocess.CompletedProcess[str]:
        self.calls.write_text("", encoding="utf-8")
        environment = os.environ.copy()
        environment.update(
            {
                "GH_EXECUTABLE": (
                    sys.executable if os.name == "nt" else str(self.stub)
                ),
                "GH_EXECUTABLE_ARGUMENTS": json.dumps(
                    self.command[1:] if os.name == "nt" else []
                ),
                "GH_STUB_CALLS": str(self.calls),
                "GH_STUB_RESPONSES": json.dumps(responses),
                "GH_STUB_RERUN_RC": str(rerun_rc),
                "GH_STUB_RERUN_STDERR": rerun_stderr,
            }
        )
        return subprocess.run(  # nosec B603
            [sys.executable, str(SCRIPT), *arguments],
            capture_output=True,
            text=True,
            env=environment,
            check=False,
        )

    def call_arguments(self) -> list[list[str]]:
        text = self.calls.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines() if line]

    def rerun_calls(self) -> list[list[str]]:
        return [call for call in self.call_arguments() if call[:2] == ["run", "rerun"]]


class CiAutoRetryMacosTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = RetryFixture()
        self.addCleanup(self.fixture.close)

    def responses(
        self,
        run: dict[str, object] | None = None,
        jobs: list[dict[str, object]] | None = None,
        latest_id: int | None = RUN_ID,
    ) -> dict[str, object]:
        run = run or run_document()
        jobs = jobs if jobs is not None else capacity_jobs()
        run_id = int(run["id"])
        latest = [] if latest_id is None else [{"id": latest_id}]
        return {
            run_endpoint(run_id): run,
            jobs_endpoint(run_id): {"total_count": len(jobs), "jobs": jobs},
            latest_endpoint(run): {"total_count": len(latest), "workflow_runs": latest},
        }

    def invoke_run(
        self,
        responses: dict[str, object],
        run_id: int = RUN_ID,
        dry_run: bool = False,
        rerun_rc: int = 0,
        rerun_stderr: str = "",
    ) -> subprocess.CompletedProcess[str]:
        arguments = ["--run", str(run_id), "--repo", REPO]
        if dry_run:
            arguments.append("--dry-run")
        return self.fixture.invoke(responses, arguments, rerun_rc, rerun_stderr)

    def assert_skip(self, result: subprocess.CompletedProcess[str], reason: str) -> None:
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("skip", result.stdout)
        self.assertIn(reason, result.stdout)
        self.assertEqual([], self.fixture.rerun_calls())

    def test_capacity_cancelled_macos_job_reruns_whole_run(self) -> None:
        result = self.invoke_run(self.responses())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("rerun requested", result.stdout)
        calls = self.fixture.rerun_calls()
        self.assertEqual(1, len(calls))
        self.assertEqual(["run", "rerun", str(RUN_ID), "--repo", REPO], calls[0])

    def test_same_repository_pull_request_is_retried(self) -> None:
        run = run_document(event="pull_request", head_branch="fix/example")
        result = self.invoke_run(self.responses(run=run))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(1, len(self.fixture.rerun_calls()))

    def test_dry_run_classifies_without_rerunning(self) -> None:
        result = self.invoke_run(self.responses(), dry_run=True)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("dry-run", result.stdout)
        self.assertEqual([], self.fixture.rerun_calls())

    def test_genuine_failed_job_is_never_retried(self) -> None:
        jobs = capacity_jobs() + [job("Fuzz targets check", "failure")]
        result = self.invoke_run(self.responses(jobs=jobs))
        self.assert_skip(result, "Fuzz targets check")

    def test_cancellation_after_a_step_is_never_retried(self) -> None:
        jobs = capacity_jobs()
        jobs[2] = job(MACOS_JOB, "cancelled", steps=1)
        result = self.invoke_run(self.responses(jobs=jobs))
        self.assert_skip(result, "executed")

    def test_additional_cancelled_job_is_never_retried(self) -> None:
        jobs = capacity_jobs() + [job("Harness", "cancelled")]
        result = self.invoke_run(self.responses(jobs=jobs))
        self.assert_skip(result, "Harness")

    def test_superseded_run_is_never_retried(self) -> None:
        result = self.invoke_run(self.responses(latest_id=RUN_ID + 1))
        self.assert_skip(result, "superseded")

    def test_attempt_cap_stays_red_for_a_human(self) -> None:
        result = self.invoke_run(self.responses(run=run_document(run_attempt=2)))
        self.assert_skip(result, "attempt")
        self.assertEqual(1, len(self.fixture.call_arguments()))

    def test_fork_head_is_refused_before_job_or_write_calls(self) -> None:
        run = run_document(
            event="pull_request",
            head_repository={"full_name": "someone/else", "fork": True},
        )
        result = self.invoke_run(self.responses(run=run))
        self.assert_skip(result, "fork")
        self.assertEqual(1, len(self.fixture.call_arguments()))

    def test_cancelled_run_is_not_a_capacity_failure(self) -> None:
        result = self.invoke_run(self.responses(run=run_document(conclusion="cancelled")))
        self.assert_skip(result, "conclusion")

    def test_successful_run_is_not_retried(self) -> None:
        result = self.invoke_run(self.responses(run=run_document(conclusion="success")))
        self.assert_skip(result, "conclusion")

    def test_other_workflow_is_not_retried(self) -> None:
        run = run_document(name="Release", path=".github/workflows/release.yml")
        result = self.invoke_run(self.responses(run=run))
        self.assert_skip(result, "workflow")

    def test_unreadable_run_fails_closed(self) -> None:
        responses = self.responses()
        responses[run_endpoint()] = error_response("API unavailable")
        result = self.invoke_run(responses)
        self.assertEqual(1, result.returncode)
        self.assertIn("unreadable", result.stderr)
        self.assertEqual([], self.fixture.rerun_calls())

    def test_unreadable_jobs_fail_closed(self) -> None:
        responses = self.responses()
        responses[jobs_endpoint()] = error_response("API unavailable")
        result = self.invoke_run(responses)
        self.assertEqual(1, result.returncode)
        self.assertIn("unreadable", result.stderr)
        self.assertEqual([], self.fixture.rerun_calls())

    def test_empty_latest_listing_fails_closed(self) -> None:
        result = self.invoke_run(self.responses(latest_id=None))
        self.assertEqual(1, result.returncode)
        self.assertIn("latest", result.stderr)
        self.assertEqual([], self.fixture.rerun_calls())

    def test_missing_step_facts_fail_closed(self) -> None:
        jobs = capacity_jobs()
        del jobs[2]["steps"]
        result = self.invoke_run(self.responses(jobs=jobs))
        self.assertEqual(1, result.returncode)
        self.assertIn("steps", result.stderr)
        self.assertEqual([], self.fixture.rerun_calls())

    def test_malformed_json_fails_closed(self) -> None:
        responses = self.responses()
        responses[run_endpoint()] = {"__stub_stdout__": "{not-json"}
        result = self.invoke_run(responses)
        self.assertEqual(1, result.returncode)
        self.assertIn("JSON", result.stderr)
        self.assertEqual([], self.fixture.rerun_calls())

    def test_unexpected_rerun_refusal_fails_loudly(self) -> None:
        result = self.invoke_run(self.responses(), rerun_rc=1, rerun_stderr="permission denied")
        self.assertEqual(1, result.returncode)
        self.assertIn("permission denied", result.stderr)

    def test_recent_sweep_retries_only_the_eligible_run(self) -> None:
        eligible = run_document()
        genuine_id = RUN_ID + 1
        genuine_sha = "b" * 40
        genuine = run_document(
            id=genuine_id,
            head_sha=genuine_sha,
            event="pull_request",
            head_branch="fix/genuine-failure",
        )
        genuine_jobs = capacity_jobs() + [job("Fuzz targets check", "failure")]
        responses = self.responses(run=eligible)
        responses.update(self.responses(run=genuine, jobs=genuine_jobs, latest_id=genuine_id))
        responses[f"repos/{REPO}/actions/workflows/ci.yml/runs?per_page=10"] = {
            "total_count": 2,
            "workflow_runs": [{"id": RUN_ID}, {"id": genuine_id}],
        }
        result = self.fixture.invoke(
            responses,
            ["--recent", "10", "--repo", REPO],
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(1, len(self.fixture.rerun_calls()))
        self.assertIn("Fuzz targets check", result.stdout)

    def test_recent_sweep_continues_past_in_progress_and_unreadable_runs(self) -> None:
        running_id, broken_id = RUN_ID + 1, RUN_ID + 2
        responses = self.responses()
        responses[run_endpoint(running_id)] = run_document(
            id=running_id, status="in_progress", conclusion=None
        )
        responses[run_endpoint(broken_id)] = error_response("API unavailable")
        responses[f"repos/{REPO}/actions/workflows/ci.yml/runs?per_page=10"] = {
            "total_count": 3,
            "workflow_runs": [{"id": running_id}, {"id": broken_id}, {"id": RUN_ID}],
        }
        result = self.fixture.invoke(responses, ["--recent", "10", "--repo", REPO])
        self.assertEqual(1, result.returncode)
        self.assertIn("in_progress", result.stdout)
        self.assertIn("unreadable", result.stderr)
        self.assertEqual(1, len(self.fixture.rerun_calls()))

    def test_workflow_wiring_preserves_the_security_boundary(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        required = [
            "workflows: [CI]",
            "types: [completed]",
            'cron: "7,27,47 * * * *"',
            "actions: write",
            "contents: read",
            "cancel-in-progress: false",
            "runs-on: ubuntu-24.04",
            "timeout-minutes: 10",
            "persist-credentials: false",
            "ref: ${{ github.event.repository && github.event.repository.default_branch || github.ref_name }}",
            "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
            "python3 scripts/ci_auto_retry_macos.py --run \"$RUN_ID\" --repo \"$REPO\"",
            "python3 scripts/ci_auto_retry_macos.py --recent 10 --repo \"$REPO\"",
        ]
        for fragment in required:
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, text)
        self.assertNotIn("--failed", text)


if __name__ == "__main__":
    unittest.main()
