#!/usr/bin/env python3
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import re


import subprocess  # nosec B404
import sys
from typing import Any
from urllib.parse import urlencode

CI_WORKFLOW = ".github/workflows/ci.yml"
CI_WORKFLOW_NAME = "CI"
MACOS_JOB = "Test (macos-latest)"
AGGREGATE_JOB = "CI Success"
MAX_RUN_ATTEMPT = 2
RETRYABLE_EVENTS = {"push", "pull_request"}
REPO_PATTERN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


class FactsError(Exception):
    pass


@dataclass(frozen=True)
class RunFacts:
    id: int
    name: str
    path: str
    status: str
    conclusion: str
    event: str
    head_branch: str
    head_sha: str
    run_attempt: int
    repository: str
    head_repository: str
    fork: bool


@dataclass(frozen=True)
class JobFacts:
    name: str
    status: str
    conclusion: str
    step_count: int


def text(document: dict[str, Any], key: str, context: str) -> str:
    value = document.get(key)
    if not isinstance(value, str) or not value:
        raise FactsError(f"{context}: missing or invalid {key}")
    return value


def integer(document: dict[str, Any], key: str, context: str) -> int:
    value = document.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise FactsError(f"{context}: missing or invalid {key}")
    return value


def repository(document: dict[str, Any], key: str, context: str) -> dict[str, Any]:
    value = document.get(key)
    if not isinstance(value, dict):
        raise FactsError(f"{context}: missing or invalid {key}")
    return value


def parse_run(document: dict[str, Any]) -> RunFacts:
    context = f"run {document.get('id', '<unknown>')}"
    base_repository = repository(document, "repository", context)
    head_repository = repository(document, "head_repository", context)
    fork = head_repository.get("fork")
    if not isinstance(fork, bool):
        raise FactsError(f"{context}: missing or invalid head_repository.fork")
    facts = RunFacts(
        id=integer(document, "id", context),
        name=text(document, "name", context),
        path=text(document, "path", context),
        status=text(document, "status", context),
        # GitHub reports a null conclusion until a run completes.
        conclusion=(
            ""
            if document.get("status") != "completed" and document.get("conclusion") is None
            else text(document, "conclusion", context)
        ),
        event=text(document, "event", context),
        head_branch=text(document, "head_branch", context),
        head_sha=text(document, "head_sha", context),
        run_attempt=integer(document, "run_attempt", context),
        repository=text(base_repository, "full_name", context),
        head_repository=text(head_repository, "full_name", context),
        fork=fork,
    )
    if facts.id <= 0 or facts.run_attempt <= 0:
        raise FactsError(f"{context}: id and run_attempt must be positive")
    return facts


def parse_job(document: dict[str, Any], run_id: int) -> JobFacts:
    context = f"run {run_id} job {document.get('name', '<unknown>')}"
    steps = document.get("steps")
    if not isinstance(steps, list):
        raise FactsError(f"{context}: missing or invalid steps")
    return JobFacts(
        name=text(document, "name", context),
        status=text(document, "status", context),
        conclusion=text(document, "conclusion", context),
        step_count=len(steps),
    )


def gh_command() -> list[str]:
    return [
        os.environ.get("GH_EXECUTABLE", "gh"),
        *json.loads(os.environ.get("GH_EXECUTABLE_ARGUMENTS", "[]")),
    ]


def gh_json(endpoint: str) -> dict[str, Any]:
    process = subprocess.run(  # nosec B603
        [*gh_command(), "api", endpoint],
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode != 0:
        detail = process.stderr.strip() or process.stdout.strip()
        raise FactsError(f"unreadable {endpoint}: {detail}")
    try:
        document = json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise FactsError(f"invalid JSON from {endpoint}: {error}") from error
    if not isinstance(document, dict):
        raise FactsError(f"invalid JSON from {endpoint}: expected an object")
    return document


def fetch_run(repo: str, run_id: int) -> RunFacts:
    return parse_run(gh_json(f"repos/{repo}/actions/runs/{run_id}"))


def fetch_latest_id(repo: str, facts: RunFacts) -> int:
    if facts.event == "push":
        query = urlencode({"branch": facts.head_branch, "event": "push", "per_page": 1})
        scope = f"branch {facts.head_branch}"
    else:
        query = urlencode({"head_sha": facts.head_sha, "event": "pull_request", "per_page": 1})
        scope = f"head {facts.head_sha}"
    endpoint = f"repos/{repo}/actions/workflows/ci.yml/runs?{query}"
    document = gh_json(endpoint)
    runs = document.get("workflow_runs")
    if not isinstance(runs, list) or not runs:
        raise FactsError(f"latest CI run listing for {scope} is empty or invalid")
    first = runs[0]
    if not isinstance(first, dict):
        raise FactsError(f"latest CI run listing for {scope} is invalid")
    latest_id = integer(first, "id", "latest CI run")
    if latest_id <= 0:
        raise FactsError("latest CI run id must be positive")
    return latest_id


def fetch_jobs(repo: str, run_id: int) -> list[JobFacts]:
    documents: list[dict[str, Any]] = []
    page = 1
    while True:
        suffix = "?per_page=100" if page == 1 else f"?per_page=100&page={page}"
        endpoint = f"repos/{repo}/actions/runs/{run_id}/jobs{suffix}"
        document = gh_json(endpoint)
        batch = document.get("jobs")
        total = integer(document, "total_count", f"run {run_id} jobs")
        if not isinstance(batch, list) or total < 0:
            raise FactsError(f"run {run_id}: invalid jobs listing")
        if any(not isinstance(item, dict) for item in batch):
            raise FactsError(f"run {run_id}: invalid job entry")
        documents.extend(batch)
        if len(documents) >= total:
            break
        if not batch:
            raise FactsError(f"run {run_id}: jobs listing ended before total_count")
        page += 1
    if len(documents) != total:
        raise FactsError(f"run {run_id}: jobs listing exceeded total_count")
    return [parse_job(document, run_id) for document in documents]


def fetch_recent_ids(repo: str, count: int) -> list[int]:
    endpoint = f"repos/{repo}/actions/workflows/ci.yml/runs?per_page={count}"
    document = gh_json(endpoint)
    runs = document.get("workflow_runs")
    if not isinstance(runs, list) or not runs:
        raise FactsError("recent CI run listing is empty or invalid")
    ids: list[int] = []
    for item in runs:
        if not isinstance(item, dict):
            raise FactsError("recent CI run listing contains an invalid entry")
        run_id = integer(item, "id", "recent CI run")
        if run_id <= 0:
            raise FactsError("recent CI run id must be positive")
        ids.append(run_id)
    return ids


def scope_skip(facts: RunFacts, repo: str) -> str | None:
    if facts.name != CI_WORKFLOW_NAME or facts.path != CI_WORKFLOW:
        return f"workflow {facts.name!r} ({facts.path}) is not {CI_WORKFLOW_NAME} ({CI_WORKFLOW})"
    if facts.status != "completed":
        return f"run status is {facts.status!r}, not completed"
    if facts.conclusion != "failure":
        return f"run conclusion is {facts.conclusion!r}, not failure"
    if facts.repository != repo:
        return f"repository {facts.repository!r} does not match {repo!r}"
    if facts.fork or facts.head_repository != repo:
        return f"fork or foreign head repository {facts.head_repository!r} is refused"
    if facts.event not in RETRYABLE_EVENTS:
        return f"event {facts.event!r} is not push or pull_request"
    if facts.event == "push" and facts.head_branch != "main":
        return f"push branch {facts.head_branch!r} is not main"
    if facts.run_attempt >= MAX_RUN_ATTEMPT:
        return f"attempt {facts.run_attempt} reached the cap of {MAX_RUN_ATTEMPT}; a human must decide"
    return None


def classify_jobs(jobs: list[JobFacts]) -> tuple[str, str]:
    macos = [item for item in jobs if item.name == MACOS_JOB]
    aggregates = [item for item in jobs if item.name == AGGREGATE_JOB]
    if len(macos) != 1:
        return "skip", f"expected exactly one {MACOS_JOB} job, found {len(macos)}"
    if len(aggregates) != 1:
        return "skip", f"expected exactly one {AGGREGATE_JOB} job, found {len(aggregates)}"
    unexpected = [
        item
        for item in jobs
        if item.name not in {MACOS_JOB, AGGREGATE_JOB}
        and (item.status != "completed" or item.conclusion != "success")
    ]
    if unexpected:
        detail = ", ".join(f"{item.name}={item.conclusion}" for item in unexpected)
        return "skip", f"unexpected non-success job(s): {detail}"
    mac = macos[0]
    if mac.status != "completed" or mac.conclusion != "cancelled":
        return "skip", f"{MACOS_JOB} is {mac.status}/{mac.conclusion}, not completed/cancelled"
    if mac.step_count != 0:
        return "skip", f"{MACOS_JOB} executed {mac.step_count} step(s) before cancellation"
    aggregate = aggregates[0]
    if aggregate.status != "completed" or aggregate.conclusion != "failure":
        return "skip", f"{AGGREGATE_JOB} is {aggregate.status}/{aggregate.conclusion}, not completed/failure"
    return "rerun", f"{MACOS_JOB} cancelled before any step; every other code job succeeded"


def rerun_run(repo: str, run_id: int) -> tuple[str, str]:
    process = subprocess.run(  # nosec B603
        [*gh_command(), "run", "rerun", str(run_id), "--repo", repo],
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode == 0:
        return "rerun", f"run {run_id}: rerun requested"
    detail = process.stderr.strip() or process.stdout.strip()
    if "already running" in detail.lower():
        return "skip", f"run {run_id}: rerun already running"
    raise FactsError(f"rerun failed for run {run_id}: {detail}")


def inspect_run(repo: str, run_id: int, dry_run: bool) -> tuple[str, str]:
    facts = fetch_run(repo, run_id)
    reason = scope_skip(facts, repo)
    if reason is not None:
        return "skip", f"run {run_id}: {reason}"
    latest_id = fetch_latest_id(repo, facts)
    if latest_id != facts.id:
        return "skip", f"run {run_id}: superseded by newer CI run {latest_id} for {facts.event} head {facts.head_sha}"
    action, reason = classify_jobs(fetch_jobs(repo, run_id))
    if action != "rerun":
        return "skip", f"run {run_id}: {reason}"
    if dry_run:
        return "dry-run", f"run {run_id}: would rerun: {reason}"
    retry_action, retry_reason = rerun_run(repo, run_id)
    return retry_action, f"{retry_reason}: {reason}"


def emit(outcome: tuple[str, str]) -> None:
    action, reason = outcome
    print(f"ci-auto-retry: {action}: {reason}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", type=int)
    mode.add_argument("--recent", type=int)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.run is not None and arguments.run <= 0:
        parser.error("--run must be positive")
    if arguments.recent is not None and not 1 <= arguments.recent <= 100:
        parser.error("--recent must be between 1 and 100")
    if not arguments.repo or not REPO_PATTERN.fullmatch(arguments.repo):
        parser.error("--repo must be OWNER/REPO")
    try:
        run_ids = (
            [arguments.run]
            if arguments.run is not None
            else fetch_recent_ids(arguments.repo, arguments.recent)
        )
    except FactsError as error:
        print(f"ci-auto-retry: error: {error}", file=sys.stderr)
        return 1
    # One unreadable run must not hide the runs listed after it.
    status = 0
    for run_id in run_ids:
        try:
            emit(inspect_run(arguments.repo, run_id, arguments.dry_run))
        except FactsError as error:
            print(f"ci-auto-retry: error: {error}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
