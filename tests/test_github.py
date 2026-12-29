"""GitHub protocol tests use MockTransport only; no network or repository execution."""

import base64
import hashlib
import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pr_review.github import GitHubClient, GitHubError, StaleHeadError
from pr_review.models import Decision, GateResult, PRContext, ReviewDecision

BASE = "a" * 40
HEAD = "b" * 40
OTHER = "c" * 40
REPO = "owner/repo"


@pytest.fixture(scope="module")
def private_key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def contents(text: str) -> dict[str, Any]:
    data = text.encode()
    return {
        "type": "file",
        "encoding": "base64",
        "size": len(data),
        "sha": hashlib.sha1(
            f"blob {len(data)}\0".encode() + data, usedforsecurity=False
        ).hexdigest(),
        "content": base64.b64encode(data).decode(),
    }


class FakeGitHub:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.head = HEAD
        self.files: list[dict[str, Any]] = [
            {"filename": "module.py", "status": "modified", "patch": "@@ -1 +1 @@\n-x = 1\n+x = 2"}
        ]
        self.body = (
            "Description: Change.\nSpec: Update x.\nChange Type: modification_of_existing_behavior"
        )
        self.snapshots = {
            ("module.py", BASE): "x = 1\n",
            ("module.py", HEAD): "x = 2\n",
            ("pyproject.toml", BASE): "[tool.pytest.ini_options]\n",
        }
        self.checks: list[dict[str, Any]] = []
        self.comments: list[dict[str, Any]] = []
        self.fail_comment_once = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path.endswith("/installation"):
            return httpx.Response(200, json={"id": 7})
        if path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "installation-secret",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        assert request.headers["Authorization"] == "Bearer installation-secret"
        if path.endswith("/pulls/1"):
            return httpx.Response(
                200,
                json={
                    "head": {"sha": self.head, "repo": {"full_name": REPO}},
                    "base": {"sha": BASE},
                    "user": {"login": "trusted-author"},
                    "title": "Change",
                    "body": self.body,
                    "changed_files": len(self.files),
                    "state": "open",
                },
            )
        if "/compare/" in path:
            return httpx.Response(
                200, json={"merge_base_commit": {"sha": BASE}, "files": self.files}
            )
        if "/git/trees/" in path:
            revision = path.rsplit("/", 1)[1]
            return httpx.Response(
                200,
                json={
                    "truncated": False,
                    "tree": [
                        {
                            "path": name,
                            "mode": "100644",
                            "type": "blob",
                            "sha": contents(value)["sha"],
                        }
                        for (name, sha), value in self.snapshots.items()
                        if sha == revision
                    ],
                },
            )
        if "/contents/" in path:
            filename = path.split("/contents/")[1]
            key = (filename, request.url.params["ref"])
            if key in self.snapshots:
                return httpx.Response(200, json=contents(self.snapshots[key]))
            return httpx.Response(404, json={"message": "not found"})
        if path.endswith("/issues/42"):
            return httpx.Response(200, json={"body": "Spec: Linked specification."})
        if path.endswith("/check-runs") and request.method == "GET":
            return httpx.Response(
                200, json={"total_count": len(self.checks), "check_runs": self.checks}
            )
        if path.endswith("/reviews") and request.method == "GET":
            return httpx.Response(200, json=[])
        if path.endswith("/comments") and request.method == "GET":
            return httpx.Response(200, json=self.comments if "/issues/" in path else [])
        data = json.loads(request.content)
        if path.endswith("/check-runs") and request.method == "POST":
            self.checks.append({**data, "id": 11, "app": {"id": 123}})
            return httpx.Response(201, json=self.checks[-1])
        if "/check-runs/" in path and request.method == "PATCH":
            self.checks[0].update(data)
            if data.get("status") == "in_progress":
                self.checks[0]["conclusion"] = None
            return httpx.Response(200, json=self.checks[0])
        if path.endswith("/comments") and request.method == "POST":
            self.comments.append({**data, "id": 12, "performed_via_github_app": {"id": 123}})
            if self.fail_comment_once:
                self.fail_comment_once = False
                raise httpx.ReadTimeout("response lost", request=request)
            return httpx.Response(201, json=self.comments[-1])
        if "/issues/comments/" in path and request.method == "PATCH":
            self.comments[0].update(data)
            return httpx.Response(200, json=self.comments[0])
        raise AssertionError(f"Unexpected API route {request.method} {path}")


def context() -> PRContext:
    return PRContext(
        repository=REPO,
        pr_number=1,
        base_sha=BASE,
        head_sha=HEAD,
        merge_base_sha=BASE,
        title="Change",
        body="Description: Change.\nSpec: Update x.\nChange Type: modification_of_existing_behavior",
        files=[], author="trusted-author", head_repository=REPO,
    )


def decision(value: Decision = Decision.PASS) -> ReviewDecision:
    return ReviewDecision(decision=value, gates=[GateResult(gate="syntax")])


def test_jwt_signature_and_claims(private_key: str) -> None:
    github = GitHubClient("123", private_key, httpx.AsyncClient(trust_env=False))
    parts = github.app_jwt().split(".")
    header, claims = (
        json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))) for part in parts[:2]
    )
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert claims["iss"] == "123"
    assert int(time.time()) - 61 <= claims["iat"] <= int(time.time()) - 59
    assert 530 <= claims["exp"] - time.time() <= 541
    key = serialization.load_pem_private_key(private_key.encode(), None)
    key.public_key().verify(
        base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4)),
        ".".join(parts[:2]).encode(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


async def test_fetch_pinned_snapshots_and_cached_token(private_key: str) -> None:
    fake = FakeGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        result = await github.fetch_context(REPO, 1, HEAD)
        assert result.author == "trusted-author"
        assert result.head_repository == REPO
        assert result.files[0].before == "x = 1\n"
        assert result.files[0].after == "x = 2\n"
        assert result.files[0].added_lines == [1]
        assert "+x = 2" in result.base_diff
        assert "pyproject.toml" in result.config_files
        await github.current_head(REPO, 1)
    assert len([r for r in fake.requests if r.url.path.endswith("/access_tokens")]) == 1
    assert all(
        r.url.params["ref"] in {BASE, HEAD} for r in fake.requests if "/contents/" in r.url.path
    )
    assert all(r.headers["X-GitHub-Api-Version"] == "2022-11-28" for r in fake.requests)
    token_request = next(r for r in fake.requests if r.url.path.endswith("/access_tokens"))
    assert json.loads(token_request.content) == {"repositories": ["repo"]}


async def test_stale_head_rejected_without_fetch_or_publish(private_key: str) -> None:
    fake = FakeGitHub()
    fake.head = OTHER
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        with pytest.raises(StaleHeadError):
            await github.fetch_context(REPO, 1, HEAD)
        with pytest.raises(StaleHeadError):
            await github.publish("run", context(), decision())
    assert not fake.checks and not fake.comments
    assert not any("/compare/" in r.url.path for r in fake.requests)


@pytest.mark.parametrize(
    "value,conclusion",
    [(Decision.PASS, "success"), (Decision.BLOCK, "failure"), (Decision.HUMAN, "failure")],
)
async def test_publish_idempotent_check_and_comment(
    private_key: str, value: Decision, conclusion: str
) -> None:
    fake = FakeGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        first = await github.publish("run-1", context(), decision(value))
        second = await github.publish("run-1", context(), decision(value))
    assert first == second == {"check_id": 11, "comment_id": 12}
    assert len(fake.checks) == len(fake.comments) == 1
    assert fake.checks[0]["conclusion"] == conclusion
    assert fake.checks[0]["head_sha"] == HEAD
    assert "Security and bug findings" in fake.comments[0]["body"]


async def test_lost_post_response_reconciles_on_job_retry(private_key: str) -> None:
    fake = FakeGitHub()
    fake.fail_comment_once = True
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        with pytest.raises(GitHubError, match="transport"):
            await github.publish("run", context(), decision())
        await github.publish("run", context(), decision())
    assert len(fake.checks) == len(fake.comments) == 1
    assert (
        len([r for r in fake.requests if r.method == "POST" and r.url.path.endswith("/comments")])
        == 1
    )


@pytest.mark.parametrize(
    "bad", ["missing_patch", "file_cap", "oversized", "missing_file", "unsafe_path"]
)
async def test_incomplete_or_unsafe_fetch_fails_closed(private_key: str, bad: str) -> None:
    fake = FakeGitHub()
    if bad == "missing_patch":
        del fake.files[0]["patch"]
    elif bad == "file_cap":
        fake.files *= 300
    elif bad == "oversized":
        fake.snapshots[("module.py", HEAD)] = "a" * 512_001
    elif bad == "missing_file":
        del fake.snapshots[("module.py", HEAD)]
    else:
        fake.files[0]["filename"] = "../escape.py"
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        with pytest.raises(GitHubError):
            await GitHubClient("123", private_key, client).fetch_context(REPO, 1, HEAD)


async def test_deleted_and_renamed_files_use_correct_pinned_path(private_key: str) -> None:
    fake = FakeGitHub()
    fake.files = [
        {"filename": "deleted.py", "status": "removed", "patch": "-old"},
        {"filename": "new.py", "previous_filename": "old.py", "status": "renamed", "patch": ""},
    ]
    fake.snapshots = {
        ("deleted.py", BASE): "old\n",
        ("old.py", BASE): "renamed\n",
        ("new.py", HEAD): "renamed\n",
    }
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        result = await GitHubClient("123", private_key, client).fetch_context(REPO, 1, HEAD)
    assert result.files[0].after == ""
    assert result.files[1].before == result.files[1].after == "renamed\n"
    assert result.files[1].previous_path == "old.py"
    assert "a/old.py" in result.base_diff and "b/new.py" in result.base_diff


@pytest.mark.parametrize(
    "reference,linked",
    [
        ("#42", True),
        ("https://github.com/owner/repo/issues/42", True),
        ("https://github.com/evil/repo/issues/42", False),
    ],
)
async def test_linked_spec_only_explicit_same_repo_issue(
    private_key: str, reference: str, linked: bool
) -> None:
    fake = FakeGitHub()
    fake.body += f"\nRelated Issue: {reference}"
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        result = await GitHubClient("123", private_key, client).fetch_context(REPO, 1, HEAD)
    assert bool(result.linked_spec) == linked


async def test_get_retry_bounded_and_errors_redacted(private_key: str) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, json={"token": "super-secret"})

    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(handler)
    ) as client:
        with pytest.raises(GitHubError) as error:
            await GitHubClient("123", private_key, client).current_head(REPO, 1)
    assert calls == 3
    assert "super-secret" not in str(error.value)


async def test_comment_marker_from_wrong_app_cannot_be_updated(private_key: str) -> None:
    fake = FakeGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        await github.publish("run", context(), decision())
        fake.comments[0]["performed_via_github_app"] = {"id": 999}
        with pytest.raises(StaleHeadError):
            await github.publish("run", context(), decision())
        updated = await github.fetch_context(REPO, 1, HEAD)
        await github.publish("run", updated, decision())
    assert len(fake.comments) == 2
    assert not any(r.method == "PATCH" and "/issues/comments/" in r.url.path for r in fake.requests)
    listing = [r for r in fake.requests if r.method == "GET" and r.url.path.endswith("/check-runs")]
    assert all(r.url.params["filter"] == "all" for r in listing)


async def test_comment_mentions_and_controls_sanitized(private_key: str) -> None:
    fake = FakeGitHub()
    result = ReviewDecision(
        decision=Decision.BLOCK,
        gates=[
            GateResult(gate="test", decision=Decision.BLOCK, reasons=["@everyone\x00danger\u202e"])
        ],
    )
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        await GitHubClient("123", private_key, client).publish("run", context(), result)
    body = fake.comments[0]["body"]
    assert "@everyone" not in body and "\x00" not in body and "\u202e" not in body


async def test_missing_terminal_newline_does_not_hide_added_skip(private_key: str) -> None:
    from pr_review.analysis import analyze_test_diff

    fake = FakeGitHub()
    fake.files = [{"filename": "test_module.py", "status": "modified", "patch": "nonempty"}]
    fake.snapshots = {
        ("test_module.py", BASE): "def test_x():\n    pass",
        ("test_module.py", HEAD): "def test_x():\n    pytest.skip()",
    }
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        result = await GitHubClient("123", private_key, client).fetch_context(REPO, 1, HEAD)
    assert "+    pytest.skip()" in result.files[0].patch.splitlines()
    assert any(item.kind == "skipped_or_focused_test" for item in analyze_test_diff(result.files))


@pytest.mark.parametrize("mutation", ["symlink", "truncated", "blob_mismatch", "config_symlink"])
async def test_git_tree_identity_and_regular_file_modes_enforced(
    private_key: str, mutation: str
) -> None:
    fake = FakeGitHub()

    def handler(request: httpx.Request) -> httpx.Response:
        response = fake(request)
        data = response.json()
        if "/git/trees/" in request.url.path:
            if mutation == "truncated":
                data["truncated"] = True
            if mutation in {"symlink", "config_symlink"}:
                for item in data["tree"]:
                    if item["path"] == (
                        "pyproject.toml" if mutation == "config_symlink" else "module.py"
                    ):
                        item["mode"] = "120000"
            if mutation == "blob_mismatch":
                for item in data["tree"]:
                    item["sha"] = OTHER
            return httpx.Response(200, json=data)
        return response

    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(handler)
    ) as client:
        with pytest.raises(GitHubError):
            await GitHubClient("123", private_key, client).fetch_context(REPO, 1, HEAD)


async def test_base_change_before_publish_rejects_stored_review(private_key):
    fake = FakeGitHub()

    def moved_base(request):
        response = fake(request)
        if request.url.path.endswith("/pulls/1"):
            data = response.json()
            data["base"]["sha"] = OTHER
            return httpx.Response(200, json=data)
        return response

    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(moved_base)
    ) as client:
        github = GitHubClient("123", private_key, client)
        with pytest.raises(StaleHeadError):
            await github.publish("run", context(), decision())
    assert not fake.checks and not fake.comments


class SnapshotGitHub(FakeGitHub):
    def __init__(self) -> None:
        super().__init__()
        self.snapshot_files: dict[str, tuple[bytes, str]] = {
            "module.py": (b"from dependency import value\n", "100644"),
            "dependency.py": (b"value = 7\n", "100644"),
            "tests/test_module.py": (
                b"from dependency import value\nassert value == 7\n",
                "100644",
            ),
            "assets/logo.png": (b"\x89PNG\x00\xff\xfe", "100644"),
            "scripts/check": (b"#!/bin/sh\nexit 0\n", "100755"),
        }
        self.reverse_tree = False
        self.mutation = ""
        self.pr_reads = 0

    @staticmethod
    def blob_sha(raw: bytes) -> str:
        return hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/pulls/1"):
            self.pr_reads += 1
            if self.pr_reads > 1 and self.mutation == "moved_head":
                self.head = OTHER
            if self.mutation == "moved_base":
                self.requests.append(request)
                return httpx.Response(
                    200, json={"head": {"sha": HEAD}, "base": {"sha": OTHER}, "state": "open"}
                )
        if "/git/trees/" in path:
            self.requests.append(request)
            assert path.endswith(getattr(self, "expected_tree_revision", HEAD))
            entries: dict[str, dict[str, Any]] = {}
            for name, (raw, mode) in self.snapshot_files.items():
                parts = name.split("/")
                for index in range(1, len(parts)):
                    directory = "/".join(parts[:index])
                    entries[directory] = {
                        "path": directory,
                        "mode": "040000",
                        "type": "tree",
                        "sha": BASE,
                    }
                entries[name] = {
                    "path": name,
                    "mode": mode,
                    "type": "blob",
                    "sha": self.blob_sha(raw),
                    "size": len(raw),
                }
            records = list(entries.values())
            if self.reverse_tree:
                records.reverse()
            if self.mutation == "duplicate":
                records.append(records[0])
            if self.mutation == "submodule":
                records.append(
                    {"path": "dependency", "mode": "160000", "type": "commit", "sha": OTHER}
                )
            if self.mutation == "missing_parent":
                records = [entry for entry in records if entry["type"] != "tree"]
            if self.mutation == "oversized_file":
                next(entry for entry in records if entry["type"] == "blob")["size"] = 512_001
            if self.mutation == "too_many_files":
                records = [
                    {
                        "path": f"file_{index}",
                        "type": "blob",
                        "mode": "100644",
                        "sha": OTHER,
                        "size": 1,
                    }
                    for index in range(2001)
                ]
            if self.mutation == "too_many_bytes":
                records = [
                    {
                        "path": f"file_{index}",
                        "type": "blob",
                        "mode": "100644",
                        "sha": OTHER,
                        "size": 500_000,
                    }
                    for index in range(41)
                ]
            return httpx.Response(
                200, json={"truncated": self.mutation == "truncated", "tree": records}
            )
        if "/git/blobs/" in path:
            self.requests.append(request)
            blob_sha = path.rsplit("/", 1)[1]
            raw = next(
                raw for raw, _mode in self.snapshot_files.values() if self.blob_sha(raw) == blob_sha
            )
            data = {
                "sha": blob_sha,
                "encoding": "base64",
                "size": len(raw),
                "content": base64.b64encode(raw).decode(),
            }
            if self.mutation == "wrong_blob":
                data["content"] = base64.b64encode(b"x" * len(raw)).decode()
            if self.mutation == "bad_base64":
                data["content"] = "!invalid!"
            return httpx.Response(200, json=data)
        return super().__call__(request)


async def test_export_full_snapshot_includes_unchanged_files_and_binary(private_key: str) -> None:
    from pr_review.execution_models import snapshot_digest

    fake = SnapshotGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        snapshot = await GitHubClient("123", private_key, client).export_snapshot(context())
    by_path = {item.path: item for item in snapshot.files}
    assert set(by_path) == set(fake.snapshot_files)
    assert base64.b64decode(by_path["dependency.py"].content_base64) == b"value = 7\n"
    assert base64.b64decode(by_path["assets/logo.png"].content_base64) == b"\x89PNG\x00\xff\xfe"
    assert by_path["scripts/check"].executable and not by_path["module.py"].executable
    assert snapshot.digest == snapshot_digest(snapshot.files)
    assert snapshot.head_sha == HEAD and snapshot.repository == REPO
    assert "installation-secret" not in snapshot.model_dump_json()
    assert fake.pr_reads == 2


async def test_export_snapshot_digest_stable_across_tree_order(private_key: str) -> None:
    fake = SnapshotGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        first = await github.export_snapshot(context())
        fake.reverse_tree = True
        second = await github.export_snapshot(context())
    assert first == second


@pytest.mark.parametrize(
    "mutation",
    [
        "wrong_blob",
        "bad_base64",
        "truncated",
        "duplicate",
        "submodule",
        "missing_parent",
        "oversized_file",
        "too_many_files",
        "too_many_bytes",
        "moved_head",
        "moved_base",
    ],
)
async def test_export_snapshot_rejects_incomplete_unsafe_or_stale_data(
    private_key: str, mutation: str
) -> None:
    fake = SnapshotGitHub()
    fake.mutation = mutation
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        with pytest.raises(GitHubError):
            await GitHubClient("123", private_key, client).export_snapshot(context())
    if mutation in {
        "truncated",
        "duplicate",
        "submodule",
        "missing_parent",
        "oversized_file",
        "too_many_files",
        "too_many_bytes",
        "moved_base",
    }:
        assert not any("/git/blobs/" in request.url.path for request in fake.requests)


@pytest.mark.parametrize(
    "path,mode",
    [
        ("shortcut", "120000"),
        ("../escape", "100644"),
        (".git/config", "100644"),
        (".GIT/config", "100644"),
    ],
)
async def test_export_snapshot_rejects_links_and_unsafe_paths(
    private_key: str, path: str, mode: str
) -> None:
    fake = SnapshotGitHub()
    fake.snapshot_files[path] = (b"target", mode)
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        with pytest.raises(GitHubError):
            await GitHubClient("123", private_key, client).export_snapshot(context())
    assert not any("/git/blobs/" in request.url.path for request in fake.requests)


@pytest.mark.parametrize(
    "field,value", [("author", "different-user"), ("head_repository", "someone/fork")]
)
async def test_export_snapshot_revalidates_trusted_author_and_origin(
    private_key: str, field: str, value: str
) -> None:
    fake = SnapshotGitHub()
    snapshot_context = context().model_copy(update={field: value})
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        with pytest.raises(StaleHeadError, match="identity"):
            await GitHubClient("123", private_key, client).export_snapshot(snapshot_context)
    assert not any("/git/trees/" in request.url.path for request in fake.requests)


async def test_fetch_missing_author_and_head_repository_remain_unknown(private_key: str) -> None:
    fake = FakeGitHub()

    def handler(request: httpx.Request) -> httpx.Response:
        response = fake(request)
        if request.url.path.endswith("/pulls/1"):
            data = response.json()
            data.pop("user", None)
            data["head"].pop("repo", None)
            return httpx.Response(200, json=data)
        return response

    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(handler)
    ) as client:
        result = await GitHubClient("123", private_key, client).fetch_context(REPO, 1, HEAD)
    assert result.author is None and result.head_repository is None


async def test_export_snapshot_rechecks_trusted_identity_after_blob_transfer(
    private_key: str,
) -> None:
    fake = SnapshotGitHub()

    def handler(request: httpx.Request) -> httpx.Response:
        response = fake(request)
        if request.url.path.endswith("/pulls/1") and fake.pr_reads > 1:
            data = response.json()
            data["head"]["repo"] = {"full_name": "someone/fork"}
            return httpx.Response(200, json=data)
        return response

    snapshot_context = context().model_copy(
        update={"author": "trusted-author", "head_repository": REPO}
    )
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(handler)
    ) as client:
        with pytest.raises(StaleHeadError, match="identity"):
            await GitHubClient("123", private_key, client).export_snapshot(snapshot_context)
    assert any("/git/blobs/" in request.url.path for request in fake.requests)


class IncrementalGitHub(FakeGitHub):
    def __init__(self, mode: str = "ancestor") -> None:
        super().__init__()
        self.mode = mode
        self.snapshots.update({
            ("module.py", OTHER): "x = 2\n",
            ("second.py", BASE): "y = 0\n",
            ("second.py", OTHER): "y = 0\n",
            ("second.py", HEAD): "y = 1\n",
        })
        self.files.append({"filename": "second.py", "status": "modified", "patch": "diff"})
        self.delta = [{"filename": "second.py", "status": "modified", "patch": "diff"}]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith(f"/compare/{OTHER}...{HEAD}"):
            self.requests.append(request)
            if self.mode == "missing":
                return httpx.Response(404, json={})
            return httpx.Response(200, json={
                "merge_base_commit": {"sha": OTHER if self.mode == "ancestor" else BASE},
                "files": self.delta,
            })
        if request.method == "GET" and path.endswith("/issues/1/comments"):
            self.requests.append(request)
            page = int(request.url.params["page"])
            count = 100 if page == 1 else 1
            return httpx.Response(200, json=[
                {"id": (page - 1) * 100 + i, "user": {"login": "reviewer"},
                 "body": "Please check this", "created_at": "2026-01-01T00:00:00Z"}
                for i in range(count)
            ])
        if path.endswith("/pulls/1/reviews"):
            self.requests.append(request)
            return httpx.Response(200, json=[
                {"id": 200, "body": "Review summary", "state": "CHANGES_REQUESTED",
                 "user": {"login": "reviewer"}, "submitted_at": "2026-01-01T00:01:00Z"}
            ])
        if path.endswith("/pulls/1/comments"):
            self.requests.append(request)
            return httpx.Response(200, json=[
                {"id": 201, "body": "Inline note", "path": "second.py", "line": 1,
                 "commit_id": HEAD, "user": {"login": "reviewer"},
                 "created_at": "2026-01-01T00:02:00Z", "in_reply_to_id": 199}
            ])
        return super().__call__(request)


async def test_incremental_delta_and_pr_comment_pagination(private_key: str) -> None:
    fake = IncrementalGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        ctx = await github.fetch_context(
            REPO, 1, HEAD, previous_head=OTHER, previous_base=BASE, previous_fingerprint=(await github.review_identity(REPO, 1))[2],
        )
    assert ctx.review_base_sha == OTHER
    assert {file.path for file in ctx.files} == {"module.py", "second.py"}
    view = ctx.model_review_context()
    assert [file.path for file in view.files] == ["second.py"]
    assert view.files[0].before == "y = 0\n"
    assert "module.py" not in view.base_diff
    assert view.review_files is None
    assert len(view.comments) == 103
    assert view.comments[-2].state == "CHANGES_REQUESTED"
    assert view.comments[-1].in_reply_to_id == 199
    assert view.comments[-1].path == "second.py"


@pytest.mark.parametrize("mode,prior_base", [("missing", BASE), ("diverged", BASE), ("ancestor", OTHER)])
async def test_incremental_falls_back_to_full_on_rebase_or_base_move(
    private_key: str, mode: str, prior_base: str
) -> None:
    fake = IncrementalGitHub(mode)
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        ctx = await github.fetch_context(
            REPO, 1, HEAD, previous_head=OTHER, previous_base=prior_base,
            previous_fingerprint=(await github.review_identity(REPO, 1))[2],
        )
    assert ctx.review_base_sha is None
    assert ctx.review_files is None
    assert len(ctx.model_review_context().files) == 2


async def test_incremental_comment_overflow_fails_closed(private_key: str) -> None:
    from pr_review import github as adapter
    fake = IncrementalGitHub()
    old = adapter.MAX_COMMENT_BYTES
    adapter.MAX_COMMENT_BYTES = 100
    try:
        async with httpx.AsyncClient(
            base_url="https://api.github.com", transport=httpx.MockTransport(fake)
        ) as client:
            with pytest.raises(GitHubError, match="discussion exceeds"):
                await GitHubClient("123", private_key, client).fetch_context(REPO, 1, HEAD)
    finally:
        adapter.MAX_COMMENT_BYTES = old


async def test_context_fingerprint_tracks_changes_excludes_own_report(private_key: str) -> None:
    fake = FakeGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        ctx = await github.fetch_context(REPO, 1, HEAD)
        original = ctx.discussion_fingerprint()
        await github.publish("run", ctx, decision())
        assert (await github.review_identity(REPO, 1))[2] == original
        fake.comments.append({"id": 90, "body": "Please review"})
        added = (await github.review_identity(REPO, 1))[2]
        assert added != original
        fake.comments[-1]["body"] = "New requirement"
        assert (await github.review_identity(REPO, 1))[2] != added
        fake.comments.pop()
        assert (await github.review_identity(REPO, 1))[2] == original
        fake.body += "\nNew requirement"
        assert (await github.review_identity(REPO, 1))[2] != original


async def test_comment_publish_failure_cannot_create_success_check(private_key: str) -> None:
    fake = FakeGitHub()
    fake.fail_comment_once = True
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        with pytest.raises(GitHubError):
            await github.publish("run", context(), decision())
        assert not fake.checks
        await github.publish("run", context(), decision())
        assert fake.checks[0]["conclusion"] == "success"
        assert fake.checks[0]["external_id"].endswith(
            f":{BASE}:{context().discussion_fingerprint()}"
        )


async def test_pending_supersedes_existing_success_and_reconciles_check(private_key: str) -> None:
    fake = FakeGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        original = await github.fetch_context(REPO, 1, HEAD)
        await github.publish("first", original, decision())
        assert fake.checks[0]["conclusion"] == "success"
        fake.body += "\nChanged requirement"
        head, base, fingerprint = await github.review_identity(REPO, 1)
        pending = await github.mark_pending(REPO, 1, head, base, fingerprint)
        assert pending == 11 and len(fake.checks) == 1
        assert fake.checks[0]["status"] == "in_progress"
        assert fake.checks[0]["conclusion"] is None
        assert fake.checks[0]["external_id"].endswith(fingerprint)
        with pytest.raises(StaleHeadError):
            await github.publish("first", original, decision())
        assert fake.checks[0]["status"] == "in_progress"
        updated = await github.fetch_context(REPO, 1, HEAD)
        await github.publish("second", updated, decision(Decision.HUMAN))
        assert fake.checks[0]["status"] == "completed"
        assert fake.checks[0]["conclusion"] == "failure"


async def test_first_pending_check_is_on_exact_head(private_key: str) -> None:
    fake = FakeGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        head, base, fingerprint = await github.review_identity(REPO, 1)
        assert await github.mark_pending(REPO, 1, head, base, fingerprint) == 11
        assert fake.checks[0]["head_sha"] == HEAD
        assert fake.checks[0]["status"] == "in_progress"
        assert await github.mark_pending(REPO, 1, head, base, fingerprint) == 11
        assert len(fake.checks) == 1


async def test_exact_owned_pass_withdrawal_does_not_touch_newer_or_foreign_check(private_key):
    fake = FakeGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        github = GitHubClient("123", private_key, client)
        original = await github.fetch_context(REPO, 1, HEAD)
        await github.publish("first", original, decision())
        fingerprint = original.discussion_fingerprint()
        fake.checks.append({**fake.checks[0], "id": 55, "app": {"id": 999}})
        await github.withdraw_pass(REPO, 1, HEAD, BASE, "a"*64)
        assert fake.checks[0]["conclusion"] == "success"
        await github.withdraw_pass(REPO, 1, HEAD, BASE, fingerprint)
        assert fake.checks[0]["conclusion"] == "failure"
        assert fake.checks[1]["conclusion"] == "success"
        fake.body += "\nNew discussion"
        revised = await github.fetch_context(REPO, 1, HEAD)
        await github.publish("next", revised, decision())
        await github.withdraw_pass(REPO, 1, HEAD, BASE, fingerprint)
        assert fake.checks[0]["conclusion"] == "success"


async def test_graph_snapshot_uses_exact_incremental_preimage(private_key: str) -> None:
    fake = SnapshotGitHub()
    fake.expected_tree_revision = "d" * 40
    ctx = context().model_copy(update={"review_base_sha": "d" * 40})
    async with httpx.AsyncClient(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake)
    ) as client:
        snapshot = await GitHubClient("123", private_key, client).export_snapshot(ctx, preimage=True)
    assert snapshot.head_sha == "d" * 40
    assert any("/git/trees/" + "d" * 40 in request.url.path for request in fake.requests)
    assert fake.pr_reads == 2
