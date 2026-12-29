"""Bounded GitHub REST adapter; repository contents are data and are never executed.

Uses the documented 2022-11-28 REST contract. HTTP clients must target a trusted
GitHub API origin (including GitHub Enterprise); API response URLs are never followed.
POSTs are never blindly retried: callers retry the job, reconciling external IDs first.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import difflib
import hashlib
import json
import re
import time
import unicodedata
from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pr_review.analysis import ignored_reason
from pr_review.execution_models import RepositorySnapshot, SnapshotFile, snapshot_digest
from pr_review.models import (
    ChangedFile,
    Decision,
    PRComment,
    PRContext,
    ReviewDecision,
    discussion_fingerprint,
    run_key,
)

MAX_FILE_BYTES = 512_000
MAX_CONTEXT_BYTES = 4_000_000
MAX_RESPONSE_BYTES = 8_000_000
MAX_COMMENT_BYTES = 64_000
MAX_SNAPSHOT_FILES = 2_000
MAX_SNAPSHOT_BYTES = 20_000_000
SHA = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CONFIG_PATHS = (
    "Makefile",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "pytest.ini",
    "setup.cfg",
    "tox.ini",
    "tsconfig.json",
    ".coveragerc",
)
BINARY_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".woff",
    ".woff2",
    ".mp4",
    ".webp",
    ".ttf",
    ".exe",
    ".so",
}


class GitHubError(RuntimeError):
    """Safe-to-log, fail-closed GitHub failure; never includes response bodies/tokens."""


class StaleHeadError(GitHubError):
    """The PR moved since the job was submitted; this run must be cancelled."""


def _sha(value: Any) -> str:
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise GitHubError("Invalid commit identity in GitHub response")
    return value


def _path(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 1024
        or value.startswith("/")
        or "\\" in value
        or any(part in {"", ".", ".."} for part in value.split("/"))
        or any(ord(char) < 32 for char in value)
    ):
        raise GitHubError("Unsafe repository path")
    return value


def _diff(path: str, before: str, after: str) -> str:
    # difflib preserves a missing terminal newline but does not insert Git's
    # marker. Joining those records directly merges a removal and an addition,
    # hiding the added line from deterministic weakening/coverage analyzers.
    records = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
    )
    return "".join(
        record if record.endswith("\n") else record + "\n\\ No newline at end of file\n"
        for record in records
    )


def _added_lines(before: str, after: str) -> list[int]:
    result: list[int] = []
    for tag, _i, _j, start, end in difflib.SequenceMatcher(
        a=before.splitlines(), b=after.splitlines(), autojunk=True
    ).get_opcodes():
        if tag in {"insert", "replace"}:
            result.extend(range(start + 1, end + 1))
    return result


class GitHubClient:
    """GitHub App authentication, authoritative PR context, idempotent publication.

    private_key accepts PEM text, a PEM file path, or base64-encoded PEM. Installation
    IDs always come from GitHub, never from the workflow. Token caches are per repo.
    Only one service worker may publish a given run; external IDs are reconciliation
    keys, not a GitHub uniqueness constraint. The service queue enforces ownership.
    """

    def __init__(
        self,
        app_id: str,
        private_key: str,
        client: httpx.AsyncClient,
        api_version: str = "2022-11-28",
    ) -> None:
        self.app_id = app_id
        self.client = client
        self.api_version = api_version
        try:
            if "-----BEGIN" in private_key:
                pem = private_key.encode()
            elif len(private_key) < 4096 and Path(private_key).is_file():
                pem = Path(private_key).read_bytes()
            else:
                pem = base64.b64decode(private_key, validate=True)
            key = serialization.load_pem_private_key(pem, password=None)
            if not isinstance(key, rsa.RSAPrivateKey):
                raise ValueError("RSA key required")
            self.key = key
        except (ValueError, TypeError, OSError, binascii.Error) as exc:
            raise GitHubError("Invalid GitHub App RSA private key") from exc
        self._tokens: dict[str, tuple[str, float]] = {}
        self._auth_lock = asyncio.Lock()
        self._publish_lock = asyncio.Lock()

    def app_jwt(self) -> str:
        """RS256 JWT with backdated iat and a nine-minute expiration."""
        now = int(time.time())

        def encode(data: dict[str, Any]) -> bytes:
            return base64.urlsafe_b64encode(
                json.dumps(data, separators=(",", ":")).encode()
            ).rstrip(b"=")

        unsigned = (
            encode({"alg": "RS256", "typ": "JWT"})
            + b"."
            + encode({"iat": now - 60, "exp": now + 540, "iss": self.app_id})
        )
        signature = self.key.sign(unsigned, padding.PKCS1v15(), hashes.SHA256())
        return (unsigned + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")).decode()

    async def _request(
        self,
        method: str,
        path: str,
        token: str,
        *,
        params: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        allow_missing: bool = False,
    ) -> Any:
        attempts = 3 if method in {"GET", "PATCH"} else 1
        for attempt in range(attempts):
            try:
                async with self.client.stream(
                    method,
                    path,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": self.api_version,
                    },
                    params=params,
                    json=payload,
                    timeout=30,
                    follow_redirects=False,
                ) as response:
                    if response.status_code == 404 and allow_missing:
                        return None
                    if response.status_code in {429, 502, 503, 504} and attempt + 1 < attempts:
                        await asyncio.sleep(0.1 * (2**attempt))
                        continue
                    if not 200 <= response.status_code < 300:
                        raise GitHubError(f"GitHub {method} failed (HTTP {response.status_code})")
                    chunks = bytearray()
                    async for chunk in response.aiter_bytes():
                        chunks.extend(chunk)
                        if len(chunks) > MAX_RESPONSE_BYTES:
                            raise GitHubError("GitHub response exceeds size limit")
                    try:
                        return json.loads(chunks)
                    except (ValueError, UnicodeDecodeError) as exc:
                        raise GitHubError("GitHub returned invalid JSON") from exc
            except httpx.TransportError as exc:
                if attempt + 1 == attempts:
                    raise GitHubError("GitHub transport failed") from exc
                await asyncio.sleep(0.1 * (2**attempt))
        raise GitHubError("GitHub request exhausted retries")

    async def _token(self, repository: str) -> str:
        if not REPOSITORY.fullmatch(repository) or any(
            part in {".", ".."} for part in repository.split("/")
        ):
            raise GitHubError("Invalid repository identity")
        async with self._auth_lock:
            cached = self._tokens.get(repository)
            if cached and cached[1] > time.time() + 120:
                return cached[0]
            jwt = self.app_jwt()
            installation = await self._request("GET", f"/repos/{repository}/installation", jwt)
            installation_id = installation.get("id")
            if not isinstance(installation_id, int) or installation_id <= 0:
                raise GitHubError("Invalid GitHub installation")
            data = await self._request(
                "POST",
                f"/app/installations/{installation_id}/access_tokens",
                jwt,
                payload={"repositories": [repository.split("/")[1]]},
            )
            try:
                expires = datetime.fromisoformat(
                    data["expires_at"].replace("Z", "+00:00")
                ).timestamp()
                token = data["token"]
                if not isinstance(token, str) or not token or expires <= time.time() + 120:
                    raise ValueError("Invalid token")
            except (KeyError, ValueError, TypeError) as exc:
                raise GitHubError("Invalid installation token response") from exc
            self._tokens[repository] = (token, expires)
            return token

    async def _pr(self, repository: str, pr_number: int) -> dict[str, Any]:
        if pr_number <= 0:
            raise GitHubError("Invalid PR number")
        token = await self._token(repository)
        result: dict[str, Any] = await self._request(
            "GET", f"/repos/{repository}/pulls/{pr_number}", token
        )
        return result

    async def current_identity(self, repository: str, pr_number: int) -> tuple[str, str]:
        pr = await self._pr(repository, pr_number)
        return _sha(pr["head"]["sha"]), _sha(pr["base"]["sha"])

    async def review_identity(self, repository: str, number: int) -> tuple[str, str, str]:
        pr = await self._pr(repository, number)
        if pr.get("state", "open") != "open":
            raise StaleHeadError("PR is closed")
        token = await self._token(repository)
        body, linked_spec, comments = await self._discussion(repository, number, pr, token)
        return _sha(pr["head"]["sha"]), _sha(pr["base"]["sha"]), discussion_fingerprint(
            pr.get("title", ""), body, linked_spec, bool(pr.get("draft", False)),
            (pr.get("user") or {}).get("login"),
            (pr.get("head", {}).get("repo") or {}).get("full_name"), comments,
        )

    async def current_head(self, repository: str, pr_number: int) -> str:
        head, _ = await self.current_identity(repository, pr_number)
        return head

    async def _compare(self, repository: str, base: str, head: str, token: str) -> dict[str, Any]:
        data: dict[str, Any] = await self._request(
            "GET", f"/repos/{repository}/compare/{base}...{head}", token, params={"per_page": 1}
        )
        files = data.get("files")
        if not isinstance(files, list) or len(files) >= 300:
            raise GitHubError("Comparison is incomplete or at GitHub's 300-file cap")
        return data

    async def _content(
        self,
        repository: str,
        path: str,
        sha: str,
        token: str,
        *,
        optional: bool = False,
        expected_blob: str | None = None,
    ) -> tuple[str, bool]:
        data = await self._request(
            "GET",
            f"/repos/{repository}/contents/{quote(_path(path), safe='/')}",
            token,
            params={"ref": _sha(sha)},
            allow_missing=optional,
        )
        if data is None:
            return "", False
        if (
            not isinstance(data, dict)
            or data.get("type") != "file"
            or data.get("encoding") != "base64"
            or data.get("size", MAX_FILE_BYTES + 1) > MAX_FILE_BYTES
        ):
            raise GitHubError("Repository file is unavailable, oversized, or not a regular file")
        try:
            raw = base64.b64decode("".join(data["content"].split()), validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise GitHubError("Invalid repository file encoding") from exc
        if len(raw) != data["size"] or len(raw) > MAX_FILE_BYTES:
            raise GitHubError("Repository content is truncated or oversized")
        blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()
        if expected_blob is not None and (
            data.get("sha") != expected_blob or blob != expected_blob
        ):
            raise GitHubError("Repository content does not match the pinned Git blob")
        try:
            return raw.decode("utf-8"), b"\x00" in raw
        except UnicodeDecodeError:
            return "", True

    async def export_snapshot(self, context: PRContext, *, preimage: bool = False) -> RepositorySnapshot:
        """Export every regular file at the head or exact model-review preimage.

        The snapshot head_sha field names the selected revision, not the live PR head.

        The snapshot contains data only, with no installation token or API URLs.
        Git blob identities are verified before transfer. Symlinks, submodules,
        unsafe paths, truncated trees, and repositories beyond the explicit limits
        fail closed. No archive is extracted and no repository code is executed.
        """
        repository, head = context.repository, _sha(context.head_sha)
        if not context.complete:
            raise GitHubError("Cannot export an incomplete review context")
        _sha(context.base_sha)

        async def verify_current() -> None:
            pr = await self._pr(repository, context.pr_number)
            if (
                _sha(pr["head"]["sha"]) != head
                or _sha(pr["base"]["sha"]) != context.base_sha
                or pr.get("state", "open") != "open"
                or (
                    context.author is not None
                    and (pr.get("user") or {}).get("login") != context.author
                )
                or (
                    context.head_repository is not None
                    and (pr.get("head", {}).get("repo") or {}).get("full_name")
                    != context.head_repository
                )
            ):
                raise StaleHeadError(
                    "PR head/base or trusted identity changed before snapshot execution"
                )

        await verify_current()
        revision = _sha(context.review_base_sha or context.merge_base_sha) if preimage else head
        token = await self._token(repository)
        tree = await self._request(
            "GET",
            f"/repos/{repository}/git/trees/{revision}",
            token,
            params={"recursive": "1"},
        )
        if (
            not isinstance(tree, dict)
            or tree.get("truncated") is not False
            or not isinstance(tree.get("tree"), list)
            or len(tree["tree"]) > 20_000
        ):
            raise GitHubError("Snapshot Git tree is incomplete or oversized")
        entries: dict[str, dict[str, Any]] = {}
        regular: list[tuple[str, dict[str, Any]]] = []
        expected_total = 0
        for item in tree["tree"]:
            if not isinstance(item, dict):
                raise GitHubError("Invalid snapshot tree entry")
            path = _path(item.get("path"))
            if path in entries or any(part.lower() == ".git" for part in path.split("/")):
                raise GitHubError("Duplicate or reserved snapshot path")
            entries[path] = item
            if item.get("type") == "tree" and item.get("mode") == "040000":
                continue
            if item.get("type") != "blob" or item.get("mode") not in {"100644", "100755"}:
                raise GitHubError("Snapshot contains a symlink, submodule, or non-regular file")
            _sha(item.get("sha"))
            size = item.get("size")
            if type(size) is not int or not 0 <= size <= MAX_FILE_BYTES:
                raise GitHubError("Snapshot file exceeds size limit or has invalid size")
            expected_total += size
            regular.append((path, item))
            if len(regular) > MAX_SNAPSHOT_FILES or expected_total > MAX_SNAPSHOT_BYTES:
                raise GitHubError("Snapshot exceeds the file-count or total-byte limit")
        for path in entries:
            parts = path.split("/")
            for index in range(1, len(parts)):
                ancestor = entries.get("/".join(parts[:index]))
                if (
                    ancestor is None
                    or ancestor.get("type") != "tree"
                    or ancestor.get("mode") != "040000"
                ):
                    raise GitHubError("Snapshot tree has a missing or non-directory ancestor")

        files: list[SnapshotFile] = []
        blobs: dict[str, bytes] = {}
        actual_total = 0
        for path, item in sorted(regular):
            blob_sha = _sha(item["sha"])
            raw = blobs.get(blob_sha)
            if raw is None:
                data = await self._request(
                    "GET",
                    f"/repos/{repository}/git/blobs/{blob_sha}",
                    token,
                )
                if (
                    not isinstance(data, dict)
                    or data.get("encoding") != "base64"
                    or data.get("sha") != blob_sha
                    or type(data.get("size")) is not int
                    or not 0 <= data["size"] <= MAX_FILE_BYTES
                    or not isinstance(data.get("content"), str)
                    or len(data["content"]) > MAX_FILE_BYTES * 2
                ):
                    raise GitHubError("Invalid or oversized snapshot blob response")
                try:
                    raw = base64.b64decode("".join(data["content"].split()), validate=True)
                except (ValueError, binascii.Error) as exc:
                    raise GitHubError("Invalid snapshot blob encoding") from exc
                actual_sha = hashlib.sha1(
                    f"blob {len(raw)}\0".encode() + raw,
                    usedforsecurity=False,
                ).hexdigest()
                if len(raw) != data["size"] or len(raw) > MAX_FILE_BYTES or actual_sha != blob_sha:
                    raise GitHubError("Snapshot blob does not match its immutable Git identity")
                blobs[blob_sha] = raw
            if len(raw) != item["size"]:
                raise GitHubError("Snapshot blob size disagrees with the immutable tree")
            actual_total += len(raw)
            if actual_total > MAX_SNAPSHOT_BYTES:
                raise GitHubError("Snapshot exceeds total-byte limit")
            files.append(
                SnapshotFile(
                    path=path,
                    content_base64=base64.b64encode(raw).decode("ascii"),
                    executable=item["mode"] == "100755",
                )
            )
        await verify_current()
        return RepositorySnapshot(
            repository=repository,
            head_sha=revision,
            files=files,
            digest=snapshot_digest(files),
        )

    async def fetch_context(
        self, repository: str, pr_number: int, expected_head: str,
        *, previous_head: str | None = None, previous_base: str | None = None,
        previous_fingerprint: str | None = None,
    ) -> PRContext:
        """Fetch bounded snapshots at immutable SHAs; reject stale and incomplete input.

        before/patch represent merge-base -> head, as GitHub's PR view does. base_diff
        is rebuilt from the union of both sides of a divergent branch, so it actually
        represents base SHA -> head SHA rather than GitHub compare's merge-base diff.
        A separately verified ancestor checkpoint narrows only model-visible review;
        deterministic PR-wide policy, syntax and regression tests still use full context.
        """
        pr = await self._pr(repository, pr_number)
        head, base = _sha(pr["head"]["sha"]), _sha(pr["base"]["sha"])
        if head != expected_head:
            raise StaleHeadError("PR head changed; run superseded")
        if pr.get("state", "open") != "open":
            raise StaleHeadError("PR is no longer open")
        token = await self._token(repository)
        body, linked_spec, comments = await self._discussion(repository, pr_number, pr, token)
        fingerprint = discussion_fingerprint(
            pr.get("title", ""), body, linked_spec, bool(pr.get("draft", False)),
            (pr.get("user") or {}).get("login"),
            (pr.get("head", {}).get("repo") or {}).get("full_name"), comments,
        )
        comparison = await self._compare(repository, base, head, token)
        merge = _sha(comparison["merge_base_commit"]["sha"])
        merge_comparison = await self._compare(repository, merge, head, token)
        if comparison["files"] != merge_comparison["files"]:
            raise GitHubError("Inconsistent comparison snapshots")
        if pr.get("changed_files") != len(merge_comparison["files"]):
            raise GitHubError("PR file list is incomplete")
        incremental: dict[str, Any] | None = None
        review_base: str | None = None
        if (previous_head and previous_base == base and previous_head != head
                and previous_fingerprint == fingerprint):
            previous_head = _sha(previous_head)
            # If GitHub no longer knows the earlier SHA after a force push, fall
            # back to a complete review. Other upstream errors fail closed.
            candidate = await self._request(
                "GET", f"/repos/{repository}/compare/{previous_head}...{head}", token,
                params={"per_page": 1}, allow_missing=True,
            )
            if candidate is not None:
                if not isinstance(candidate, dict):
                    raise GitHubError("Invalid checkpoint comparison")
                if _sha(candidate["merge_base_commit"]["sha"]) == previous_head:
                    candidate_files = candidate.get("files")
                    if not isinstance(candidate_files, list) or len(candidate_files) >= 300:
                        raise GitHubError("Checkpoint comparison is incomplete")
                    incremental, review_base = candidate, previous_head
        # Contents follows symlinks. Verify Git modes and blob identities from
        # immutable trees instead of trusting Contents' reported type alone.
        trees: dict[str, dict[str, dict[str, Any]]] = {}
        revisions = (base, head, merge) if review_base is None else (base, head, merge, review_base)
        for revision in dict.fromkeys(revisions):
            tree = await self._request(
                "GET", f"/repos/{repository}/git/trees/{revision}", token, params={"recursive": "1"}
            )
            entries = tree.get("tree")
            if (
                tree.get("truncated") is not False
                or not isinstance(entries, list)
                or len(entries) > 20_000
            ):
                raise GitHubError("Repository tree is incomplete or exceeds the 20000-entry cap")
            paths = {_path(entry["path"]): entry for entry in entries}
            if len(paths) != len(entries):
                raise GitHubError("Repository tree contains duplicate paths")
            trees[revision] = paths

        def entry(path: str, revision: str) -> dict[str, Any] | None:
            parts = path.split("/")
            for index in range(1, len(parts)):
                ancestor = trees[revision].get("/".join(parts[:index]))
                if ancestor is not None and ancestor.get("mode") != "040000":
                    raise GitHubError("Repository path traverses a non-directory Git entry")
            return trees[revision].get(path)

        cache: dict[tuple[str, str], tuple[str, bool]] = {}
        total = 0

        async def content(path: str, sha: str, *, optional: bool = False) -> tuple[str, bool]:
            nonlocal total
            key = (path, sha)
            if key not in cache:
                metadata = entry(path, sha)
                if metadata is None:
                    if not optional:
                        raise GitHubError("Changed file missing from pinned Git tree")
                    return "", False
                if metadata.get("type") != "blob" or metadata.get("mode") not in {
                    "100644",
                    "100755",
                }:
                    raise GitHubError(
                        "Symlink/submodule/non-regular repository file requires human review"
                    )
                cache[key] = await self._content(
                    repository, path, sha, token, expected_blob=_sha(metadata.get("sha"))
                )
                total += len(cache[key][0].encode())
                if total > MAX_CONTEXT_BYTES:
                    raise GitHubError("PR context exceeds size limit")
            return cache[key]

        async def changed_files(
            items: list[dict[str, Any]], revision: str,
        ) -> tuple[list[ChangedFile], set[str]]:
            files: list[ChangedFile] = []
            paths: set[str] = set()
            for item in items:
                path, status = _path(item["filename"]), item["status"]
                if status not in {"added", "modified", "removed", "renamed"}:
                    raise GitHubError("Unsupported GitHub file status")
                previous = _path(item["previous_filename"]) if status == "renamed" else None
                old_path = previous or path
                paths.update((old_path, path))
                before, old_binary = (
                    ("", False) if status == "added" else await content(old_path, revision)
                )
                after, new_binary = ("", False) if status == "removed" else await content(path, head)
                binary = old_binary or new_binary or Path(path).suffix.lower() in BINARY_SUFFIXES
                if not binary and "patch" not in item:
                    raise GitHubError("GitHub omitted a text patch; review would be incomplete")
                file = ChangedFile(
                    path=path, status=status, previous_path=previous,
                    patch="" if binary else _diff(path, before, after), before=before, after=after,
                    binary=binary, added_lines=[] if binary else _added_lines(before, after),
                )
                file.ignored_reason = ignored_reason(file)
                files.append(file)
            return files, paths

        files, direct_paths = await changed_files(merge_comparison["files"], merge)
        review_files: list[ChangedFile] | None = None
        if incremental is not None and review_base is not None:
            review_files, _ = await changed_files(incremental["files"], review_base)
        if merge != base:
            reverse = await self._compare(repository, head, base, token)
            for item in reverse["files"]:
                direct_paths.add(_path(item["filename"]))
                if item.get("previous_filename"):
                    direct_paths.add(_path(item["previous_filename"]))
        base_patches: list[str] = []
        for path in sorted(direct_paths):
            before, before_binary = await content(path, base, optional=True)
            after, after_binary = await content(path, head, optional=True)
            if not before_binary and not after_binary:
                base_patches.append(_diff(path, before, after))
        config: dict[str, str] = {}
        for path in CONFIG_PATHS:
            value, binary = await content(path, base, optional=True)
            if value and not binary:
                config[path] = value
        workflow_entry = entry(".github/workflows", base)
        if workflow_entry is not None and workflow_entry.get("mode") != "040000":
            raise GitHubError("CI configuration path is not a regular Git directory")
        workflows = (
            await self._request(
                "GET",
                f"/repos/{repository}/contents/.github/workflows",
                token,
                params={"ref": base},
                allow_missing=True,
            )
            if workflow_entry
            else None
        )
        if workflows is not None:
            if not isinstance(workflows, list) or len(workflows) > 30:
                raise GitHubError("CI configuration listing is incomplete or oversized")
            for item in workflows:
                if item.get("type") == "file" and str(item.get("name", "")).endswith(
                    (".yml", ".yaml")
                ):
                    path = _path(item["path"])
                    value, binary = await content(path, base)
                    if not binary:
                        config[path] = value
        if await self.review_identity(repository, pr_number) != (head, base, fingerprint):
            raise StaleHeadError("PR identity or discussion changed during fetch")
        return PRContext(
            repository=repository,
            pr_number=pr_number,
            base_sha=base,
            head_sha=head,
            merge_base_sha=merge,
            title=pr.get("title", ""),
            body=body,
            files=files,
            linked_spec=linked_spec,
            base_diff="".join(base_patches),
            merge_base_diff="".join(file.patch for file in files),
            config_files=config,
            draft=bool(pr.get("draft", False)),
            author=(pr.get("user") or {}).get("login"),
            head_repository=(pr.get("head", {}).get("repo") or {}).get("full_name"),
            comments=comments,
            review_base_sha=review_base,
            review_files=review_files,
        )

    async def _discussion(
        self, repository: str, pr_number: int, pr: dict[str, Any], token: str,
    ) -> tuple[str, str, list[PRComment]]:
        body = pr.get("body") or ""
        linked_spec = ""
        # Only explicit Related Issue references, and only the same repository.
        related = re.search(r"(?im)^\s*(?:#+\s*)?Related Issue\s*:\s*(.+)$", body)
        if related:
            reference = related.group(1).strip()
            match = re.fullmatch(r"#([0-9]+)", reference) or re.fullmatch(
                rf"https://github\.com/{re.escape(repository)}/issues/([0-9]+)", reference
            )
            if match:
                issue = await self._request(
                    "GET", f"/repos/{repository}/issues/{int(match.group(1))}", token
                )
                issue_body = issue.get("body") or ""
                if re.search(r"(?im)^\s*(?:#+\s*)?(?:Spec|Specification)\s*:", issue_body):
                    linked_spec = issue_body
        if len(body) + len(linked_spec) > 100_000:
            raise GitHubError("PR specification exceeds size limit")
        comments = await self._review_comments(repository, pr_number, token)
        return body, linked_spec, comments

    async def _review_comments(self, repo: str, number: int, token: str) -> list[PRComment]:
        """Get discussion, submitted review bodies, and inline threads, as untrusted evidence."""
        comments: list[PRComment] = []
        size = 0
        sources: tuple[tuple[Literal["discussion", "review", "inline"], str], ...] = (
            ("discussion", f"/repos/{repo}/issues/{number}/comments"),
            ("review", f"/repos/{repo}/pulls/{number}/reviews"),
            ("inline", f"/repos/{repo}/pulls/{number}/comments"),
        )
        for kind, path in sources:
            async for item in self._page_items(path, token):
                if not isinstance(item, dict):
                    raise GitHubError("Invalid PR comment")
                # Exclude only the App's own generated review summaries; otherwise
                # every successful publication would invalidate its fingerprint.
                if (kind == "discussion"
                    and str((item.get("performed_via_github_app") or {}).get("id")) == self.app_id
                    and re.match(r"^<!-- local-pr-review:[0-9a-f]{64} -->\n", item.get("body") or "")):
                    continue
                comment = PRComment(
                    id=item["id"],
                    kind=kind,
                    author=(item.get("user") or {}).get("login"),
                    body=item.get("body") or "",
                    created_at=item.get("created_at") or item.get("submitted_at"),
                    updated_at=item.get("updated_at"),
                    state=item.get("state") if kind == "review" else None,
                    path=item.get("path") if kind == "inline" else None,
                    line=item.get("line") if kind == "inline" else None,
                    original_line=item.get("original_line") if kind == "inline" else None,
                    commit_id=item.get("commit_id"),
                    in_reply_to_id=item.get("in_reply_to_id") if kind == "inline" else None,
                )
                size += len(comment.model_dump_json().encode())
                if size > MAX_COMMENT_BYTES:
                    raise GitHubError("PR discussion exceeds bounded context; human review required")
                comments.append(comment)
        return sorted(comments, key=lambda comment: (comment.created_at or "", comment.kind, comment.id))

    async def _page_items(self, path: str, token: str, key: str | None = None) -> AsyncIterator[dict[str, Any]]:
        total = 0
        for page in range(1, 21):
            params: dict[str, Any] = {"per_page": 100, "page": page}
            if key == "check_runs":
                params["filter"] = "all"
            data = await self._request("GET", path, token, params=params)
            items = data.get(key) if key else data
            if not isinstance(items, list):
                raise GitHubError("Invalid GitHub listing")
            total += len(items)
            for item in items:
                yield item
            if len(items) < 100:
                if key and data.get("total_count", total) > total:
                    raise GitHubError("Incomplete GitHub listing")
                return
        raise GitHubError("GitHub listing exceeds reconciliation limit")

    async def _pages(self, path: str, token: str, key: str | None = None) -> list[dict[str, Any]]:
        return [item async for item in self._page_items(path, token, key)]

    async def mark_pending(
        self, repository: str, number: int, head: str, base: str, fingerprint: str,
    ) -> int:
        """Invalidate an earlier App-owned result on this exact head before admission ACK."""
        async with self._publish_lock:
            if await self.review_identity(repository, number) != (head, base, fingerprint):
                raise StaleHeadError("Refusing to queue a superseded review")
            token = await self._token(repository)
            reconciliation_id = "local-pr-review:" + hashlib.sha256(
                run_key(repository, number, head).encode()
            ).hexdigest()
            checks = await self._pages(
                f"/repos/{repository}/commits/{head}/check-runs", token, "check_runs"
            )
            existing = [
                item for item in checks
                if (item.get("external_id") == reconciliation_id
                    or str(item.get("external_id", "")).startswith(reconciliation_id + ":"))
                and str((item.get("app") or {}).get("id")) == self.app_id
            ]
            if len(existing) > 1:
                raise GitHubError("Duplicate review publications require operator reconciliation")
            payload: dict[str, Any] = {
                "name": "Local PR Review", "status": "in_progress",
                "external_id": f"{reconciliation_id}:{base}:{fingerprint}",
                "output": {
                    "title": "PR review in progress",
                    "summary": "A fresh authoritative review has been admitted. Do not merge yet.",
                },
            }
            if existing:
                check = await self._request(
                    "PATCH", f"/repos/{repository}/check-runs/{existing[0]['id']}",
                    token, payload=payload,
                )
            else:
                payload["head_sha"] = head
                check = await self._request(
                    "POST", f"/repos/{repository}/check-runs", token, payload=payload,
                )
            if (check.get("status") != "in_progress"
                or check.get("conclusion") is not None
                or check.get("external_id") != payload["external_id"]
                or check.get("head_sha") != head
                or str((check.get("app") or {}).get("id")) != self.app_id):
                raise GitHubError("GitHub did not confirm the pending review check")
            return int(check["id"])

    async def withdraw_pass(self, repository: str, number: int, head: str,
                            base: str | None, fingerprint: str | None) -> None:
        """Withdraw only our exact prior head/context's completed success.

        This deliberately does not require the new discussion to be fetchable:
        overflow, deleted PRs or failed context retrieval must not preserve PASS.
        """
        async with self._publish_lock:
            token = await self._token(repository)
            prefix = "local-pr-review:" + hashlib.sha256(
                run_key(repository, number, head).encode()
            ).hexdigest()
            expected = f"{prefix}:{base}:{fingerprint}" if base and fingerprint else prefix
            checks = await self._pages(
                f"/repos/{repository}/commits/{head}/check-runs", token, "check_runs"
            )
            for item in checks:
                if (
                    item.get("name") != "Local PR Review" or item.get("head_sha") != head
                    or str((item.get("app") or {}).get("id")) != self.app_id
                    or item.get("external_id") != expected
                    or item.get("status") != "completed" or item.get("conclusion") != "success"
                ):
                    continue
                updated = await self._request(
                    "PATCH", f"/repos/{repository}/check-runs/{int(item['id'])}", token,
                    payload={
                        "name": "Local PR Review", "status": "completed", "conclusion": "failure",
                        "external_id": expected,
                        "output": {"title": "Review expired", "summary":
                                   "PR context or trusted review policy is no longer verified. Submit a fresh review."},
                    },
                )
                if (
                    updated.get("status") != "completed" or updated.get("conclusion") != "failure"
                    or updated.get("head_sha") != head or updated.get("external_id") != expected
                    or str((updated.get("app") or {}).get("id")) != self.app_id
                ):
                    raise GitHubError("GitHub did not confirm the stale PASS withdrawal")

    async def publish(
        self, run_id: str, context: PRContext, decision: ReviewDecision
    ) -> dict[str, int]:
        """Reconcile by external_id/marker, then update in place. Never retry POST.

        A completed check belongs to an immutable SHA. A push racing the final API
        call cannot make the check apply to the newer commit; the next job owns it.
        Callers must redact the decision before passing it here.
        """
        async with self._publish_lock:
            repo, number = context.repository, context.pr_number
            identity = (context.head_sha, context.base_sha, context.discussion_fingerprint())
            if await self.review_identity(repo, number) != identity:
                raise StaleHeadError("Refusing to publish a superseded review")
            token = await self._token(repo)
            reconciliation_id = "local-pr-review:" + hashlib.sha256(run_key(repo, number, context.head_sha).encode()).hexdigest()
            external_id = f"{reconciliation_id}:{context.base_sha}:{identity[2]}"
            marker = f"<!-- {reconciliation_id} -->"
            checks = await self._pages(
                f"/repos/{repo}/commits/{context.head_sha}/check-runs", token, "check_runs"
            )
            comments = await self._pages(f"/repos/{repo}/issues/{number}/comments", token)
            existing_checks = [
                item
                for item in checks
                if (item.get("external_id") == reconciliation_id
                    or str(item.get("external_id", "")).startswith(reconciliation_id + ":"))
                and str(item.get("app", {}).get("id")) == self.app_id
            ]
            existing_comments = [
                item
                for item in comments
                if marker in item.get("body", "")
                and str((item.get("performed_via_github_app") or {}).get("id")) == self.app_id
            ]
            if len(existing_checks) > 1 or len(existing_comments) > 1:
                raise GitHubError("Duplicate review publications require operator reconciliation")
            summary = render_decision(context, decision)
            conclusion = {
                Decision.PASS: "success",
                Decision.BLOCK: "failure",
                Decision.HUMAN: "failure",
            }[decision.decision]
            payload: dict[str, Any] = {
                "name": "Local PR Review",
                "status": "completed",
                "conclusion": conclusion,
                "external_id": external_id,
                "output": {"title": f"PR review: {decision.decision.value}", "summary": summary},
            }
            if await self.review_identity(repo, number) != identity:
                raise StaleHeadError("PR identity changed before publication")
            comment_payload = {"body": marker + "\n" + summary}
            if existing_comments:
                comment = await self._request(
                    "PATCH",
                    f"/repos/{repo}/issues/comments/{existing_comments[0]['id']}",
                    token,
                    payload=comment_payload,
                )
            else:
                comment = await self._request(
                    "POST",
                    f"/repos/{repo}/issues/{number}/comments",
                    token,
                    payload=comment_payload,
                )
            # Publish the report before completing the gate. If comment posting
            # failed, no newly successful check can be exposed.
            if await self.review_identity(repo, number) != identity:
                raise StaleHeadError("PR identity changed during publication")
            if existing_checks:
                check = await self._request(
                    "PATCH",
                    f"/repos/{repo}/check-runs/{existing_checks[0]['id']}",
                    token,
                    payload=payload,
                )
            else:
                payload["head_sha"] = context.head_sha
                check = await self._request(
                    "POST", f"/repos/{repo}/check-runs", token, payload=payload
                )
            if (check.get("status") != "completed"
                or check.get("conclusion") != conclusion
                or check.get("head_sha") != context.head_sha
                or check.get("external_id") != external_id
                or str((check.get("app") or {}).get("id")) != self.app_id):
                raise GitHubError("GitHub did not confirm the exact completed review check")
            return {"check_id": int(check["id"]), "comment_id": int(comment["id"])}


def render_decision(context: PRContext, decision: ReviewDecision) -> str:
    """Human-readable summary plus bounded structured evidence; never secret material."""
    lines = [
        f"## Local PR review: {decision.decision.value}",
        f"Commit: `{context.head_sha}` (base `{context.base_sha}`).",
        *(
            [f"Incremental model review from `{context.review_base_sha}`; "
             "deterministic policy and regression checks cover the whole PR."]
            if context.review_base_sha else ["Full PR model review."]
        ),
        "",
        "### Gates",
    ]
    for gate in decision.gates:
        lines.append(f"- {gate.gate}: **{gate.decision.value}**")
        lines.extend(f"  - {reason}" for reason in gate.reasons + gate.notes)
    lines.extend(["", "### Tests"])
    lines.extend(
        f"- {'Passed' if test.ok else 'Failed'}; {test.runtime_seconds:.2f}s; "
        f"failed tests: {', '.join(test.failed_tests) or 'none'}\n\n```text\n{test.output[:2000]}\n```"
        for test in decision.tests
    )
    if not decision.tests:
        lines.append("No tests executed; see gates for explanation.")
    lines.extend(["", "### Security and bug findings"])
    lines.extend(
        f"- {finding.severity} ({finding.confidence:.2f}) `{finding.file}:{finding.line}`: "
        f"{finding.evidence}\n  Recommendation: {finding.recommendation}"
        for finding in decision.findings
    )
    if not decision.findings:
        lines.append("No findings recorded.")
    lines.extend(["", "### Review summaries (redacted)"])
    lines.extend(f"- {name}: {summary}" for name, summary in decision.summaries.items())
    lines.extend(
        [
            "",
            "### Coverage",
            decision.coverage.model_dump_json() if decision.coverage else "Unavailable / not run.",
            "",
            "### Evidence and artifacts",
        ]
    )
    links = decision.artifacts + [
        artifact for test in decision.tests for artifact in test.artifacts
    ]
    if decision.coverage:
        links += decision.coverage.artifacts
    lines.extend(f"- {link}" for link in links)
    if not links:
        lines.append("No external artifacts; private operator evidence is available subject to retention and export policy.")
    result = "\n".join(lines)
    result = "".join(
        char for char in result if char in "\n\t" or not unicodedata.category(char).startswith("C")
    )
    result = result.replace("@", "@\u200b")
    if len(result.encode()) > 60_000:
        # Never silently truncate security decisions; the audit remains authoritative.
        result = (
            result.encode()[:58_000].decode("utf-8", errors="ignore")
            + "\n\nSummary truncated; consult the private operator audit if retained."
        )
    return result
