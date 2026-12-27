"""Shared, validated boundaries. No repository code is imported or executed."""

import hashlib
import json
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Event(StrictModel):
    repository: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    pr_number: int = Field(gt=0)
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    action: Literal["opened", "reopened", "synchronize", "ready_for_review", "edited", "manual"] | None = None


class ChangeType(StrEnum):
    NEW = "new_functionality"
    MODIFICATION = "modification_of_existing_behavior"
    REFACTOR = "refactor_only"
    DOCS = "docs_only"
    CONFIG = "config_only"
    FORMATTING = "formatting_only"


class Decision(StrEnum):
    PASS = "pass"
    BLOCK = "block"
    HUMAN = "request_human_review"


class ChangedFile(StrictModel):
    path: str
    status: Literal["added", "modified", "removed", "renamed"]
    previous_path: str | None = None
    patch: str = ""
    before: str = ""
    after: str = ""
    binary: bool = False
    ignored_reason: str | None = None
    added_lines: list[int] = Field(default_factory=list)


class PRComment(StrictModel):
    id: int
    kind: Literal["discussion", "review", "inline"]
    author: str | None = None
    body: str = ""
    created_at: str | None = None
    updated_at: str | None = None
    state: str | None = None
    path: str | None = None
    line: int | None = None
    original_line: int | None = None
    commit_id: str | None = None
    in_reply_to_id: int | None = None


class PRContext(StrictModel):
    repository: str
    pr_number: int
    base_sha: str
    head_sha: str
    merge_base_sha: str
    title: str
    body: str
    files: list[ChangedFile]
    linked_spec: str = ""
    base_diff: str = ""
    merge_base_diff: str = ""
    config_files: dict[str, str] = Field(default_factory=dict)
    complete: bool = True
    draft: bool = False
    author: str | None = None
    head_repository: str | None = None
    comments: list[PRComment] = Field(default_factory=list)
    review_base_sha: str | None = None
    # The complete PR remains the authority for deterministic policy and tests.
    # Only the delta is exposed to model review and its file/diff tools.
    review_files: list[ChangedFile] | None = None
    # Internal worker identity, never supplied by a PR or sent to the model.
    execution_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$", exclude=True)

    def discussion_fingerprint(self) -> str:
        # Content, identity and ordering of comments matter; commit identity is
        # separately pinned. Never include generated check text or model output.
        return discussion_fingerprint(
            self.title, self.body, self.linked_spec, self.draft, self.author,
            self.head_repository, self.comments,
        )

    def model_review_context(self) -> "PRContext":
        """Return the model-visible scope, preserving PR metadata and discussion."""
        if self.review_files is None:
            return self
        patch = "".join(file.patch for file in self.review_files)
        return self.model_copy(
            update={"files": self.review_files, "base_diff": patch,
                    "merge_base_diff": patch, "review_files": None}
        )


def discussion_fingerprint(
    title: str, body: str, linked_spec: str, draft: bool, author: str | None,
    head_repository: str | None, comments: list[PRComment],
) -> str:
    payload = [title, body, linked_spec, draft, author, head_repository,
               [comment.model_dump(mode="json") for comment in comments]]
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    ).hexdigest()


class Finding(StrictModel):
    file: str
    line: int = Field(ge=1)
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    evidence: str = Field(min_length=1, max_length=4000)
    recommendation: str = Field(min_length=1, max_length=4000)


class ReviewResult(StrictModel):
    findings: list[Finding] = Field(default_factory=list, max_length=100)
    summary: str = Field(min_length=1, max_length=4000)


class IntentResult(StrictModel):
    appropriate: bool
    uncertain: bool = False
    reason: str = Field(min_length=1, max_length=4000)


class Weakening(StrictModel):
    id: str
    file: str
    line: int = Field(ge=1)
    kind: str
    evidence: str


class GateResult(StrictModel):
    gate: str
    decision: Decision = Decision.PASS
    reasons: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class CheckResult(StrictModel):
    ok: bool
    output: str = ""
    runtime_seconds: float = Field(default=0, ge=0)
    failed_tests: list[str] = Field(default_factory=list)
    artifacts: list[str] = Field(default_factory=list)


class TestPlan(StrictModel):
    infrastructure: bool
    subset: list[list[str]] = Field(default_factory=list)
    full: list[list[str]] = Field(default_factory=list)
    source: str = ""
    uncertain: bool = False


class CoverageResult(StrictModel):
    available: bool
    executable_lines: dict[str, list[int]] = Field(default_factory=dict)
    covered_lines: dict[str, list[int]] = Field(default_factory=dict)
    artifacts: list[str] = Field(default_factory=list)
    note: str = ""


class ReviewDecision(StrictModel):
    decision: Decision
    gates: list[GateResult]
    findings: list[Finding] = Field(default_factory=list)
    tests: list[CheckResult] = Field(default_factory=list)
    coverage: CoverageResult | None = None
    summaries: dict[str, str] = Field(default_factory=dict)
    artifacts: list[str] = Field(default_factory=list)


def run_key(repository: str, pr_number: int, head_sha: str) -> str:
    return hashlib.sha256(f"{repository}:{pr_number}:{head_sha}".encode()).hexdigest()[:32]
