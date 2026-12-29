"""Configuration is trusted operator input; PR content cannot alter policy."""

import base64
import json
import os
import re
import sys
from ipaddress import ip_network
from pathlib import Path
from typing import Literal, Self

from pydantic import ConfigDict, Field, field_validator, model_validator

from .models import StrictModel
from .review_profile import ReviewMode, ReviewProfile, mode_from_flags


class Settings(StrictModel):
    model_config = ConfigDict(hide_input_in_errors=True)
    shared_secret: str = Field(min_length=32)
    allowed_repositories: list[str] = Field(min_length=1, max_length=100)
    repository_secrets: dict[str, str] = Field(default_factory=dict)
    audit_export: bool = False
    audit_retention_days: int = Field(default=7, ge=1, le=90)
    reconcile_seconds: int = Field(default=60, ge=10, le=3600)
    allowed_networks: list[str] = ["127.0.0.0/8", "::1/128"]
    data_dir: Path = Path("./var")
    llm_base_url: str = "http://localhost:1234/v1"
    llm_model: str = "Gemma-4-E4B"
    review_policy_revision: str = "1"
    review_mode: ReviewMode | None = Field(default=None, frozen=True)
    security_knowledge_enabled: bool = Field(default=False, frozen=True)
    code_graph_enabled: bool = Field(default=False, frozen=True)
    github_app_id: str = ""
    github_private_key: str = ""
    github_api_url: str = "https://api.github.com"
    public_url: str = "http://localhost:8000"
    max_body_bytes: int = Field(default=16384, ge=1024, le=1048576)
    max_queue: int = Field(default=100, ge=1, le=10000)
    requests_per_minute: int = Field(default=60, ge=1)
    workers: int = Field(default=2, ge=1, le=8)
    job_timeout_seconds: int = Field(default=1800, ge=1, le=7200)
    max_attempts: int = Field(default=3, ge=1, le=5)
    coverage_required: bool = False
    minimum_diff_coverage: float = Field(default=80, ge=0, le=100)
    execution_backend: Literal["unavailable", "trusted_local"] = "unavailable"
    trusted_pr_authors: list[str] = []
    trusted_local_acknowledge_unisolated: bool = False
    local_python: str = sys.executable
    local_execution_path: str = os.defpath
    local_timeout_seconds: int = Field(default=300, ge=1, le=1800)
    local_memory_mb: int = Field(default=4096, ge=256, le=32768)
    local_typescript_module: str = ""
    local_node_bin: str = ""
    local_gofmt_bin: str = ""

    @model_validator(mode="after")
    def validate_execution(self) -> Self:
        allowed = set(self.allowed_repositories)
        if len(allowed) != len(self.allowed_repositories) or any(
            not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) for repo in allowed
        ):
            raise ValueError("Invalid repository allowlist")
        keys = list(self.repository_secrets.values())
        if (
            set(self.repository_secrets) - allowed
            or len(keys) != len(set(keys))
            or any(len(key) < 32 or key == self.shared_secret for key in keys)
            or (len(allowed) > 1 and set(self.repository_secrets) != allowed)
        ):
            raise ValueError("Multiple repositories require distinct per-repository secrets")
        # Legacy flags derive a mode only when REVIEW_MODE is absent. Explicit
        # contradictory flags are errors even when the flag is explicitly false.
        if self.review_mode is None:
            if "review_mode" in self.model_fields_set:
                raise ValueError("REVIEW_MODE must be diff, cwe, graph, or hybrid")
            mode = mode_from_flags(self.security_knowledge_enabled, self.code_graph_enabled)
        else:
            mode = self.review_mode
        profile = ReviewProfile(mode)
        for field in ("security_knowledge_enabled", "code_graph_enabled"):
            if field in self.model_fields_set and getattr(self, field) != getattr(profile, field):
                raise ValueError("REVIEW_MODE conflicts with legacy review flags")
        # Canonicalize at validation; runtime assignment is forbidden. Equivalent
        # explicit/legacy configurations produce identical policy material.
        object.__setattr__(self, "review_mode", profile.mode)
        object.__setattr__(self, "security_knowledge_enabled", profile.security_knowledge_enabled)
        object.__setattr__(self, "code_graph_enabled", profile.code_graph_enabled)
        if profile.mode != "diff" and self.execution_backend != "trusted_local":
            raise ValueError("CWE and graph review modes require trusted_local execution")
        if self.execution_backend == "trusted_local":
            if not self.trusted_local_acknowledge_unisolated:
                raise ValueError("Trusted host execution requires explicit unisolated execution acknowledgement")
            if not self.trusted_pr_authors or any(
                not name.strip() for name in self.trusted_pr_authors
            ):
                raise ValueError("Trusted local mode requires TRUSTED_PR_AUTHORS")
            if not Path(self.local_python).is_absolute():
                raise ValueError("LOCAL_PYTHON must be absolute")
            if not all(
                Path(part).is_absolute() for part in self.local_execution_path.split(os.pathsep)
            ):
                raise ValueError("LOCAL_EXECUTION_PATH must contain absolute directories")
            for value in (self.local_typescript_module, self.local_node_bin, self.local_gofmt_bin):
                if value and not Path(value).is_absolute():
                    raise ValueError("Local toolchain paths must be absolute")
        return self

    @property
    def review_profile(self) -> ReviewProfile:
        # Validate even programmatically copied settings (model_copy bypasses
        # validators); a mismatched profile must not enter the worker.
        if self.review_mode is None:
            raise ValueError("Review mode was not resolved")
        profile = ReviewProfile(self.review_mode)
        if (
            self.security_knowledge_enabled is not profile.security_knowledge_enabled
            or self.code_graph_enabled is not profile.code_graph_enabled
            or (profile.mode != "diff" and (
                self.execution_backend != "trusted_local"
                or not self.trusted_local_acknowledge_unisolated
                or not self.trusted_pr_authors
            ))
        ):
            raise ValueError("Inconsistent review mode or execution backend")
        return profile

    @field_validator("allowed_networks")
    @classmethod
    def validate_networks(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("An IP allowlist is required")
        for item in value:
            ip_network(item)
        return value

    @classmethod
    def from_env(cls) -> "Settings":
        values: dict[str, object] = {}
        names = {
            "shared_secret": "AGENT_SHARED_SECRET",
            "repository_secrets": "AGENT_REPOSITORY_SECRETS_JSON",
            "audit_export": "AGENT_AUDIT_EXPORT",
            "audit_retention_days": "AGENT_AUDIT_RETENTION_DAYS",
            "reconcile_seconds": "AGENT_RECONCILE_SECONDS",
            "allowed_repositories": "AGENT_ALLOWED_REPOSITORIES",
            "allowed_networks": "AGENT_ALLOWED_NETWORKS",
            "data_dir": "AGENT_DATA_DIR",
            "llm_base_url": "LLM_BASE_URL",
            "llm_model": "LLM_MODEL",
            "review_policy_revision": "REVIEW_POLICY_REVISION",
            "review_mode": "REVIEW_MODE",
            "security_knowledge_enabled": "SECURITY_KNOWLEDGE_ENABLED",
            "code_graph_enabled": "CODE_GRAPH_ENABLED",
            "github_app_id": "GITHUB_APP_ID",
            "github_api_url": "GITHUB_API_URL",
            "public_url": "AGENT_PUBLIC_URL",
            "max_body_bytes": "AGENT_MAX_BODY_BYTES",
            "max_queue": "AGENT_MAX_QUEUE",
            "requests_per_minute": "AGENT_REQUESTS_PER_MINUTE",
            "workers": "AGENT_JOB_WORKERS",
            "job_timeout_seconds": "AGENT_JOB_TIMEOUT_SECONDS",
            "max_attempts": "AGENT_MAX_ATTEMPTS",
            "coverage_required": "COVERAGE_REQUIRED",
            "minimum_diff_coverage": "MINIMUM_DIFF_COVERAGE",
            "execution_backend": "EXECUTION_BACKEND",
            "trusted_pr_authors": "TRUSTED_PR_AUTHORS",
            "trusted_local_acknowledge_unisolated": "TRUSTED_LOCAL_ACKNOWLEDGE_UNISOLATED",
            "local_python": "LOCAL_PYTHON",
            "local_execution_path": "LOCAL_EXECUTION_PATH",
            "local_timeout_seconds": "LOCAL_TIMEOUT_SECONDS",
            "local_memory_mb": "LOCAL_MEMORY_MB",
            "local_typescript_module": "LOCAL_TYPESCRIPT_MODULE",
            "local_node_bin": "LOCAL_NODE_BIN",
            "local_gofmt_bin": "LOCAL_GOFMT_BIN",
        }
        for field, env in names.items():
            if env in os.environ:
                values[field] = (
                    [item.strip() for item in os.environ[env].split(",")]
                    if field.startswith("allowed_") or field == "trusted_pr_authors"
                    else json.loads(os.environ[env]) if field == "repository_secrets"
                    else os.environ[env]
                )
        # Reading the operator-owned key is startup I/O, never an async request operation.
        key = os.environ.get("GITHUB_APP_PRIVATE_KEY", "")
        if key:
            values["github_private_key"] = Path(key).read_text()
        elif encoded := os.environ.get("GITHUB_APP_PRIVATE_KEY_BASE64"):
            values["github_private_key"] = base64.b64decode(encoded, validate=True).decode()
        return cls.model_validate(values)
