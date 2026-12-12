"""Bounded immutable repository transfer, never an archive extraction operation."""

import hashlib
import json
from pathlib import PurePosixPath

from pydantic import Field, field_validator

from .models import StrictModel


class SnapshotFile(StrictModel):
    path: str = Field(min_length=1, max_length=1024)
    content_base64: str = Field(max_length=700000)
    executable: bool = False

    @field_validator("path")
    @classmethod
    def safe_path(cls, path: str) -> str:
        if (
            PurePosixPath(path).is_absolute()
            or "\\" in path
            or any(part in {"", ".", "..", ".git"} for part in path.split("/"))
            or any(ord(char) < 32 for char in path)
        ):
            raise ValueError("Unsafe snapshot path")
        return path


class RepositorySnapshot(StrictModel):
    repository: str
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    files: list[SnapshotFile] = Field(max_length=2000)
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


def snapshot_digest(files: list[SnapshotFile]) -> str:
    canonical = json.dumps(
        [file.model_dump() for file in sorted(files, key=lambda item: item.path)],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()
