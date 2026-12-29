"""Immutable review-evidence profile selected by the trusted operator."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from pydantic import TypeAdapter, ValidationError

ReviewMode = Literal["diff", "cwe", "graph", "hybrid"]


@dataclass(frozen=True)
class ReviewProfile:
    mode: ReviewMode

    def __post_init__(self) -> None:
        if self.mode not in {"diff", "cwe", "graph", "hybrid"}:
            raise ValueError("Invalid review mode")

    @property
    def security_knowledge_enabled(self) -> bool:
        return self.mode in {"cwe", "hybrid"}

    @property
    def code_graph_enabled(self) -> bool:
        return self.mode in {"graph", "hybrid"}


def mode_from_flags(cwe: bool, graph: bool) -> ReviewMode:
    if cwe:
        return "hybrid" if graph else "cwe"
    return "graph" if graph else "diff"


def require_hosted_diff_environment(environment: Mapping[str, str]) -> None:
    """Hosted pilot caches are not profile-versioned: reject opt-in, never ignore it."""
    if environment.get("REVIEW_MODE", "diff") != "diff":
        raise ValueError("Hosted service supports only REVIEW_MODE=diff")
    for key in ("SECURITY_KNOWLEDGE_ENABLED", "CODE_GRAPH_ENABLED"):
        if key in environment:
            try:
                enabled = TypeAdapter(bool).validate_python(environment[key])
            except ValidationError:
                raise ValueError("Invalid legacy review mode flag") from None
            if enabled:
                raise ValueError("Hosted service supports only REVIEW_MODE=diff")
