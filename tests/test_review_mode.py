"""Trusted profile migration, normalization and hosted opt-in fences."""

from dataclasses import FrozenInstanceError

import pytest
from pydantic import ValidationError

from pr_review.config import Settings
from pr_review.jobs import JobManager
from pr_review.models import Event
from pr_review.review_profile import ReviewProfile

TRUSTED = {
    "shared_secret": "fixture-" * 8,
    "allowed_repositories": ["owner/repo"],
    "execution_backend": "trusted_local",
    "trusted_local_acknowledge_unisolated": True,
    "trusted_pr_authors": ["trusted-user"],
}


@pytest.mark.parametrize(
    ("mode", "cwe", "graph"),
    [("diff", False, False), ("cwe", True, False), ("graph", False, True), ("hybrid", True, True)],
)
def test_explicit_and_legacy_modes_canonicalize_identically(mode, cwe, graph):
    explicit = Settings(**TRUSTED, review_mode=mode)
    legacy = Settings(**TRUSTED, security_knowledge_enabled=cwe, code_graph_enabled=graph)
    consistent = Settings(
        **TRUSTED, review_mode=mode, security_knowledge_enabled=cwe, code_graph_enabled=graph
    )
    assert (
        explicit.review_profile
        == legacy.review_profile
        == consistent.review_profile
        == ReviewProfile(mode)
    )
    assert explicit.model_dump() == legacy.model_dump() == consistent.model_dump()
    assert explicit.security_knowledge_enabled is cwe
    assert explicit.code_graph_enabled is graph
    if graph:
        pytest.importorskip("tree_sitter_python")
    fingerprints = [
        JobManager(None, None, None, lambda: None, s).policy_fingerprint
        for s in (explicit, legacy, consistent)
    ]
    assert len(set(fingerprints)) == 1


def test_default_diff_and_immutable_profiles():
    baseline = Settings(shared_secret=TRUSTED["shared_secret"], allowed_repositories=["owner/repo"])
    assert baseline.review_mode == "diff"
    for field, value in (
        ("review_mode", "hybrid"),
        ("security_knowledge_enabled", True),
        ("code_graph_enabled", True),
    ):
        with pytest.raises(ValidationError):
            setattr(baseline, field, value)
    with pytest.raises(FrozenInstanceError):
        baseline.review_profile.mode = "hybrid"
    with pytest.raises(ValueError):
        _ = baseline.model_copy(update={"review_mode": "hybrid"}).review_profile


@pytest.mark.parametrize(
    "patch",
    [
        {"review_mode": "cwe", "security_knowledge_enabled": False},
        {"review_mode": "diff", "code_graph_enabled": True},
        {"review_mode": "graph", "security_knowledge_enabled": True},
        {"review_mode": "hybrid", "code_graph_enabled": False},
        {"review_mode": "HYBRID"},
        {"review_mode": ""},
        {"review_mode": None},
    ],
)
def test_conflicting_or_invalid_config_is_rejected(patch):
    with pytest.raises(ValidationError):
        Settings(**TRUSTED, **patch)


@pytest.mark.parametrize(
    "patch",
    [
        {"review_mode": "cwe"},
        {"review_mode": "graph"},
        {"review_mode": "hybrid"},
        {"security_knowledge_enabled": True},
        {"code_graph_enabled": True},
    ],
)
def test_local_unavailable_backend_cannot_enable_enhanced_profiles(patch):
    config = TRUSTED | {"execution_backend": "unavailable"}
    with pytest.raises(ValidationError, match="requires? trusted_local execution"):
        Settings(**config, **patch)


def test_all_modes_are_policy_distinct_and_not_user_supplied():
    pytest.importorskip("tree_sitter_python")
    modes = ["diff", "cwe", "graph", "hybrid"]
    fingerprints = {
        JobManager(
            None, None, None, lambda: None, Settings(**TRUSTED, review_mode=m)
        ).policy_fingerprint
        for m in modes
    }
    assert len(fingerprints) == 4
    with pytest.raises(ValidationError):
        Event(repository="owner/repo", pr_number=1, head_sha="a" * 40, review_mode="hybrid")


def test_env_mode_conflict_and_legacy_migration(monkeypatch):
    for key in ("REVIEW_MODE", "SECURITY_KNOWLEDGE_ENABLED", "CODE_GRAPH_ENABLED"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AGENT_SHARED_SECRET", TRUSTED["shared_secret"])
    monkeypatch.setenv("AGENT_ALLOWED_REPOSITORIES", "owner/repo")
    monkeypatch.setenv("EXECUTION_BACKEND", "trusted_local")
    monkeypatch.setenv("TRUSTED_LOCAL_ACKNOWLEDGE_UNISOLATED", "true")
    monkeypatch.setenv("TRUSTED_PR_AUTHORS", "trusted-user")
    assert Settings.from_env().review_mode == "diff"
    monkeypatch.setenv("CODE_GRAPH_ENABLED", "true")
    assert Settings.from_env().review_mode == "graph"
    monkeypatch.setenv("SECURITY_KNOWLEDGE_ENABLED", "true")
    assert Settings.from_env().review_mode == "hybrid"
    monkeypatch.setenv("REVIEW_MODE", "diff")
    with pytest.raises(ValidationError, match="conflicts"):
        Settings.from_env()
    monkeypatch.setenv("REVIEW_MODE", "hybrid")
    assert Settings.from_env().review_mode == "hybrid"


@pytest.mark.parametrize(
    "var,value",
    [
        ("REVIEW_MODE", "cwe"),
        ("REVIEW_MODE", "graph"),
        ("REVIEW_MODE", "hybrid"),
        ("REVIEW_MODE", "unexpected"),
        ("SECURITY_KNOWLEDGE_ENABLED", "true"),
        ("CODE_GRAPH_ENABLED", "true"),
        ("CODE_GRAPH_ENABLED", "not-a-bool"),
    ],
)
def test_hosted_processes_reject_unsupported_environment_before_credentials(
    monkeypatch, var, value
):
    pytest.importorskip("psycopg")
    from pr_review.saas_app import SaaSSettings
    from pr_review.saas_publisher import PublisherSettings
    from pr_review.saas_worker import WorkerSettings

    for key in ("REVIEW_MODE", "SECURITY_KNOWLEDGE_ENABLED", "CODE_GRAPH_ENABLED"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(var, value)
    for cls in (SaaSSettings, WorkerSettings, PublisherSettings):
        with pytest.raises(ValueError, match="Hosted service|Invalid legacy review mode"):
            cls.from_env()


def test_hosted_diff_default_and_explicit_allowed(monkeypatch, tmp_path):
    pytest.importorskip("psycopg")
    from pr_review.saas_worker import WorkerSettings

    key = tmp_path / "synthetic.pem"
    key.write_text("synthetic private key fixture")
    for var, value in {
        "SAAS_DATABASE_URL": "unused",
        "SAAS_GITHUB_APP_ID": "1",
        "SAAS_GITHUB_APP_PRIVATE_KEY_PATH": str(key),
        "SAAS_ALLOWED_INSTALLATION_IDS": "7",
        "SAAS_LLM_BASE_URL": "https://example.test/v1",
        "SAAS_LLM_MODEL": "pilot",
        "SAAS_LLM_DATA_TRANSFER_APPROVED": "true",
        "EXECUTION_BACKEND": "unavailable",
        "SECURITY_KNOWLEDGE_ENABLED": "false",
        "CODE_GRAPH_ENABLED": "false",
    }.items():
        monkeypatch.setenv(var, value)
    monkeypatch.delenv("REVIEW_MODE", raising=False)
    assert WorkerSettings.from_env().review_mode == "diff"
    monkeypatch.setenv("REVIEW_MODE", "diff")
    assert WorkerSettings.from_env().review_mode == "diff"
    with pytest.raises(ValidationError):
        WorkerSettings.model_validate(
            WorkerSettings.from_env().model_dump() | {"review_mode": "hybrid"}
        )


def test_missing_graph_dependencies_fail_closed(monkeypatch):
    from importlib.metadata import PackageNotFoundError

    import pr_review.jobs as jobs

    def missing(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr(jobs, "version", missing)
    for mode in ("diff", "cwe"):
        JobManager(None, None, None, lambda: None, Settings(**TRUSTED, review_mode=mode))
    for mode in ("graph", "hybrid"):
        with pytest.raises(ValueError, match="Install graph extra"):
            JobManager(None, None, None, lambda: None, Settings(**TRUSTED, review_mode=mode))


async def test_hosted_worker_rejects_programmatic_unsupported_mode_before_queue():
    pytest.importorskip("psycopg")
    from types import SimpleNamespace

    from pr_review.llm import LLMError
    from pr_review.redaction import Redactor
    from pr_review.saas_worker import AdvisoryWorker, WorkerSettings, serve

    settings = WorkerSettings(
        database_url="unused",
        app_id="1",
        private_key="fixture",
        allowed_installations=(7,),
        llm_model="pilot",
        llm_base_url="https://example.test/v1",
        llm_data_transfer_approved=True,
    )
    with pytest.raises(ValueError, match="only REVIEW_MODE=diff"):
        await serve(settings.model_copy(update={"review_mode": "hybrid"}))
    model = SimpleNamespace(security_knowledge_enabled=True)

    def github(_):
        pytest.fail("Unsupported hosted profile must not access the repository")

    worker = AdvisoryWorker(None, github, lambda: model, Redactor(), allowed_installations=(7,))
    with pytest.raises(LLMError, match="Hosted review profile must be diff"):
        await worker._review(SimpleNamespace(request=object()))
