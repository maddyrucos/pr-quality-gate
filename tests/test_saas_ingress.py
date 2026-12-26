import hashlib
import hmac
import json
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

pytest.importorskip("psycopg")

from pr_review.saas_app import SaaSSettings, create_app  # noqa: E402
from pr_review.saas_queue import Admission, DeliveryConflict, QueueCapacity  # noqa: E402

SECRET = "secret" * 8


class MemoryQueue:
    def __init__(self):
        self.items = []
        self.failure = None

    def initialize(self):
        pass

    def healthy(self):
        pass

    def enqueue(self, job):
        if self.failure:
            raise self.failure
        self.items.append(job)
        return Admission(uuid4(), False)


def payload():
    return {
        "action": "opened", "number": 7,
        "installation": {"id": 101},
        "repository": {"id": 202, "full_name": "tenant/repo"},
        "pull_request": {
            "id": 303, "number": 7, "draft": False, "state": "open",
            "head": {"sha": "a" * 40, "repo": {"id": 999}},
            "base": {"sha": "b" * 40, "repo": {"id": 202}},
            "body": "Sensitive data never retained",
        },
    }


def headers(body, event="pull_request", delivery=None):
    return {
        "X-GitHub-Event": event, "X-GitHub-Delivery": str(delivery or uuid4()),
        "X-Hub-Signature-256": "sha256=" + hmac.new(
            SECRET.encode(), body, hashlib.sha256
        ).hexdigest(),
        "Content-Type": "application/json",
    }


@pytest.fixture
def client_queue():
    queue = MemoryQueue()
    cfg = SaaSSettings(webhook_secret=SECRET, database_url="unused", max_body_bytes=1024)
    with TestClient(create_app(cfg, queue=queue)) as client:
        yield client, queue


def test_raw_body_and_scope(client_queue):
    client, queue = client_queue
    body = json.dumps(payload(), indent=2).encode()
    response = client.post("/webhooks/github", content=body, headers=headers(body))
    assert response.status_code == 202
    assert response.json()["status"] == "accepted"
    job, = queue.items
    assert job.installation_id == 101
    assert job.repository_id == 202
    assert job.pr_id == 303
    assert job.pr_number == 7
    assert job.base_sha == "b" * 40
    assert job.head_sha == "a" * 40
    assert job.body_digest == hashlib.sha256(body).hexdigest()
    assert "Sensitive data" not in repr(job)
    assert client.get("/healthz").json()["mode"] == "ingress_only"
    assert client.get("/v1/runs").status_code == 404
    assert client.post("/v1/events", json={}).status_code == 404


def test_tampering_and_oversize(client_queue):
    client, queue = client_queue
    body = json.dumps(payload()).encode()
    assert client.post("/webhooks/github", content=body + b" ", headers=headers(body)).status_code == 401
    large = b"x" * 1025
    assert client.post("/webhooks/github", content=large, headers=headers(large)).status_code == 413
    assert not queue.items


@pytest.mark.parametrize("action,draft,state,expected", [
    ("opened", False, "open", "accepted"),
    ("reopened", False, "open", "accepted"),
    ("synchronize", False, "open", "accepted"),
    ("ready_for_review", False, "open", "accepted"),
    ("closed", False, "closed", "ignored"),
    ("edited", False, "open", "ignored"),
    ("opened", True, "open", "ignored"),
    ("opened", False, "closed", "ignored"),
])
def test_action_filter(client_queue, action, draft, state, expected):
    client, queue = client_queue
    data = payload()
    data["action"] = action
    data["pull_request"].update(draft=draft, state=state)
    body = json.dumps(data).encode()
    response = client.post("/webhooks/github", content=body, headers=headers(body))
    assert response.status_code == 202
    assert response.json()["status"] == expected
    assert len(queue.items) == (expected == "accepted")


@pytest.mark.parametrize("field,value", [
    ("installation", {"id": True}),
    ("installation", {"id": 0}),
    ("repository", {"id": 999, "full_name": "tenant/repo"}),
    ("number", 8),
    ("repository", {"id": 202, "full_name": "../repo"}),
])
def test_invalid_scope(client_queue, field, value):
    client, queue = client_queue
    data = payload()
    data[field] = value
    body = json.dumps(data).encode()
    assert client.post("/webhooks/github", content=body, headers=headers(body)).status_code == 400
    assert not queue.items


def test_ping_malformed_payload_and_headers(client_queue):
    client, queue = client_queue
    body = b"{}"
    assert client.post("/webhooks/github", content=body, headers=headers(body, "ping")).json() == {
        "status": "ignored"
    }
    assert client.post("/webhooks/github", content=body, headers=headers(body)).status_code == 400
    bad = headers(body)
    bad["X-GitHub-Delivery"] = "not-a-uuid"
    assert client.post("/webhooks/github", content=body, headers=bad).status_code == 400
    assert not queue.items


@pytest.mark.parametrize("failure,code", [(DeliveryConflict(),409), (QueueCapacity(),503)])
def test_admission_failures(client_queue, failure, code):
    client, queue = client_queue
    queue.failure = failure
    body = json.dumps(payload()).encode()
    assert client.post("/webhooks/github", content=body, headers=headers(body)).status_code == code


def test_legacy_backend_is_not_supported(monkeypatch):
    monkeypatch.setenv("EXECUTION_BACKEND", "trusted_local")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("SAAS_DATABASE_URL", "unused")
    with pytest.raises(ValueError, match="does not support"):
        create_app()
