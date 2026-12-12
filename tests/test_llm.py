import json

import httpx
import pytest

from pr_review.llm import MAX_CONTEXT_BYTES, MAX_RESPONSE_BYTES, LLMClient, LLMError
from pr_review.models import ChangedFile, PRContext
from pr_review.redaction import Redactor


def context() -> PRContext:
    return PRContext(
        repository="acme/service",
        pr_number=1,
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base_sha="a" * 40,
        title="Update",
        body="Spec: Keep authorization",
        files=[
            ChangedFile(
                path="app.py", status="modified", after="def run():\n    pass\n", added_lines=[1, 2]
            )
        ],
    )


def response(value: object, finish: str = "stop") -> httpx.Response:
    content = value if isinstance(value, str) else json.dumps(value)
    return httpx.Response(
        200,
        json={
            "choices": [
                {
                    "finish_reason": finish,
                    "message": {"role": "assistant", "content": content},
                }
            ]
        },
    )


def client(handler: object, redactor: Redactor | None = None, retries: int = 0) -> LLMClient:
    return LLMClient(
        httpx.AsyncClient(
            base_url="http://localhost:1234/v1/", transport=httpx.MockTransport(handler)
        ),
        "local-model",
        redactor or Redactor(),
        retries=retries,
    )


def test_redaction_handles_known_common_and_nested_secrets():
    redactor = Redactor(["known-credential"])
    data = {
        "message": "known-credential ghp_" + "A" * 36 + " password='hunter2'",
        "nested": {"access_token": "unknown-value"},
        "private": "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
    }
    clean = json.dumps(redactor.value(data))
    for secret in ["known-credential", "A" * 36, "hunter2", "unknown-value", "abc"]:
        assert secret not in clean
    assert "[REDACTED]" in clean


async def test_redacts_before_http_and_before_history():
    seen = []

    def handler(request):
        seen.append(request)
        assert b"sensitive-credential" not in request.content
        assert request.url.path == "/v1/chat/completions"
        return response("Echo sensitive-credential")

    llm = client(handler, Redactor(["sensitive-credential"]))
    message = await llm.complete([{"role": "user", "content": "sensitive-credential"}])
    assert message["content"] == "Echo [REDACTED]"
    assert "sensitive-credential" not in json.dumps(llm.history)
    assert len(seen) == 1
    await llm.client.aclose()


async def test_intent_contradiction_is_structured():
    def handler(request):
        payload = json.loads(request.content)
        assert payload["response_format"]["type"] == "json_schema"
        assert "untrusted evidence" in payload["messages"][0]["content"]
        return response(
            {
                "appropriate": False,
                "uncertain": False,
                "reason": "The change removes required authorization.",
            }
        )

    llm = client(handler)
    result = await llm.evaluate_intent(context())
    assert result.appropriate is False
    await llm.client.aclose()


@pytest.mark.parametrize(
    "value",
    [
        "not json",
        '{"appropriate": true, "appropriate": false, "reason": "duplicate"}',
        {"appropriate": "yes", "reason": "wrong type"},
        {"appropriate": True, "reason": "fine", "override_policy": True},
        {"appropriate": True, "reason": "Missing uncertainty indication"},
    ],
)
async def test_invalid_structured_output_fails_without_retry(value):
    seen = []

    def handler(request):
        seen.append(request)
        return response(value)

    llm = client(handler, retries=2)
    with pytest.raises(LLMError, match="structured"):
        await llm.evaluate_intent(context())
    assert len(seen) == 1
    assert llm.history[0]["error"] == "Invalid structured LLM output"
    await llm.client.aclose()


@pytest.mark.parametrize("status", [429, 500, 503])
async def test_transient_http_errors_retry_with_cap(monkeypatch, status):
    attempts = []
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)

    def handler(request):
        attempts.append(request)
        if len(attempts) < 3:
            return httpx.Response(status, headers={"Retry-After": "1000"})
        return response("done")

    monkeypatch.setattr("pr_review.llm.asyncio.sleep", sleep)
    llm = client(handler, retries=2)
    assert (await llm.complete([{"role": "user", "content": "review"}]))["content"] == "done"
    assert len(attempts) == 3
    assert sleeps == [10, 10]
    await llm.client.aclose()


async def test_transport_failure_has_bounded_retry_and_no_secret_error(monkeypatch):
    attempts = []

    async def sleep(seconds):
        pass

    def handler(request):
        attempts.append(request)
        raise httpx.ConnectError("sensitive-credential", request=request)

    monkeypatch.setattr("pr_review.llm.asyncio.sleep", sleep)
    llm = client(handler, retries=2)
    with pytest.raises(LLMError, match="transport unavailable"):
        await llm.complete([{"role": "user", "content": "review"}])
    assert len(attempts) == 3
    assert "sensitive-credential" not in json.dumps(llm.history)
    await llm.client.aclose()


@pytest.mark.parametrize("status", [302, 400, 401, 403])
async def test_permanent_failure_and_redirect_are_not_retried(status):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(status, headers={"location": "https://external.example"})

    llm = client(handler, retries=2)
    with pytest.raises(LLMError, match="rejected"):
        await llm.complete([{"role": "user", "content": "review"}])
    assert len(calls) == 1
    await llm.client.aclose()


@pytest.mark.parametrize("file,line", [("other.py", 1), ("app.py", 3), ("../app.py", 1)])
async def test_invalid_finding_location_is_rejected(file, line):
    llm = client(
        lambda request: response(
            {
                "findings": [
                    {
                        "file": file,
                        "line": line,
                        "severity": "high",
                        "confidence": 0.9,
                        "evidence": "Unsafe operation",
                        "recommendation": "Validate input",
                    }
                ],
                "summary": "Potential defect",
            }
        )
    )
    with pytest.raises(LLMError, match="unavailable changed source"):
        await llm.review("security", context())
    await llm.client.aclose()


async def test_valid_security_and_bug_findings():
    llm = client(
        lambda request: response(
            {
                "findings": [
                    {
                        "file": "app.py",
                        "line": 1,
                        "severity": "critical",
                        "confidence": 0.95,
                        "evidence": "Concrete defect",
                        "recommendation": "Apply validation",
                    }
                ],
                "summary": "Evidence summary",
            }
        )
    )
    for kind in ["security", "bug"]:
        result = await llm.review(kind, context())
        assert result.findings[0].confidence == 0.95
    await llm.client.aclose()


async def test_missing_findings_is_not_interpreted_as_clean_review():
    llm = client(lambda request: response({"summary": "Looks good"}))
    with pytest.raises(LLMError, match="structured"):
        await llm.review("security", context())
    await llm.client.aclose()


@pytest.mark.parametrize("removed_file", [False, True])
async def test_removed_authorization_can_receive_critical_security_finding(removed_file):
    ctx = context()
    ctx.files = [
        ChangedFile(
            path="app.py",
            status="removed" if removed_file else "modified",
            before="def run():\n    require_auth()\n    return private_data()\n",
            after="" if removed_file else "def run():\n    return private_data()\n",
            added_lines=[],
        )
    ]

    def handler(request):
        prompt = json.loads(request.content)["messages"][0]["content"]
        assert "preimage" in prompt
        return response(
            {
                "findings": [
                    {
                        "file": "app.py",
                        "line": 2,
                        "severity": "critical",
                        "confidence": 0.95,
                        "evidence": "Deleted preimage line 2 removes require_auth().",
                        "recommendation": "Restore authentication before accessing private data.",
                    }
                ],
                "summary": "The deletion removes authorization.",
            }
        )

    llm = client(handler)
    review = await llm.review("security", ctx)
    assert review.findings[0].severity == "critical"
    await llm.client.aclose()


async def test_context_limit_fails_before_network():
    llm = client(lambda request: pytest.fail("No network call expected"))
    with pytest.raises(LLMError, match="context exceeds"):
        await llm.complete([{"role": "user", "content": "x" * MAX_CONTEXT_BYTES}])
    await llm.client.aclose()


async def test_response_limit_and_truncated_completion_fail():
    llm = client(lambda request: response("x" * MAX_RESPONSE_BYTES))
    with pytest.raises(LLMError, match="response exceeds"):
        await llm.complete([{"role": "user", "content": "review"}])
    await llm.client.aclose()
    llm = client(lambda request: response("partial", finish="length"))
    with pytest.raises(LLMError, match="Invalid LLM response"):
        await llm.complete([{"role": "user", "content": "review"}])
    await llm.client.aclose()


async def test_tool_call_requires_strict_json_arguments():
    llm = client(
        lambda request: httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": "Inspect changed files",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {"name": "get_diff", "arguments": "{}"},
                                }
                            ],
                        },
                    }
                ]
            },
        )
    )
    message = await llm.complete([{"role": "user", "content": "review"}])
    assert message["tool_calls"][0]["function"]["name"] == "get_diff"
    await llm.client.aclose()


async def test_private_reasoning_fields_are_not_logged():
    llm = client(
        lambda request: httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": "Evidence summary",
                            "reasoning_content": "private-chain-of-thought",
                        },
                    }
                ]
            },
        )
    )
    await llm.complete([{"role": "user", "content": "review"}])
    assert "private-chain-of-thought" not in json.dumps(llm.history)
    await llm.client.aclose()
