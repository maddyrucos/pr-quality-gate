import base64

import pytest

pytest.importorskip("tree_sitter_python")

from pr_review.code_graph import GraphError, GraphNavigation
from pr_review.execution_models import RepositorySnapshot, SnapshotFile, snapshot_digest


def snapshot(sha: str, **files: str) -> RepositorySnapshot:
    data = [
        SnapshotFile(path=path, content_base64=base64.b64encode(text.encode()).decode())
        for path, text in files.items()
    ]
    return RepositorySnapshot(
        repository="owner/repo", head_sha=sha * 40, files=data, digest=snapshot_digest(data)
    )


def test_cross_file_navigation_and_revision_fence():
    base = snapshot(
        "a",
        **{
            "auth.py": "def verify():\n    return True\n",
            "web.py": "def endpoint():\n    verify()\n    missing()\n",
        },
    )
    head = snapshot(
        "b",
        **{
            "auth.py": "def verify():\n    return False\n",
            "web.py": "def endpoint():\n    verify()\n    missing()\n",
        },
    )
    tools = GraphNavigation(base, head)

    def call(tool, value, revision="head"):
        return tools.call(tool, {"revision": revision, "value": value})

    verify = call("find_symbol", "verify")["matches"][0]
    endpoint = call("get_callers", verify["id"])["matches"][0]["caller"]
    assert endpoint["path"] == "web.py"
    assert call("get_callees", endpoint["id"])["matches"][1]["resolution"] == "unresolved"
    assert "False" in call("read_symbol", verify["id"])["source"]
    with pytest.raises(GraphError):
        call("read_symbol", verify["id"], "base")
    old = call("find_symbol", "verify", "base")["matches"][0]
    assert "True" in call("read_symbol", old["id"], "base")["source"]


def test_candidates_are_not_resolved_and_invalid_paths_not_read():
    snap = snapshot(
        "a",
        **{
            "one.py": "def verify(): pass\n",
            "two.py": "def verify(): pass\n",
            "web.py": "def endpoint(obj):\n    obj.verify()\n",
            "bad.py": "def (",
            "secret.txt": "not Python",
        },
    )
    nav = GraphNavigation(snap, snap)
    endpoint = nav.call("find_symbol", {"revision": "head", "value": "endpoint"})["matches"][0]
    call = nav.call("get_callees", {"revision": "head", "value": endpoint["id"]})["matches"][0]
    assert call["candidate_count"] == 2
    assert call["resolution"] == "name_candidate"
    assert nav.status()["head"]["skipped"] == 1
    with pytest.raises(GraphError):
        nav.call("read_symbol", {"revision": "head", "value": "../../secret.txt"})
    with pytest.raises(GraphError):
        nav.call("find_symbol", {"revision": "head", "value": "verify", "path": "x"})


async def test_llm_tool_round_trip_returns_verified_graph_evidence(tmp_path):
    import json

    import httpx

    from pr_review.llm import LLMClient
    from pr_review.models import ChangedFile, Event, PRContext
    from pr_review.redaction import Redactor
    from pr_review.store import Store

    credentials = [
        "secret-value",
        "секрет-ключ",
        'quoted"credential',
        "back\\slash",
        "multi-line\ncredential",
    ]
    content = "\n".join(credentials)
    assert 'quoted"credential' in content
    base = snapshot("a", **{"app.py": "def run(): pass"})
    head = snapshot(
        "b",
        **{
            "app.py": "def run():\n    helper()\n",
            "lib.py": "def helper():\n    return '''" + content + "'''\n",
        },
    )
    navigation = GraphNavigation(base, head)
    ctx = PRContext(
        repository="owner/repo",
        pr_number=1,
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base_sha="a" * 40,
        title="Update",
        body="Spec: run",
        files=[ChangedFile(path="app.py", status="modified", after="def run():\n    helper()\n")],
    )
    symbol = navigation.call("find_symbol", {"revision": "head", "value": "helper"})["matches"][0]
    requests = []

    def handler(request):
        payload = json.loads(request.content)
        requests.append(payload)
        n = len(requests)
        assert "secret-value" not in request.content.decode()
        for message in payload["messages"]:
            if message["role"] == "tool":
                evidence = json.loads(message["content"])
                source = evidence.get("source", "")
                assert all(secret not in source for secret in credentials)
                if source:
                    assert source.count("[REDACTED]") == len(credentials)
        if n <= 2:
            args = {"revision": "head", "value": "helper" if n == 1 else symbol["id"]}
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": str(n),
                                        "type": "function",
                                        "function": {
                                            "name": "find_symbol" if n == 1 else "read_symbol",
                                            "arguments": json.dumps(args),
                                        },
                                    }
                                ],
                            },
                        }
                    ]
                },
            )
        assert any(
            "lib.py" in m.get("content", "") for m in payload["messages"] if m["role"] == "tool"
        )
        if n == 3:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "Ready"},
                        }
                    ]
                },
            )
        assert payload["response_format"]["type"] == "json_schema"
        assert not payload.get("tools")
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": '{"findings":[],"summary":"Inspected"}',
                        },
                    }
                ]
            },
        )

    async with httpx.AsyncClient(
        base_url="http://localhost/v1/", transport=httpx.MockTransport(handler)
    ) as http:
        llm = LLMClient(http, "test-model", Redactor(credentials))
        result = await llm.review("bug", ctx, graph=navigation)
        assert result.summary == "Inspected"
        assert len(requests) == 4
        assert "secret-value" not in json.dumps(llm.history)
        for record in llm.history:
            for message in record["request"]["messages"]:
                if message["role"] == "tool":
                    source = json.loads(message["content"]).get("source", "")
                    assert all(secret not in source for secret in credentials)
        # Exercise the actual persistent audit sink too, not only in-memory history.
        store = Store(tmp_path, Redactor(credentials))
        await store.initialize()
        run, _, _ = await store.enqueue(
            Event(repository="owner/repo", pr_number=1, head_sha="b" * 40),
            "graph-test",
            "digest",
            10,
        )
        await store.audit(run["id"], "llm_transcript", llm.history)
        audit_rows = await store.audit_events(run["id"])
        mirror = [
            json.loads(line) for line in (tmp_path / f"{run['id']}.jsonl").read_text().splitlines()
        ]
        assert mirror == audit_rows
        for record in audit_rows[-1]["data"]:
            for message in record["request"]["messages"]:
                if message["role"] == "tool":
                    source = json.loads(message["content"]).get("source", "")
                    assert all(secret not in source for secret in credentials)


def test_absolute_import_alias_prioritizes_target_not_exact_resolution():
    snap = snapshot(
        "a",
        **{
            "aaa.py": "def verify(): pass",
            "lib/auth.py": "def verify(): pass",
            "app.py": "from lib.auth import verify as check\ndef endpoint():\n    check()",
        },
    )
    nav = GraphNavigation(snap, snap)
    endpoint = nav.call("find_symbol", {"revision": "head", "value": "endpoint"})["matches"][0]
    call = nav.call("get_callees", {"revision": "head", "value": endpoint["id"]})["matches"][0]
    assert call["candidate_count"] == 2
    assert call["resolution"] == "name_candidate"
    assert call["candidates"][0]["path"] == "lib/auth.py"
    assert call["import_hint"] == "lib.auth"


def test_large_callee_results_keep_partial_rows_and_total():
    import json

    from pr_review.code_graph import MAX_TOOL_BYTES

    snap = snapshot(
        "a",
        **{
            "aaa/deep/client.py": "class Provider:\n    def execute(self): pass",
            "bbb/deep/client.py": "class Provider:\n    def execute(self): pass",
            "ccc/deep/client.py": "class Provider:\n    def execute(self): pass",
            "app.py": "def endpoint(client):\n" + "    client.execute()\n" * 20,
        },
    )
    nav = GraphNavigation(snap, snap)
    endpoint = nav.call("find_symbol", {"revision": "head", "value": "endpoint"})["matches"][0]
    result = nav.call("get_callees", {"revision": "head", "value": endpoint["id"]})
    assert result["total_matches"] == 20
    assert 0 < len(result["matches"]) < 15
    assert result["truncated"]
    assert result["matches"][0]["candidate_count"] == 3
    assert len(json.dumps(result).encode()) <= MAX_TOOL_BYTES


def test_unicode_source_observation_trims_prefix_to_serialized_limit():
    import json

    from pr_review.code_graph import MAX_TOOL_BYTES, bound_observation

    # Escaping astral characters expands JSON representation relative to UTF-8 fragments.
    observation = {"source": "🐄" * 3000, "truncated": False, "symbol": {"path": "app.py"}}
    result = bound_observation(observation)
    assert result["truncated"]
    assert 0 < len(result["source"]) < len(observation["source"])
    assert observation["source"].startswith(result["source"])
    assert len(json.dumps(result).encode()) <= MAX_TOOL_BYTES


def test_redaction_expansion_keeps_bound():
    import json

    from pr_review.code_graph import MAX_TOOL_BYTES, bound_observation
    from pr_review.redaction import Redactor

    observation = {"source": "z" * 3000, "truncated": False}
    result = bound_observation(Redactor(["z"]).value(observation))
    assert result["truncated"]
    assert result["source"].startswith("[REDACTED]")
    assert len(json.dumps(result).encode()) <= MAX_TOOL_BYTES
