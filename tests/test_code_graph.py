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
    boundary_secret = "EXACT_CONFIG_CREDENTIAL_0123456789ABCDEF-END"
    prefix = "def helper():\n    return '''" + content + "\n"
    padding = "x" * (2980 - len(prefix.encode()))
    credentials.append(boundary_secret)
    full_source = prefix + padding + boundary_secret + "z" * 100 + "'''\n"
    assert 2980 == len(full_source.split(boundary_secret)[0].encode())
    base = snapshot("a", **{"app.py": "def run(): pass"})
    head = snapshot(
        "b",
        **{
            "app.py": "def run():\n    helper()\n",
            "lib.py": full_source,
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
                assert "EXACT_CONFIG_CREDE" not in source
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
                    assert "EXACT_CONFIG_CREDE" not in source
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
                    assert "EXACT_CONFIG_CREDE" not in source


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


def test_full_symbol_scrub_precedes_unicode_json_and_fragment_bounds():
    import json

    from pr_review.code_graph import MAX_FRAGMENT, MAX_TOOL_BYTES
    from pr_review.redaction import Redactor

    secret = "EXACT_CONFIG_CREDENTIAL_0123456789ABCDEF-END"
    # This fixture crossed the original 8KB serialized cap in the middle of
    # the configured secret. Ensure any returned prefix comes from scrubbed text.
    for padding in (1200, 1250, 1300, 1350):
        source = "def target():\n    return '''" + "Ж" * padding + secret + "Ж" * 200 + "'''"
        snap = snapshot("a", **{"source.py": source})
        nav = GraphNavigation(snap, snap)
        symbol = nav.call("find_symbol", {"revision": "head", "value": "target"})["matches"][0]
        result = nav.call(
            "read_symbol", {"revision": "head", "value": symbol["id"]}, redactor=Redactor([secret])
        )
        assert "EXACT_CONFIG_CREDE" not in result["source"]
        assert secret not in result["source"]
        assert len(result["source"].encode()) <= MAX_FRAGMENT
        assert len(json.dumps(result).encode()) <= MAX_TOOL_BYTES
        assert result["truncated"]


async def test_combined_graph_cwe_envelopes_drop_cards_and_preserve_final(monkeypatch):
    import json

    import httpx

    import pr_review.llm as llm_module
    from pr_review import security_knowledge as kb
    from pr_review.llm import LLMClient
    from pr_review.models import ChangedFile, PRContext
    from pr_review.redaction import Redactor

    source = "cursor.execute(sql, bound_values)\nrequire_auth()\ntarget_url = safe_destination\n"
    snap = snapshot("a", **{"source.py": "def target():\n    pass\n"})
    navigation = GraphNavigation(snap, snap)
    ctx = PRContext(
        repository="owner/repo",
        pr_number=1,
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base_sha="a" * 40,
        title="Update",
        body="Spec: " + "x" * 181000,
        files=[ChangedFile(path="app.py", status="added", after=source)],
    )
    assert len(kb.select(ctx).cards) >= 1
    seen = []

    def handler(request):
        payload = json.loads(request.content)
        seen.append(payload)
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
        base = LLMClient(http, "test-model", Redactor())
        await base.review("security", ctx, graph=navigation)
        assert len(seen) == 2
        budget = max(len(json.dumps(p).encode()) for p in seen)
        monkeypatch.setattr(llm_module, "MAX_CONTEXT_BYTES", budget)
        seen.clear()
        enabled = LLMClient(http, "test-model", Redactor(), security_knowledge_enabled=True)
        result = await enabled.review("security", ctx, graph=navigation)
        assert result.summary == "Inspected" and len(seen) == 2
        assert all(len(json.dumps(p).encode()) <= budget for p in seen)
        assert all(
            json.loads(p["messages"][1]["content"])["untrusted_pr"] == ctx.model_dump()
            for p in seen
        )
        assert enabled.history[0]["security_knowledge"]["routed_cwe_ids"]
        assert enabled.history[0]["security_knowledge"]["included_cwe_ids"] == []
        assert "response_format" in seen[-1] and "tools" not in seen[-1]


async def test_graph_history_budget_omits_unsent_pair_and_still_structured(monkeypatch):
    import json

    import httpx

    import pr_review.llm as llm_module
    from pr_review.llm import LLMClient
    from pr_review.models import ChangedFile, PRContext
    from pr_review.redaction import Redactor

    snap = snapshot("a", **{"source.py": "def target():\n    return 'x'\n"})
    nav = GraphNavigation(snap, snap)
    symbol = nav.call("find_symbol", {"revision": "head", "value": "target"})["matches"][0]
    ctx = PRContext(
        repository="owner/repo",
        pr_number=1,
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base_sha="a" * 40,
        title="Update",
        body="Spec: " + "x" * 181000,
        files=[ChangedFile(path="app.py", status="added", after="def run(): pass")],
    )
    seen = []
    probe = True

    def handler(request):
        payload = json.loads(request.content)
        seen.append(payload)
        if "tools" in payload and not probe:
            args = {"revision": "head", "value": symbol["id"]}
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": "r" * 7000,
                                "tool_calls": [
                                    {
                                        "id": "call-1",
                                        "type": "function",
                                        "function": {
                                            "name": "read_symbol",
                                            "arguments": json.dumps(args),
                                        },
                                    }
                                ],
                            },
                        }
                    ]
                },
            )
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
        base = LLMClient(http, "test-model", Redactor())
        await base.review("bug", ctx, graph=nav)
        monkeypatch.setattr(
            llm_module, "MAX_CONTEXT_BYTES", max(len(json.dumps(p).encode()) for p in seen)
        )
        seen.clear()
        probe = False
        enabled = LLMClient(http, "test-model", Redactor())
        result = await enabled.review("bug", ctx, graph=nav)
        assert result.summary == "Inspected"
        assert len(seen) == 2 and "response_format" in seen[-1]
        assert not any(m.get("tool_call_id") for m in seen[-1]["messages"])
        assert "budget_limited" in seen[-1]["messages"][-1]["content"]
        assert enabled.history[-1]["graph_navigation"] == {
            "status": "budget_limited",
            "accepted_actions": 0,
        }
        assert json.loads(seen[-1]["messages"][1]["content"])["untrusted_pr"] == ctx.model_dump()
