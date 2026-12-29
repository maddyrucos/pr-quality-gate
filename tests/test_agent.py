"""Orchestration acceptance tests: repository code is never executed by these fakes."""

import asyncio
import json

import pytest

from pr_review.agent import ReviewAgent, ToolError
from pr_review.analysis import analyze_test_diff
from pr_review.llm import LLMError
from pr_review.models import (
    ChangedFile,
    CheckResult,
    CoverageResult,
    Decision,
    Finding,
    GateResult,
    IntentResult,
    PRContext,
    ReviewResult,
)
from pr_review.sandbox import SandboxError, UnavailableSandbox


def context():
    return PRContext(
        repository="org/repo",
        pr_number=7,
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base_sha="a" * 40,
        title="Add widget",
        body="Description: Add a widget.\nSpec: Return the widget value.\n"
        "Change Type: new_functionality",
        files=[
            ChangedFile(
                path="src/widget.py",
                status="added",
                after="def widget():\n    return 1\n",
                added_lines=[1, 2],
            ),
            ChangedFile(
                path="tests/test_widget.py",
                status="added",
                after="from src.widget import widget\ndef test_widget():\n"
                "    assert widget() == 1\n",
                added_lines=[1, 2, 3],
            ),
        ],
        config_files={"pytest.ini": "[pytest]\ntestpaths=tests"},
    )


def tool_message(name="post_github_decision", arguments=None):
    return {
        "role": "assistant",
        "content": "Finalize based on recorded evidence.",
        "tool_calls": [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments or {})},
            }
        ],
    }


class FakeSandbox:
    def __init__(self, events):
        self.events = events
        self.syntax_ok = True
        self.subset_ok = True
        self.full_ok = True
        self.error = None

    async def check_syntax(self, ctx):
        self.events.append("syntax")
        if self.error:
            raise self.error
        return CheckResult(
            ok=self.syntax_ok, output="Syntax accepted" if self.syntax_ok else "SyntaxError"
        )

    async def run_tests(self, ctx, commands, *, full):
        self.events.append("full" if full else "subset")
        ok = self.full_ok if full else self.subset_ok
        return CheckResult(
            ok=ok,
            output="2 passed" if ok else "test_widget failed",
            runtime_seconds=0.1,
            failed_tests=[] if ok else ["test_widget"],
            artifacts=["https://artifacts.internal/tests.txt"],
        )

    async def coverage(self, ctx):
        self.events.append("coverage")
        return CoverageResult(available=False, note="Coverage tooling unavailable")

    async def cancel(self, run_id):
        self.events.append("sandbox_cancel")


class FakeLLM:
    def __init__(self, events):
        self.events = events
        self.history = []
        self.intent = IntentResult(
            appropriate=True, uncertain=False, reason="Spec matches product."
        )
        self.findings = {}
        self.action = "post_github_decision"
        self.arguments = {}
        self.error = None
        self.review_error = None
        self.hold_reviews = False
        self.started = set()
        self.reviews_started = asyncio.Event()
        self.release_reviews = asyncio.Event()
        self.review_cancelled = set()
        self.complete_calls = 0

    async def evaluate_intent(self, ctx):
        self.events.append("intent")
        if self.error:
            raise self.error
        return self.intent

    async def review(self, kind, ctx):
        self.events.append(kind + "_start")
        self.started.add(kind)
        if self.started == {"security", "bug"}:
            self.reviews_started.set()
        try:
            # A sequential implementation deadlocks here, making concurrency observable.
            await self.reviews_started.wait()
            if self.review_error and kind == "security":
                raise self.review_error
            if self.hold_reviews:
                await self.release_reviews.wait()
            self.events.append(kind + "_done")
            return ReviewResult(findings=self.findings.get(kind, []), summary=kind + " evidence")
        except asyncio.CancelledError:
            self.review_cancelled.add(kind)
            self.events.append(kind + "_cancelled")
            raise

    async def complete(self, messages, tools=None):
        self.events.append("react")
        self.complete_calls += 1
        return tool_message(self.action, self.arguments)


def build(ctx=None, sandbox=None):
    events = []
    records = []
    llm = FakeLLM(events)
    sandbox = sandbox or FakeSandbox(events)

    async def audit(event, value):
        records.append((event, value))
        events.append("audit_" + event)

    agent = ReviewAgent(ctx or context(), sandbox, llm, audit)
    return agent, sandbox, llm, records, events


async def run(agent):
    async with asyncio.timeout(2):
        return await agent.run()


@pytest.mark.parametrize(
    "body,expected",
    [
        ("Spec: Return the value.\nChange Type: new_functionality", Decision.BLOCK),
        ("Description: Add widget.\nChange Type: new_functionality", Decision.BLOCK),
        ("Description: Add widget.\nSpec: Return the value.", Decision.HUMAN),
        ("Description: Add widget.\nSpec: Return the value.\nChange Type: unclear", Decision.HUMAN),
    ],
)
async def test_context_requirements_stop_before_execution(body, expected):
    ctx = context()
    ctx.body = body
    agent, _, llm, records, events = build(ctx)
    result = await run(agent)
    assert result.decision == expected
    assert "syntax" not in events
    assert not llm.started
    assert records[-1][0] == "decision"
    assert records[-2][0] == "llm_transcript"


async def test_contradictory_product_intent_blocks_before_execution():
    agent, _, llm, _, events = build()
    llm.intent = IntentResult(
        appropriate=False, reason="Removing authorization contradicts product security."
    )
    result = await run(agent)
    assert result.decision == Decision.BLOCK
    assert any(g.gate == "intent" and "authorization" in g.reasons[0] for g in result.gates)
    assert "syntax" not in events
    assert not llm.started


async def test_syntax_error_blocks_without_running_tests_or_reviewers():
    agent, sandbox, llm, _, events = build()
    sandbox.syntax_ok = False
    result = await run(agent)
    assert result.decision == Decision.BLOCK
    assert "subset" not in events and "full" not in events
    assert not llm.started


@pytest.mark.parametrize("subset_ok,full_ok", [(False, True), (True, False)])
async def test_failing_tests_block_and_failed_subset_prevents_full(subset_ok, full_ok):
    agent, sandbox, llm, _, events = build()
    sandbox.subset_ok, sandbox.full_ok = subset_ok, full_ok
    result = await run(agent)
    assert result.decision == Decision.BLOCK
    assert ("full" in events) == subset_ok
    assert not llm.started
    assert any(t.failed_tests == ["test_widget"] for t in result.tests)


async def test_executable_change_without_infrastructure_blocks():
    ctx = context()
    ctx.config_files = {}
    agent, _, llm, _, events = build(ctx)
    result = await run(agent)
    assert result.decision == Decision.BLOCK
    assert any("No test infrastructure" in reason for g in result.gates for reason in g.reasons)
    assert "subset" not in events and "full" not in events
    assert not llm.started


@pytest.mark.parametrize(
    "change_type,path", [("docs_only", "README.md"), ("config_only", "settings.json")]
)
async def test_nonexecutable_exemption_requires_available_sandbox(change_type, path):
    ctx = context()
    ctx.config_files = {}
    ctx.files = [ChangedFile(path=path, status="modified", before="old", after="new")]
    ctx.body = ctx.body.replace("new_functionality", change_type)
    agent, _, llm, _, events = build(ctx)
    result = await run(agent)
    assert result.decision == Decision.PASS
    assert "syntax" in events
    assert "subset" not in events and "full" not in events
    assert llm.started == {"security", "bug"}
    assert any("exemption" in note for g in result.gates for note in g.notes)


async def test_new_functionality_without_added_test_behavior_blocks():
    ctx = context()
    ctx.files = ctx.files[:1]
    agent, _, llm, _, _ = build(ctx)
    result = await run(agent)
    assert result.decision == Decision.BLOCK
    assert any("New functionality requires" in reason for g in result.gates for reason in g.reasons)
    assert not llm.started


def weakened_context(kind):
    ctx = context()
    ctx.body = ctx.body.replace("new_functionality", "modification_of_existing_behavior")
    ctx.files[0].status = "modified"
    ctx.files[0].before = "def widget():\n    return 0\n"
    test = ctx.files[1]
    test.status = "modified"
    test.before = "from src.widget import widget\ndef test_widget():\n    assert widget() == 0\n"
    if kind == "removed":
        test.status = "removed"
        test.after = ""
    elif kind == "skip":
        test.after = "import pytest\n@pytest.mark.skip(reason='later')\n" + test.before
    else:
        test.after = "from src.widget import widget\ndef test_widget():\n    assert widget()\n"
    return ctx


@pytest.mark.parametrize("kind", ["weakened", "removed", "skip"])
async def test_test_weakening_without_exact_justification_blocks(kind):
    agent, _, llm, _, _ = build(weakened_context(kind))
    result = await run(agent)
    assert result.decision == Decision.BLOCK
    assert any("Unjustified test weakening" in reason for g in result.gates for reason in g.reasons)
    assert not llm.started


async def test_justified_weakening_with_relevant_test_edit_passes_with_note():
    ctx = weakened_context("weakened")
    findings = analyze_test_diff(ctx.files)
    assert findings
    ctx.body += "\n" + "\n".join(
        "Justification: "
        + finding.id
        + " The specification explicitly changes the expected contract."
        for finding in findings
    )
    agent, _, llm, _, _ = build(ctx)
    result = await run(agent)
    assert result.decision == Decision.PASS
    assert llm.started == {"security", "bug"}
    assert all(any(f.id in note for g in result.gates for note in g.notes) for f in findings)


async def test_clean_run_triggers_parallel_reviewers_after_gates_and_finalizes():
    agent, _, llm, records, events = build()
    result = await run(agent)
    assert result.decision == Decision.PASS
    assert llm.started == {"security", "bug"}
    assert events.index("subset") < events.index("full") < events.index("coverage")
    assert events.index("coverage") < events.index("security_start")
    assert events.index("coverage") < events.index("bug_start")
    assert events.index("react") > events.index("security_done")
    assert events.index("react") > events.index("bug_done")
    assert agent.finished and llm.complete_calls == 1
    calls = [value for event, value in records if event == "tool_call"]
    observations = [value for event, value in records if event == "tool_observation"]
    assert len(calls) == len(observations) == agent.steps
    assert all({"step", "thought", "action", "arguments"} <= value.keys() for value in calls)
    assert calls[-1]["action"] == "post_github_decision"
    assert result.artifacts == ["https://artifacts.internal/tests.txt"] * 2
    assert any("Advisory fallback" in note for g in result.gates for note in g.notes)


@pytest.mark.parametrize(
    "severity,confidence,expected",
    [
        ("critical", 0.95, Decision.BLOCK),
        ("high", 0.8, Decision.BLOCK),
        ("high", 0.7, Decision.HUMAN),
        ("medium", 0.95, Decision.HUMAN),
        ("low", 0.95, Decision.PASS),
    ],
)
async def test_subagent_findings_control_final_decision(severity, confidence, expected):
    agent, _, llm, _, _ = build()
    llm.findings["security"] = [
        Finding(
            file="src/widget.py",
            line=2,
            severity=severity,
            confidence=confidence,
            evidence="Concrete defect evidence",
            recommendation="Validate the input.",
        )
    ]
    result = await run(agent)
    assert result.decision == expected
    assert len(result.findings) == 1
    assert llm.complete_calls == (1 if expected == Decision.PASS else 0)


async def test_unavailable_sandbox_blocks_with_audited_decision():
    agent, _, llm, records, _ = build(sandbox=UnavailableSandbox())
    result = await run(agent)
    assert result.decision == Decision.BLOCK
    assert any(g.gate == "sandbox" for g in result.gates)
    assert not llm.started
    assert records[-1][1]["decision"] == Decision.BLOCK


async def test_sandbox_execution_error_blocks():
    agent, sandbox, _, _, _ = build()
    sandbox.error = SandboxError("runsc failed")
    result = await run(agent)
    assert result.decision == Decision.BLOCK
    assert result.gates[-1].reasons == ["runsc failed"]


async def test_all_thirteen_tools_have_strict_closed_schemas():
    agent, _, _, _, _ = build()
    schemas = agent.registry.schemas()
    assert {schema["function"]["name"] for schema in schemas} == {
        "get_pr_metadata",
        "get_diff",
        "read_file",
        "list_changed_files",
        "check_syntax",
        "run_tests",
        "analyze_test_diff",
        "compute_diff_coverage",
        "classify_change",
        "spawn_security_subagent",
        "spawn_bug_subagent",
        "request_human_review",
        "post_github_decision",
    }
    for schema in schemas:
        assert schema["function"]["strict"] is True
        assert schema["function"]["parameters"]["additionalProperties"] is False
        with pytest.raises(ToolError, match="schema"):
            await agent.registry.call(schema["function"]["name"], {"unauthorized": True})


async def test_step_budget_is_exactly_thirty_then_human_review():
    agent, _, llm, records, _ = build()
    llm.action = "get_pr_metadata"
    result = await run(agent)
    assert result.decision == Decision.HUMAN
    assert agent.steps == 30
    assert len([r for r in records if r[0] == "tool_call"]) == 30
    assert "budget exhausted" in result.gates[-1].reasons[0]
    with pytest.raises(ToolError, match="budget"):
        await agent.step("get_diff", {}, "One step too many")
    assert agent.steps == 30


async def test_malicious_publication_cannot_override_gates():
    agent, _, _, _, _ = build()
    with pytest.raises(ToolError, match="mandatory"):
        await agent.registry.call("post_github_decision", {})
    with pytest.raises(ToolError, match="schema"):
        await agent.registry.call("post_github_decision", {"decision": "pass"})
    agent.finalizable = True
    agent.reviewers = {
        "security": ReviewResult(summary="Complete"),
        "bug": ReviewResult(summary="Complete"),
    }
    agent.ledger.append(GateResult(gate="tests", decision=Decision.BLOCK, reasons=["Failed"]))
    result = await agent.registry.call("post_github_decision", {})
    assert result["decision"] == Decision.BLOCK
    result = await agent.registry.call("request_human_review", {"reason": "Override failure"})
    assert result["decision"] == Decision.BLOCK


async def test_llm_failure_requests_human_review():
    agent, _, llm, records, _ = build()
    llm.error = LLMError("LM Studio unavailable")
    result = await run(agent)
    assert result.decision == Decision.HUMAN
    assert records[-2][0] == "llm_transcript"
    assert not llm.started


async def test_cancellation_joins_both_reviewers_before_final_audit():
    agent, _, llm, records, events = build()
    llm.hold_reviews = True
    task = asyncio.create_task(agent.run())
    async with asyncio.timeout(2):
        await llm.reviews_started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert records[-1][1]["decision"] == Decision.HUMAN
    assert records[-1][1]["gates"][-1]["gate"] == "interrupted"
    assert llm.review_cancelled == {"security", "bug"}
    assert events.index("audit_decision") > events.index("security_cancelled")
    assert events.index("audit_decision") > events.index("bug_cancelled")
    assert records[-2][0] == "llm_transcript"
    assert llm.complete_calls == 0


async def test_reviewer_failure_cancels_and_joins_other_reviewer():
    agent, _, llm, _, events = build()
    llm.review_error = LLMError("Reviewer malformed output")
    llm.hold_reviews = True
    result = await run(agent)
    assert result.decision == Decision.HUMAN
    assert llm.review_cancelled == {"bug"}
    assert events.index("audit_decision") > events.index("bug_cancelled")
    assert llm.complete_calls == 0


async def test_unknown_tool_fails_to_human_with_observation():
    agent, _, llm, records, _ = build()
    llm.action = "execute_on_host"
    result = await run(agent)
    assert result.decision == Decision.HUMAN
    assert any(
        event == "tool_observation" and value.get("error") == "Unknown tool"
        for event, value in records
    )


async def test_read_file_cannot_escape_pinned_snapshot_and_execution_is_cached():
    agent, sandbox, _, _, events = build()
    with pytest.raises(ToolError, match="outside"):
        await agent.registry.call("read_file", {"path": "/etc/passwd", "revision": "head"})
    with pytest.raises(ToolError, match="schema"):
        await agent.registry.call("read_file", {"path": "src/widget.py", "revision": "HEAD"})
    value = await agent.registry.call("read_file", {"path": "src/widget.py", "revision": "head"})
    assert value["content"] == context().files[0].after
    await agent.registry.call("check_syntax", {})
    await agent.registry.call("check_syntax", {})
    assert events.count("syntax") == 1
    assert sandbox.syntax_ok


async def test_unexpected_execution_exception_never_audits_partial_pass():
    agent, sandbox, _, records, _ = build()
    sandbox.error = RuntimeError("Unexpected adapter defect")
    with pytest.raises(RuntimeError):
        await run(agent)
    assert records[-1][0] == "decision"
    assert records[-1][1]["decision"] == Decision.BLOCK


async def test_incremental_model_tools_scope_and_comments():
    from pr_review.models import PRComment

    ctx = context()
    ctx.review_base_sha = "c" * 40
    ctx.review_files = [ChangedFile(
        path="src/widget.py", status="modified", before="def widget():\n    return 0\n",
        after=ctx.files[0].after, patch="delta",
    )]
    ctx.comments = [PRComment(id=1, kind="inline", author="reviewer", body="A PR concern")]
    agent, _, llm, _, _ = build(ctx)
    old_intent, old_review, old_complete = llm.evaluate_intent, llm.review, llm.complete

    def assert_model_scope(view):
        assert [file.path for file in view.files] == ["src/widget.py"]
        assert view.comments[0].body == "A PR concern"
        assert view.review_base_sha == "c" * 40
        assert view.review_files is None

    async def evaluate(scope):
        assert_model_scope(scope)
        return await old_intent(scope)

    async def review(kind, scope):
        assert_model_scope(scope)
        return await old_review(kind, scope)

    async def complete(messages, tools=None):
        data = json.loads(messages[1]["content"])
        assert [file["path"] for file in data["context"]["files"]] == ["src/widget.py"]
        assert data["context"]["comments"][0]["body"] == "A PR concern"
        return await old_complete(messages, tools)

    llm.evaluate_intent, llm.review, llm.complete = evaluate, review, complete
    assert (await run(agent)).decision == Decision.PASS  # full PR test mapping preserved
    assert [file["path"] for file in await agent._files()] == ["src/widget.py"]
    assert (await agent._diff())["base_diff"] == "delta"
    with pytest.raises(ToolError, match="outside"):
        await agent._read("tests/test_widget.py", "head")


async def test_graph_opt_in_is_passed_to_both_reviewers_after_gates():
    agent, sandbox, llm, records, events = build()
    agent.code_graph_enabled = True
    graph = type("Graph", (), {"status": lambda self: {"head": {"sha": "b" * 40}}})()
    views = []
    original = llm.review

    async def navigation(ctx):
        assert ctx.head_sha == agent.context.head_sha
        assert "coverage" in events
        return graph

    async def review(kind, ctx, *, graph):
        views.append((kind, graph))
        return await original(kind, ctx)

    sandbox.graph_navigation = navigation
    llm.review = review
    result = await run(agent)
    assert result.decision == Decision.PASS
    assert {kind for kind, view in views if view is graph} == {"security", "bug"}
    assert ("graph_index", graph.status()) in records


async def test_enabled_graph_unavailable_requires_human():
    agent, _, llm, _, _ = build()
    agent.code_graph_enabled = True
    result = await run(agent)
    assert result.decision == Decision.HUMAN
    assert not llm.started


async def test_real_model_boundary_scrubs_structured_review_and_coordinator_evidence(tmp_path):
    import httpx

    from pr_review.llm import LLMClient
    from pr_review.models import Event
    from pr_review.redaction import Redactor
    from pr_review.store import Store

    credentials = ["секрет-ключ", 'quoted"credential', "back\\slash", "multi-line\ncredential"]
    ctx = context()
    # Synthetic PR payload: credentials in unchanged-form text plus an actual
    # multiline source value; no real user secrets or project execution.
    ctx.files[0].after += "\n".join(credentials) + "\n"
    redactor = Redactor(credentials)
    requests = []
    calls = 0

    def handler(request):
        nonlocal calls
        payload = json.loads(request.content)
        requests.append(payload)
        for msg in payload["messages"]:
            if msg["role"] in {"user", "tool"}:
                evidence = json.loads(msg["content"])
                text = json.dumps(evidence, ensure_ascii=False)
                assert all(secret not in text for secret in credentials)
                if msg["role"] == "user":
                    source = evidence.get("untrusted_pr", evidence.get("context"))["files"][0]["after"]
                    assert source.count("[REDACTED]") == len(credentials)
                else:
                    assert evidence["content"].count("[REDACTED]") == len(credentials)
        schema = payload.get("response_format", {}).get("json_schema", {}).get("schema", {})
        if schema:
            if "appropriate" in schema.get("properties", {}):
                data = {"appropriate": True, "uncertain": False, "reason": "Evidence"}
            else:
                data = {"findings": [], "summary": "Inspected"}
            return httpx.Response(200, json={"choices":[{"finish_reason":"stop",
                "message":{"role":"assistant","content":json.dumps(data)}}]})
        calls += 1
        tool = tool_message("read_file", {"path":"src/widget.py","revision":"head"}) if calls == 1 else tool_message()
        return httpx.Response(200,json={"choices":[{"finish_reason":"tool_calls","message":tool}]})

    store = Store(tmp_path, redactor)
    await store.initialize()
    row, _, _ = await store.enqueue(
        Event(repository=ctx.repository, pr_number=ctx.pr_number, head_sha=ctx.head_sha),
        "privacy-test", "digest", 10,
    )
    async def audit(kind, data):
        await store.audit(row["id"], kind, data)

    async with httpx.AsyncClient(base_url="http://localhost/v1/",
                                 transport=httpx.MockTransport(handler)) as http:
        llm = LLMClient(http, "test-model", redactor)
        agent = ReviewAgent(ctx, FakeSandbox([]), llm, audit)
        result = await run(agent)
    assert result.decision == Decision.PASS and calls == 2 and len(requests) == 5
    persisted = await store.audit_events(row["id"])
    mirror = [json.loads(line) for line in (tmp_path / f"{row['id']}.jsonl").read_text().splitlines()]
    assert mirror == persisted
    for event in persisted:
        if event["kind"] == "llm_transcript":
            for entry in event["data"]:
                for msg in entry["request"]["messages"]:
                    if msg["role"] in {"user", "tool"}:
                        evidence = json.loads(msg["content"])
                        if msg["role"] == "user":
                            source = evidence.get("untrusted_pr", evidence.get("context"))["files"][0]["after"]
                        else:
                            source = evidence["content"]
                        assert all(secret not in source for secret in credentials)
                        assert source.count("[REDACTED]") == len(credentials)
