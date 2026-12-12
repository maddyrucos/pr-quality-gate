# Trusted-local MVP validation report

Validated on 2026-12-12 on macOS, with CPython 3.12.13 and 3.11.15. This covers the agent and explicit trusted-local execution backend. GitHub and LM Studio are mocked; no external PR code was executed during validation.

## Executed checks

| Check | Result |
|---|---|
| `make test` with CPython 3.12.13 | 321 passed |
| Full pytest suite with CPython 3.11.15 | 321 passed |
| `make local-smoke` | 12 passed; authenticated HTTP intake through ASGI, real local Python execution, mocked GitHub/model |
| `make check`: Ruff | Passed |
| `make check`: mypy | Passed, 19 source files |
| `make build` | Source distribution and wheel built using the cached build dependencies with `UV_OFFLINE=true` |
| Native trusted Python fixtures | Syntax, pytest, unittest, failure, zero/skipped tests, timeout, cancellation, output flood and cleanup verified |
| Real TCP listener smoke for this revision | Not verified: the execution environment denied opening a listening socket |

Commands used the project `uv.lock` with an operator cache directory. An online build initially failed because PyPI DNS was unavailable; the subsequent offline build succeeded. HTTP integration tests exercise the real FastAPI lifespan and workers through ASGI. They do not prove network reachability. The earlier Phase 1 TCP smoke is historical evidence only, not a validation claim for this revision.

The local backend intentionally executes trusted test-owned fixtures on the host. Snapshot sources in these tests are authored by the test suite. No live GitHub token exchange, remote publication, model inference, Docker, or untrusted PR execution was performed. No commits or branches were created.

## Local execution regressions

- Untrusted authors, missing author metadata, fork heads and unallowlisted repositories are denied before snapshot export or process creation.
- Full snapshots include unchanged dependencies; blob/SHA validation, snapshot digests, path traversal checks, symlink/submodule rejection and size limits fail closed.
- Case/Unicode collisions in both filenames and directory prefixes are rejected, preserving snapshot layout on macOS. Uppercase source extensions cannot silently bypass parsing.
- Python syntax parsing does not import the source. Repository `pytest.py` cannot replace the operator's harness.
- Child environment excludes inherited credentials, proxy settings and runtime preload hooks. This does not isolate same-UID host access.
- Real failed assertions, no tests, all-skipped suites and unknown success summaries cannot pass on exit status alone. Committed coverage reports are ignored.
- Timeout, cancellation during subprocess creation, cancellation during execution, background children in the owned process group, and sustained excessive output exercise cleanup without temporary-directory leaks.
- Cancellation retains the snapshot digest for the final audit, then releases cached state.
- Clean HTTP-submitted jobs run both reviewers; real syntax/test failures and denied trust block publication decisions. Duplicate delivery reuses the same run and publication.

## Acceptance coverage

Test names below are in `tests/test_agent.py` unless otherwise indicated.

| Acceptance criterion | Automated evidence |
|---|---|
| Missing description/spec/type | `test_context_requirements_stop_before_execution`; `test_gates.py::test_missing_context_fields` |
| Contradictory product intent blocks | `test_contradictory_product_intent_blocks_before_execution` |
| Syntax error blocks | `test_syntax_error_blocks_without_running_tests_or_reviewers` |
| Failing tests block; subset before full | `test_failing_tests_block_and_failed_subset_prevents_full` |
| No tests blocks except proven exemptions | `test_executable_change_without_infrastructure_blocks`; `test_nonexecutable_exemption_requires_available_sandbox` |
| New functionality requires test behavior | `test_new_functionality_without_added_test_behavior_blocks` |
| Deleted/skipped/weakened tests block | `test_test_weakening_without_exact_justification_blocks`; parameterized analyzer/gate tests |
| Justified weakening records a note | `test_justified_weakening_with_relevant_test_edit_passes_with_note` |
| Clean gates trigger both reviewers concurrently | `test_clean_run_triggers_parallel_reviewers_after_gates_and_finalizes` |
| High-confidence critical finding blocks | `test_subagent_findings_control_final_decision` |
| Medium finding needs human review | `test_subagent_findings_control_final_decision` |
| Sandbox failure fails closed | `test_unavailable_sandbox_blocks_with_audited_decision`; `test_service.py::test_sandbox_failure_posts_block_and_redacts_error` |
| Duplicate event does not duplicate publication | `test_service.py::test_duplicate_delivery_and_head_reuse_one_run_and_publication`; `test_github.py::test_publish_idempotent_check_and_comment` |
| New authoritative head cancels old run | `test_service.py::test_superseded_head_cancels_running_review_and_never_publishes_old_result` |
| Complete, retrievable redacted audit | `test_service.py::test_audit_and_sha_lookup_require_auth_and_retain_redacted_evidence` |

Additional regressions cover strict schemas for all 13 tools, the exact 30-step limit, forbidden model decision overrides, cancelled-run audit decisions, removed authorization findings, Git symlink/blob integrity, no-newline patches, test-configuration suppression, base movement before publication, HMAC body/path/method/delivery binding, timestamp skew, forwarded-IP spoofing, request size/rate limits, queue capacity, durable recovery, and publication retries.

## Remaining verification and limitations

- Live TypeScript/Go parser and test toolchains: subprocess behavior is mocked; install operator toolchains and project dependencies before use.
- Live LM Studio model capability, subjective finding quality and operational latency.
- Real App permissions/token exchange, GitHub publication, self-hosted runner trust and network access, required checks and merge protection.
- Linux-specific resource-limit behavior; validation here ran on macOS. Windows is unsupported because the backend uses POSIX process groups, resource limits and `flock`.
- Hostile-code containment is deliberately absent. Trusted-local mode permits same-UID host filesystem/network access; detached process groups and aggregate PID/disk/memory isolation are outside this MVP.
- Coverage collection remains unavailable and advisory by default. `COVERAGE_REQUIRED=true` blocks executable changes when no coverage can be collected.

The default unavailable backend remains fail-closed. Opting into trusted-local mode is a deliberate trust decision, not a substitute for Docker/gVisor or a separate execution host. GitHub App/runner provisioning remains a later integration step.
