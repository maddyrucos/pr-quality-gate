# Local PR Review Agent — trusted local MVP

A Python 3.11+ FastAPI service for auditable PR review using a local, OpenAI-compatible LM Studio API. It implements the agent, authenticated API, durable queue, GitHub App client, deterministic policy, bounded ReAct tools, and opt-in local execution for explicitly trusted PR authors. No Docker or gVisor is required for this MVP.

**Local execution is not a security sandbox.** Reviewed tests run under the agent's operating-system identity and can access host files and the network. Only explicitly allowlisted authors of same-repository PRs may reach this backend; fork PRs are denied. Temporary directories, sanitized environments, timeouts, and resource limits are operational guardrails, not isolation from hostile code.

The default `EXECUTION_BACKEND=unavailable` refuses execution. Select `trusted_local` explicitly to run trusted code from a full SHA-verified snapshot on the host. Syntax checks parse without executing project code; test execution intentionally executes trusted project code. No dependency installation happens automatically. GitHub App creation, the runner workflow, branch protection, and live GitHub/LM Studio validation remain pending.

## PR examples

https://github.com/maddyrucos/smart-bookmarks/pull/2 <br>
https://github.com/maddyrucos/smart-bookmarks/pull/3

## Run locally

Use Linux or macOS, Python 3.11 or newer, and an installed [uv](https://docs.astral.sh/uv/). From this directory:

```sh
make setup
cp .env.example .env
chmod 600 .env
uv run --locked python -c 'import secrets; print(secrets.token_hex(32))'
```

Copy the generated value into `AGENT_SHARED_SECRET` in `.env` and set `AGENT_ALLOWED_REPOSITORIES=owner/repository`. The secret must contain at least 32 characters. Keep GitHub credential fields empty for the initial local health check. `make setup` installs the locked development dependencies with `uv sync --locked --extra dev`.

```sh
make test
make check
make run
```

`make run` loads `.env` and launches:

```sh
uv run --locked --extra dev --env-file .env uvicorn pr_review.app:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers --limit-concurrency 64 --timeout-keep-alive 5
```

In another terminal:

```sh
curl --fail http://127.0.0.1:8000/healthz
```

Without App credentials, this reports `github_configured: false`; correctly authenticated event submissions return HTTP 503. Health checks the HTTP process and whether configured job workers are still alive; failed workers return HTTP 503. It does not probe GitHub, LM Studio, or local toolchain readiness. API documentation endpoints are disabled.

For model access, enable LM Studio's local server and load a model supporting chat completions, tool calls, and JSON-schema output. Set `LLM_MODEL` to its exact loaded identifier. The default `Gemma-4-E4B` is illustrative, not a verified model identifier or compatibility claim. Change the model through configuration, with no cloud SDK dependency. See [LM Studio API compatibility](https://lmstudio.ai/docs/developer/openai-compat) and [structured-output documentation](https://github.com/lmstudio-ai/docs/blob/main/1_developer/3_openai-compat/structured-output.md).

To exercise the local backend against the project's own trusted Python fixture, without GitHub or LM Studio:

```sh
make local-smoke
```

For actual trusted PR execution, edit `.env`:

```dotenv
EXECUTION_BACKEND=trusted_local
TRUSTED_PR_AUTHORS=YOUR_GITHUB_LOGIN,ANOTHER_TRUSTED_LOGIN
AGENT_ALLOWED_REPOSITORIES=YOUR_ORG/YOUR_REPO
```

Only list people whose code you would willingly run under this service account. A trusted PR author's name does not prove that every commit or dependency is safe. Use an account with minimal host access and no unrelated credentials.

Python tests use `LOCAL_PYTHON`, defaulting to the service's current interpreter. Preinstall the target project's test/runtime dependencies in that operator-controlled interpreter or virtual environment, and configure its absolute interpreter path. The default development environment includes pytest, not arbitrary project dependencies. Node/npm/Go/Make binaries must be available on the configured absolute execution PATH. TypeScript syntax requires absolute `LOCAL_NODE_BIN` and `LOCAL_TYPESCRIPT_MODULE` paths; Go syntax requires absolute `LOCAL_GOFMT_BIN`. Missing toolchains fail closed.

There is no automatic npm install or Go module download. npm test dependencies must be vendored or explicitly provisioned by the operator; a fresh snapshot does not inherit the developer checkout's `node_modules`. Go uses offline settings and therefore needs vendored dependencies or standard-library-only tests. A repository's own trusted test scripts can still make network requests: these defaults are not a network sandbox.

## Configuration

Environment is read at startup; changing `.env` requires a restart. Allowlists are comma-separated; surrounding spaces are stripped.

| Variable                        | Default                    | Meaning                                                                                                      |
| ------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `AGENT_SHARED_SECRET`           | Required                   | HMAC secret, at least 32 characters.                                                                         |
| `AGENT_ALLOWED_REPOSITORIES`    | Required                   | Exact `owner/repo` names, comma-separated.                                                                   |
| `AGENT_ALLOWED_NETWORKS`        | `127.0.0.0/8,::1/128`      | Allowed immediate peer IP networks; forwarded headers are ignored.                                           |
| `AGENT_DATA_DIR`                | `./var`                    | Private persistent SQLite, lock, and JSONL directory.                                                        |
| `AGENT_PUBLIC_URL`              | `http://localhost:8000`    | Private base URL in audit links; does not change listener binding.                                           |
| `AGENT_MAX_BODY_BYTES`          | `16384`                    | Request body cap; 1,024–1,048,576 bytes.                                                                     |
| `AGENT_MAX_QUEUE`               | `100`                      | Maximum queued, running, and publishing jobs combined.                                                       |
| `AGENT_REQUESTS_PER_MINUTE`     | `60`                       | Per-peer rolling limit, including health requests.                                                           |
| `AGENT_JOB_WORKERS`             | `2`                        | Async workers in one service process; 1–8.                                                                   |
| `AGENT_JOB_TIMEOUT_SECONDS`     | `1800`                     | Per-attempt wall-clock limit; 1–7,200 seconds.                                                               |
| `AGENT_MAX_ATTEMPTS`            | `3`                        | Durable job attempt cap; 1–5.                                                                                |
| `LLM_BASE_URL`                  | `http://localhost:1234/v1` | Trusted local LM Studio API origin.                                                                          |
| `LLM_MODEL`                     | `Gemma-4-E4B`              | Exact model identifier; illustrative default, replace as needed.                                             |
| `GITHUB_APP_ID`                 | Empty                      | App ID; empty disables processing.                                                                           |
| `GITHUB_APP_PRIVATE_KEY`        | Empty                      | Path to an operator-owned RSA PEM file, read at startup.                                                     |
| `GITHUB_APP_PRIVATE_KEY_BASE64` | Empty                      | Base64-encoded PEM alternative; path takes precedence.                                                       |
| `GITHUB_API_URL`                | `https://api.github.com`   | Trusted GitHub REST origin. Enterprise deployments need separate validation.                                 |
| `COVERAGE_REQUIRED`             | `false`                    | Block unavailable coverage or coverage below the threshold when true.                                        |
| `MINIMUM_DIFF_COVERAGE`         | `80`                       | Changed executable line coverage percentage; 0–100. Advisory unless required.                                |
| `EXECUTION_BACKEND`             | `unavailable`              | Set `trusted_local` explicitly to permit trusted host execution.                                             |
| `TRUSTED_PR_AUTHORS`            | Empty                      | Comma-separated GitHub logins; mandatory for trusted-local mode. Fork heads are denied regardless of author. |
| `LOCAL_PYTHON`                  | Current interpreter        | Absolute operator-controlled Python executable; target-project dependencies must already be installed.       |
| `LOCAL_EXECUTION_PATH`          | OS default executable PATH | Absolute directories only; configured Python's bin directory is prepended.                                   |
| `LOCAL_TIMEOUT_SECONDS`         | `300`                      | Wall-clock deadline per local command; 1–1,800 seconds.                                                      |
| `LOCAL_MEMORY_MB`               | `4096`                     | Per-process address-space guardrail on Linux; 256–32,768 MiB. Not applied as a memory limit on macOS.        |
| `LOCAL_TYPESCRIPT_MODULE`       | Empty                      | Absolute operator-installed TypeScript module path outside the PR snapshot.                                  |
| `LOCAL_NODE_BIN`                | Empty                      | Absolute trusted Node executable for TypeScript syntax.                                                      |
| `LOCAL_GOFMT_BIN`               | Empty                      | Absolute trusted gofmt executable for Go syntax.                                                             |

`GITHUB_WEBHOOK_SECRET` is not used: this service receives signed private HTTP calls, not GitHub webhooks. No installation ID is supplied by the caller; the client resolves it through GitHub. The GitHub App and runner provisioning runbook remain later integration work.

## HTTP contract

All routes require an allowlisted peer and are rate limited. Request bodies have a ten-second read deadline. Except `GET /healthz`, they also require HMAC authentication.

| Method and target                                               | Response                                                                      |
| --------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `GET /healthz`                                                  | Process health and configured adapter information.                            |
| `POST /v1/events`                                               | HTTP 202 with `run_id`, `status`, `duplicate`, and relative `audit_url`.      |
| `GET /v1/runs/{run_id}`                                         | Durable run record; `result` and `publication` are JSON strings when present. |
| `GET /v1/runs?repository=owner%2Frepo&pr_number=7&head_sha=...` | Lookup by repository, PR number, and head.                                    |
| `GET /v1/runs/{run_id}/audit`                                   | Canonical redacted JSONL audit, in event order.                               |

Event schema, with no extra fields:

```json
{
  "repository": "owner/repo",
  "pr_number": 7,
  "head_sha": "0123456789abcdef0123456789abcdef01234567"
}
```

The payload is only routing information. GitHub provides authoritative PR metadata, current head, base and merge-base SHAs, file contents, and repository configuration. A stale event head receives HTTP 409.

Send these three headers:

- `X-Agent-Timestamp`: ten-digit Unix seconds, within 300 seconds of the server.
- `X-GitHub-Delivery`: unique event ID using 1–128 ASCII letters, digits, underscores, or hyphens.
- `X-Hub-Signature-256`: `sha256=` followed by lowercase HMAC-SHA256 hex.

Sign the exact following bytes; `target` includes the raw URL path and exact encoded query string:

```text
timestamp + "\n" + delivery + "\n" + METHOD.upper() + "\n" + target + "\n" + raw_body
```

There is no trailing newline unless it is part of the body. GET uses an empty body. Do not JSON-reserialize a body after signing, reorder query parameters, or allow a proxy to rewrite the signed target.

This local example signs an audit request. Replace the run ID; it intentionally contains no secret in the URL or command arguments:

```sh
uv run --env-file .env --locked python - <<'PY'
import hashlib
import hmac
import os
import time
import uuid

import httpx

target = "/v1/runs/REPLACE_WITH_RUN_ID/audit"
timestamp, delivery = str(int(time.time())), uuid.uuid4().hex
body = b""
signed = f"{timestamp}\n{delivery}\nGET\n{target}\n".encode() + body
signature = hmac.new(os.environ["AGENT_SHARED_SECRET"].encode(), signed, hashlib.sha256).hexdigest()
response = httpx.get(
    "http://127.0.0.1:8000" + target,
    headers={"X-Agent-Timestamp": timestamp, "X-GitHub-Delivery": delivery,
             "X-Hub-Signature-256": "sha256=" + signature},
    follow_redirects=False, trust_env=False, timeout=30,
)
response.raise_for_status()
print(response.text)
PY
```

For a POST, use `METHOD=POST`, target `/v1/events`, serialize the event once to bytes, sign those bytes, and submit them as `content=body` with `Content-Type: application/json`.

Duplicate delivery IDs with identical bodies return the original run; a reused ID with different content receives HTTP 409. Different delivery IDs for the same repository/PR/head also return the original run. Replaying a signed GET within the validity window is harmless read access and is not durably deduplicated.

## Policy and audit

PR bodies require explicit Description, Spec or Specification, and Change Type sections. Accepted types are `new_functionality`, `modification_of_existing_behavior`, `refactor_only`, `docs_only`, `config_only`, and `formatting_only`. For a linked specification, use `Related Issue: #123` in the same repository and an explicit `Spec:` or `Specification:` section in that issue.

Detected test weakening produces deterministic `TW-...` IDs. Every finding needs its own PR-body line with an explanation of at least 12 characters:

```text
Justification: TW-0123456789ab The specification replaces this obsolete error contract.
```

This records an explanation; it never waives failed tests, required relevant tests, syntax errors, or other gates. `comments_only` is not a separate accepted type: use `formatting_only`; Python trivia-only changes are conservatively checked. TypeScript/Go formatting exemptions lack an equivalent static proof and may require review.

The local backend reports coverage unavailable and uses the existing advisory test-to-module mapping fallback. It never trusts a coverage report committed by the PR. `COVERAGE_REQUIRED=true` therefore blocks executable changes with this MVP backend.

The gate decision maps to GitHub Check Run `Local PR Review`: pass → success, block → failure, request_human_review → neutral. **A neutral check does not enforce human approval:** GitHub accepts neutral required checks. The eventual GitHub integration must supply a separate required workflow status that fails for every non-pass decision, plus appropriate manual approval rules. Do not use this check alone as a safe merge gate. See [GitHub's required-check semantics](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks).

Audit records include immutable identities, snapshot evidence, discovered test commands, tool action/rationale/observation, model requests and validated responses, gate decisions, and publication IDs. Rationale means a brief evidence summary, not private chain of thought. Malformed model responses are recorded as errors rather than trusted output. Read [architecture and limitations](docs/architecture.md) and [operations, recovery, and troubleshooting](docs/operations.md).

## Acceptance boundary

See the [executed validation report and acceptance mapping](docs/validation.md).

Unit and mocked integration tests cover the agent, GitHub REST behavior, authentication, durable idempotency, cancellation, audit retrieval, and local execution boundaries. Local smoke uses a trusted Python fixture. No live TypeScript/Go parser execution, GitHub installation, LM Studio behavior, branch-protection interaction, or self-hosted runner safety is claimed.

This follows the revised trusted-local, no-Docker scope. The GitHub App setup checklist, protected runner workflow, PR template, branch protection configuration, and live integration smoke test remain pending. Do not deploy this local backend for hostile or public fork PRs.
