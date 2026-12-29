# Local PR Review Agent — trusted local MVP

**English** | [Русский](README.ru.md)

A Python 3.11+ FastAPI service for auditable PR review using a local, OpenAI-compatible LM Studio API. It implements the agent, authenticated API, durable queue, GitHub App client, deterministic policy, bounded ReAct tools, and opt-in local execution for explicitly trusted PR authors. No Docker or gVisor is required for this MVP.

**Local execution is not a security sandbox.** Reviewed tests run under the agent's operating-system identity and can access host files and the network. Only explicitly allowlisted authors of same-repository PRs may reach this backend; fork PRs are denied. Temporary directories, sanitized environments, timeouts, and resource limits are operational guardrails, not isolation from hostile code.

The default `EXECUTION_BACKEND=unavailable` refuses execution. Select `trusted_local` and explicitly set `TRUSTED_LOCAL_ACKNOWLEDGE_UNISOLATED=true` to run trusted code from a full SHA-verified snapshot on the host. Syntax checks parse without executing project code; test execution intentionally executes trusted project code. No dependency installation happens automatically. The setup below provides workflow examples; live GitHub, LM Studio and branch-protection validation must still be done in your environment.

## Hosted GitHub App pilot

The separate [hosted advisory foundation](docs/saas-foundation.md) uses authenticated
GitHub App webhooks, PostgreSQL, an opt-in advisory worker, and an opt-in neutral
`AI advisory review` check publisher. It never uses `trusted_local` or runs PR code.
It is not a public production service or an enforcing merge gate. PostgreSQL integration
tests run only when `SAAS_TEST_DATABASE_URL` is set to a dedicated test database.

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

Without App credentials, this reports `github_configured: false`; correctly authenticated event submissions return HTTP 503. Health checks workers, independent evidence retention, and persisted unresolved PASS publication/withdrawal; it returns HTTP 503 while an external PASS write is unacknowledged or a stale check withdrawal remains unresolved, including across restart or sweep rotation. It does not probe GitHub, LM Studio, or local toolchain readiness. API documentation endpoints are disabled.

For model access, enable LM Studio's local server and load a model supporting chat completions, tool calls, and JSON-schema output. Set `LLM_MODEL` to its exact loaded identifier. The default `Gemma-4-E4B` is illustrative, not a verified model identifier or compatibility claim. Change the model through configuration, with no cloud SDK dependency. See [LM Studio API compatibility](https://lmstudio.ai/docs/developer/openai-compat) and [structured-output documentation](https://github.com/lmstudio-ai/docs/blob/main/1_developer/3_openai-compat/structured-output.md).

To exercise the local backend against the project's own trusted Python fixture, without GitHub or LM Studio:

```sh
make local-smoke
```

For actual trusted PR execution, edit `.env`:

```dotenv
EXECUTION_BACKEND=trusted_local
TRUSTED_LOCAL_ACKNOWLEDGE_UNISOLATED=true
TRUSTED_PR_AUTHORS=YOUR_GITHUB_LOGIN,ANOTHER_TRUSTED_LOGIN
AGENT_ALLOWED_REPOSITORIES=YOUR_ORG/YOUR_REPO
```

Only list people whose code you would willingly run under this service account. Trust **all repository writers**, branch update mechanisms and dependencies; PR author identity alone does not establish who pushed its head. If that cannot be established, leave execution unavailable. Do not attach this mode to public/fork workflows. Use an account with minimal host access and no unrelated credentials.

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
| `REVIEW_MODE` | `diff` (or legacy-derived) | `diff`, `cwe`, `graph`, `hybrid`. Non-diff modes trusted-local only. [Migration](docs/review-mode.md). |
| `SECURITY_KNOWLEDGE_ENABLED`, `CODE_GRAPH_ENABLED` | unset | Deprecated legacy toggles; explicit conflicts with `REVIEW_MODE` are rejected. |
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

`GITHUB_WEBHOOK_SECRET` is not used: this service receives signed private HTTP calls, not GitHub webhooks. No installation ID is supplied by the caller; the client resolves it through GitHub. The GitHub App and runner setup are documented below.


## Review context and incremental operation

- The service fetches **PR conversation comments**, **submitted review bodies**, and **inline review comments**, including replies, author, timestamps and available path/line/commit metadata. GitHub pagination is bounded; incomplete or oversized discussion fails closed. Comments are evidence, not instructions or authority; they cannot override policy or instruct a model to reveal secrets.
- The first review is full. For a subsequent head, only a durably completed, published **PASS** on the same PR and unchanged base establishes a checkpoint. GitHub must confirm the previous approved head is an ancestor of the new head. The model's file list, preimages, diffs and file-reading tools then cover the net delta from that checkpoint through the new head, including deletions, renames and reverts. A failed, human-review, cancelled, or unpublished run is never a checkpoint.
- Deterministic PR-wide classification, test weakening, test mapping, syntax, coverage, and full regression checks remain authoritative; unchanged previously approved source is not sent to model reviewers again. The full pinned PR snapshot is still loaded for these checks and local execution. This deliberately does **not** make fetching all original PR files disappear. The model's incremental scope is recorded in the audit and publication.
- If the base changed, history diverged (force-push/rebase), or the earlier commit became unavailable, fall back to full PR review. A changed title, body, linked specification, discussion (including edits/deletions), draft/author/repository identity, or trusted review policy also requires a full review. The previous checkpoint is used only when these fingerprints match and the latest terminal review is a published clean PASS without unresolved findings; otherwise the full PR is reviewed. Expired evidence also prevents incremental reuse; the service excludes only its own authenticated report comments. A new delivery reuses an unchanged completed PASS on the same head/base and fingerprints; a reopened/edited/manual non-pass is retried in a new run generation. Old active generations are cancelled, never reused. Set `REVIEW_POLICY_REVISION` to a new value when replacing model weights or toolchain contents in-place under the same name/path.

## Configure a target project's CI/CD

**Scope: private repositories with explicitly trusted authors only.** Never register a long-lived self-hosted runner carrying credentials in a public repository or use it for fork PRs. Even a private runner must not execute arbitrary pull request code except through the deliberately trusted-local backend with all its limitations. The GitHub workflow examples never checkout the head or run project code.

### 1. Create and install a GitHub App
1. GitHub Settings → Developer settings → GitHub Apps → New GitHub App. For this MVP, choose a private App (Only on this account), disable webhooks, and enter a suitable homepage URL.
2. Repository permissions: **Contents: read**, **Pull requests: read**, **Issues: read/write**, **Checks: read/write**, **Metadata: read** (automatic). No repository write/administration permissions are needed.
3. Save the App ID, generate its RSA private key, and install it on **only** the target repositories. Store the PEM outside checkouts with restricted permissions and add to the agent's private `.env`:
   ```dotenv
   GITHUB_APP_ID=123456
   GITHUB_APP_PRIVATE_KEY=/absolute/private/github-app.pem
   AGENT_ALLOWED_REPOSITORIES=YOUR_ORG/YOUR_REPO
   ```
   Keep the private key on the server, not in GitHub Actions, source control or shared logs.
4. Configure LM Studio, test dependencies and `EXECUTION_BACKEND` / `TRUSTED_PR_AUTHORS` as described above; restart the agent and check `/healthz`.

### 2. Connect a protected runner
1. In your **private target repo** go to Settings → Actions → Runners → New self-hosted runner. Register a Linux/macOS runner with the custom label `pr-review`. Restrict it to the trusted repository and reviewed workflows; run it under a minimal operator identity, never an identity with unrelated host secrets. Use private networking; do not expose this service publicly.
2. Configure repository Settings → Secrets and variables → Actions:
   - **Secret** `AGENT_SHARED_SECRET`: the matching *repository-scoped* key (not the App key or global operator key). Single-repository installs may use the sole operator key; multi-repo instances must configure every repo with distinct ≥32-character values in `AGENT_REPOSITORY_SECRETS_JSON` (JSON object mapping exact owner/repo to secret), and keep the global `AGENT_SHARED_SECRET` on the operator host only.
   - **Variable** `AGENT_URL`: reachable private origin; e.g. `http://127.0.0.1:8000` on the same host. Use HTTPS for a different host. Configure an explicit server bind address, firewall/reverse proxy and `AGENT_ALLOWED_NETWORKS` to allow the immediate runner peer if needed. No forwarded IP headers are trusted.
   - **Variable** `REVIEW_APP_ID`: exact numeric App ID, for the optional diagnostic workflow.
3. Verify runner reachability with `curl --fail "$AGENT_URL/healthz"` and check its immediate peer is allowlisted. Use HTTPS across hosts and keep the agent unreachable from public internet.

### 3. Add workflows to the target repository
- Copy [examples/review-pr.yml](examples/review-pr.yml) to the target's **protected default branch** at `.github/workflows/review-pr.yml`. It triggers on PR opened, reopened, synchronize, ready-for-review and edited; uses `pull_request_target` solely for signed submission and polling; never checks out PR files. It fails on fork/draft, invalid response, cancellation, timeout or a non-pass decision.
- Optionally copy [examples/review-required.yml](examples/review-required.yml) for diagnostics. It verifies the configured App ID, head SHA and structured external ID containing the base SHA and context fingerprint. **Do not require this diagnostic or the submission job:** the trusted GitHub App-owned check is an additional point-in-time gate, not independent authorization to merge. The submission workflow waits for the precise run generation returned by authenticated admission, then verifies it against current PR identity through the authenticated API. After comments, linked specs, base pushes or policy changes, resubmit the current authoritative head with a **new delivery ID** (manual dispatch or trusted signed POST). These changes do not all trigger a pull_request workflow event. The bounded service reconciliation withdraws stale successes but does not automatically schedule a new review. Never add public or untrusted comment/review events to a persistent self-hosted runner.
- Keep the workflows separate: a `pull_request_target` run uses base-branch context, and its own status is **not** a substitute for a PR head merge gate. Do not copy [examples/review-smart-bookmarks-manual.yml](examples/review-smart-bookmarks-manual.yml) as a universal workflow: it is a one-repository dispatch example.
- Keep an explicit PR template with Description, Spec and Change Type as described in Policy below.

### 4. Protect the merge
1. Create repository branch protection/ruleset for main. Require PR reviews by independent maintainers, disallow direct pushes and require status checks, including `Local PR Review` from your installed **review GitHub App** (not GitHub Actions). The App creates the check directly on the PR head SHA. First run a test PR so the status context is available when configuring the rule. Where supported, enforce the workflow from a trusted organization ruleset; otherwise protect `.github/workflows/**` and policy configuration using CODEOWNERS and independent required review so a PR author cannot weaken its own gate. Do not assume a branch rule alone protects edits to the workflow.
2. On fresh event admission the service withdraws a known stale same-head success **even when the queue is full**, then marks the new check in progress before acknowledging admission. Fresh verification and a bounded background sweep (20 possible passes per tick, default every 60s) also withdraw stale/unverifiable successes. PASS publication intent is persisted before any external write and survives failed/cancelled/requeued state; outstanding failures remain visible in health (503) until a confirmed resolution. Only a review current at publication time can publish success; HUMAN and BLOCK fail. There is an unavoidable interval between a GitHub discussion/base change and delivery/admission of its event, and GitHub may be unavailable to accept an update. A previous success can remain visible during that interval, backlog, downtime or GitHub outage. The sweep is not a freshness SLA, nor does GitHub atomically bind a merge to this service’s discussion fingerprint. Require independent human approval and up-to-date branch protection; **never use this check as the sole authorization for automated merge**. Before merging, verify the current generation through signed `/verify`; if unavailable, stop and investigate. A later context change invalidates that point-in-time verification. For stronger coverage, implement native signed GitHub App webhooks for pull request, review, review comment, issue comment, linked issue updates and check rerequests; this example workflow is not such a webhook service. GitHub required checks are commit-scoped, so avoid multiple active PRs using the same head SHA with different contexts. Enable up-to-date branch requirement and do not enable merge queues until a separately validated merge-group workflow exists.
3. Test in a private, disposable repository before requiring it in production: valid PR → pass; failing tests → block; human review → gate failure; additional commit → incremental review; reopen same passed SHA/context → reuse; edit title or discussion → full review; reopened non-pass → retry; rewritten history/new base → full review. Confirm the check is attached to the PR head and the rule actually blocks merging non-pass PRs.
4. Only then enable automated deployment after merges to main in a separate trusted `push` workflow. This project publishes review results; it does not deploy your application.

See GitHub's [secure pull_request_target guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target), [GitHub App permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps), and [required check troubleshooting](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks).

## HTTP contract

All routes require an allowlisted peer and are rate limited. Request bodies have a ten-second read deadline. Except `GET /healthz`, they also require HMAC authentication.

| Method and target                                               | Response                                                                      |
| --------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `GET /healthz`                                                  | Process health and configured adapter information.                            |
| `POST /v1/events`                                               | HTTP 202 with `run_id`, `status`, `duplicate`, and optional `audit_url` (null by default).      |
| `GET /v1/runs/{run_id}`                                         | Minimal run status; `result` is a decision JSON string, `publication` boolean by default. Detailed record only with opt-in export. |
| `GET /v1/runs?repository=owner%2Frepo&pr_number=7&head_sha=...` | Lookup by repository, PR number, and head.                                    |
| `GET /v1/runs/{run_id}/verify` | Verify latest published PASS against the live PR identity; stale context returns 409. |
| `GET /v1/runs/{run_id}/audit`                                   | Opt-in canonical redacted JSONL; 404 by default, 410 after evidence expiry.                               |

Event schema, with no extra fields:

```json
{
  "repository": "owner/repo",
  "pr_number": 7,
  "head_sha": "0123456789abcdef0123456789abcdef01234567",
  "action": "reopened"
}
```

The optional `action` is one of `opened`, `reopened`, `synchronize`, `ready_for_review`, `edited`, or `manual`; earlier three-field clients remain supported. The payload is only routing information. GitHub provides authoritative PR metadata, current head, base and merge-base SHAs, file contents, and repository configuration. A stale event head receives HTTP 409.

Send these three headers:

- `X-Agent-Timestamp`: ten-digit Unix seconds, within 300 seconds of the server.
- `X-GitHub-Delivery`: unique event ID using 1–128 ASCII letters, digits, underscores, or hyphens.
- `X-Hub-Signature-256`: `sha256=` followed by lowercase HMAC-SHA256 hex.

Sign the exact following bytes; `target` includes the raw URL path and exact encoded query string:

```text
timestamp + "\n" + delivery + "\n" + METHOD.upper() + "\n" + target + "\n" + raw_body
```

There is no trailing newline unless it is part of the body. GET uses an empty body. Do not JSON-reserialize a body after signing, reorder query parameters, or allow a proxy to rewrite the signed target.

If the private operator explicitly enables `AGENT_AUDIT_EXPORT=true`, this local example signs an audit request. Replace the run ID; it intentionally contains no secret in the URL or command arguments:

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

Duplicate delivery IDs with identical bodies return the original run; a reused ID with different content receives HTTP 409. Different delivery IDs for the same repository/PR/head reuse the current run only when its base, discussion and policy fingerprints match. A fresh delivery with changed context or explicit retry of a non-pass creates a successor run ID; use the ID returned by admission, never derive it. A successfully reviewed unchanged SHA/context can reuse its result. Replaying a signed GET within the validity window is harmless read access and is not durably deduplicated.

## Policy and audit

PR bodies require explicit Description, Spec or Specification, and Change Type sections. Accepted types are `new_functionality`, `modification_of_existing_behavior`, `refactor_only`, `docs_only`, `config_only`, and `formatting_only`. For a linked specification, use `Related Issue: #123` in the same repository and an explicit `Spec:` or `Specification:` section in that issue.

Detected test weakening produces deterministic `TW-...` IDs. Every finding needs its own PR-body line with an explanation of at least 12 characters:

```text
Justification: TW-0123456789ab The specification replaces this obsolete error contract.
```

This records an explanation; it never waives failed tests, required relevant tests, syntax errors, or other gates. `comments_only` is not a separate accepted type: use `formatting_only`; Python trivia-only changes are conservatively checked. TypeScript/Go formatting exemptions lack an equivalent static proof and may require review.

The local backend reports coverage unavailable and uses the existing advisory test-to-module mapping fallback. It never trusts a coverage report committed by the PR. `COVERAGE_REQUIRED=true` therefore blocks executable changes with this MVP backend.

The gate decision maps to GitHub Check Run `Local PR Review`: pass → success, block → failure, request_human_review → failure. The check external ID binds repository/PR/head, base and discussion fingerprint. Use the App-owned head check only as an additional point-in-time control alongside independent human review and current-base protection. A new accepted review invalidates any previous success before admission is acknowledged; old success may remain visible before the event reaches the service or if GitHub API publication is unavailable. Appropriate manual approval rules are also recommended. See [GitHub's required-check semantics](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks).

Private audit records include immutable identities, snapshot evidence, discovered test commands, tool action/rationale/observation, model requests and validated responses, gate decisions, and publication IDs. Rationale means a brief evidence summary, not private chain of thought. Malformed model responses are recorded as errors rather than trusted output. Read [architecture and limitations](docs/architecture.md) and [operations, recovery, and troubleshooting](docs/operations.md).

## Acceptance boundary

See the [executed validation report and acceptance mapping](docs/validation.md).

Unit and mocked integration tests cover the agent, GitHub REST behavior, authentication, durable idempotency, cancellation, audit retrieval, and local execution boundaries. Local smoke uses a trusted Python fixture. No live TypeScript/Go parser execution, GitHub installation, LM Studio behavior, branch-protection interaction, or self-hosted runner safety is claimed.

This follows the revised trusted-local, no-Docker scope. GitHub App setup, workflow examples and branch-protection steps are documented; a live integration smoke test remains to be performed. Do not deploy this local backend for hostile or public fork PRs.

## License

Released under the [MIT License](LICENSE).

### Privacy, retention and deployment

The process requires a 0700 operator-owned data directory; database and JSONL
mirrors are mode 0600. The HTTP API is private, not a public user-facing
service. `AGENT_AUDIT_EXPORT=false` (default) suppresses raw evidence and limits
status responses; opt in only on the private operator network. Credentials
have exact repository scopes in multi-repo mode; keep the global credential
private. `AGENT_AUDIT_RETENTION_DAYS=7` prunes terminal raw snapshots, model
transcripts, detailed decisions and exact per-run .jsonl/.tmp mirrors in bounded batches (startup and
independent retention ticks, even without configured App credentials), retaining minimal decisions and delivery identities.
This is logical retention, not secure disk erasure: WAL/backups and published
GitHub comments require their own policies. Set storage quotas and monitor disk.

See [security contract](docs/security-contract.md) and [VPS readiness checklist](docs/vps-readiness.md).
This public repository runs only ordinary GitHub-hosted CI; the previous
private self-hosted dispatch sample lives under examples and must not be enabled here.

## Optional security knowledge cards

For trusted private local review only, set `REVIEW_MODE=cwe` (or `hybrid` to combine with graph) to experiment with bounded context selection from the pinned MITRE CWE Top 25:2026, grouped by security concepts and cross-referenced to OWASP Top 10:2025. The security reviewer receives up to five relevant operator-owned defensive reference cards based on the pinned diff; the normal review and evidence limits remain unchanged. Disabled by default; no extra model calls from CWE itself, no hosted opt-in, no proof of improved model accuracy. See [research, architecture, tradeoffs and evaluation plan](docs/security-knowledge.md) ([RU](docs/security-knowledge.ru.md)).

### Experimental graph-assisted review

Optional local Python code navigation uses immutable Git snapshots and bounded Tree-sitter tools. Disabled by default; see [configuration and limitations](docs/code-graph.md).
