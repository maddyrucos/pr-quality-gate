# Hosted GitHub App foundation / Основа облачного GitHub App

[English](#english) | [Русский](#русский)

## English

### Status: private advisory pilot foundation, not a hosted merge gate

There are three distinct processes. The FastAPI application
(`pr_review.saas_app:create_app`) authenticates and queues webhooks. A separate
opt-in worker (`python -m pr_review.saas_worker`) retrieves immutable PR
context, runs deterministic test-weakening inspection and two bounded
structured LLM reviews (security and bugs), and persists a redacted advisory
result in PostgreSQL. An optional separate publisher
(`python -m pr_review.saas_publisher`) creates a completed, neutral GitHub
Check called **AI advisory review**, tied to the exact reviewed head SHA.
None runs the existing JobManager, sandbox, syntax checks, tests, coverage
tools or CI verification. There is no merge decision and no PR comment
publication. HTTP 202 means **queued**, never approved.
Do not make the app a required branch-protection check.

### Local setup

Use a dedicated PostgreSQL database (tested on PostgreSQL 16) with a UTF-8
encoding. Database creation and credential management are operator-owned; for a
disposable developer database you may create one locally:

```bash
createdb pr_gate_saas
uv sync --locked --extra dev --extra saas
# Replace with your own local connection configuration; production secrets must
# come from a secret manager, not these examples or a committed .env file.
export SAAS_DATABASE_URL='postgresql://localhost/pr_gate_saas'
export GITHUB_WEBHOOK_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export EXECUTION_BACKEND=unavailable
uv run --locked --extra saas uvicorn pr_review.saas_app:create_app --factory \
  --host 127.0.0.1 --port 8001 --no-proxy-headers \
  --limit-concurrency 32 --timeout-keep-alive 5
curl -fsS http://127.0.0.1:8001/healthz
```

The application applies schema versions 1 (ingress), 2 (advisory worker), 3 (publication outbox), and 4 (discussion identity) under a PostgreSQL
transaction advisory lock. It needs schema creation privileges on an isolated
database/schema for first startup. Do not point it at the old agent database.
Production migrations should use a separate migration role before a public
rollout; the runtime role should eventually be limited to data operations.

| Environment variable | Purpose | Default |
| --- | --- | --- |
| `SAAS_DATABASE_URL` | PostgreSQL DSN, mandatory, secret | — |
| `GITHUB_WEBHOOK_SECRET` | GitHub App webhook secret (at least 32 characters) | — |
| `SAAS_MAX_BODY_BYTES` | Incoming body size limit | 2097152 |
| `SAAS_MAX_QUEUE` | Maximum active queued/leased jobs across installations | 10000 |
| `SAAS_MAX_PER_INSTALLATION` | Active jobs per installation, at most overall limit | 100 |
| `EXECUTION_BACKEND` | Only `unavailable` is accepted by the environment factory | unavailable |

Run the legacy and hosted service using separate configuration and credentials.
The ingress process needs no GitHub App private key or LLM key. The worker and publisher must receive their own credentials explicitly; do not share them with the ingress.

### GitHub App connection (future staging setup; not yet deployed)

1. Create a GitHub App owned by the operator. Set an HTTPS webhook URL ending
   in `/webhooks/github`, choose JSON payloads, and configure the same strong
   webhook secret. Keep TLS termination and request size/rate/concurrency
   limits at an operator-owned reverse proxy.
2. Subscribe to **Pull request** events. This ingress accepts non-draft open PR
   events `opened`, `reopened`, `synchronize`, `ready_for_review`. Other
   events/actions are ignored (including ping, closed PRs and draft PRs).
3. Install on a selected pilot repository only. For this read-only pilot, use Metadata, Contents, Pull requests and Issues read access (Issues supplies linked specifications). For advisory publication, add Checks write only, not PR write. Do not grant Contents write or administration permissions.
4. A delivery is acknowledged after the database transaction has committed.
   Retry failures through GitHub delivery redelivery; do not assume GitHub
   automatically retries failed webhook deliveries. There is no public queue
   or audit API.

The receiver checks HMAC-SHA256 of the **original raw bytes** with constant-time
comparison before parsing JSON. It stores only the signed payload's stable
installation/repository/PR identities, base/head SHAs, action, repository name
and body digest (not source, PR body, comments or token). Duplicate delivery IDs
with identical bodies return the same job; different bodies under the same ID
return 409. Exact body replay with a different header ID also returns the
existing job. Capacity/database failures return 503. Invalid signatures and
malformed payloads never enter the queue.

The database queue has active-job quotas, atomic admission across processes,
`FOR UPDATE SKIP LOCKED` claiming, short leases with expiry, and fenced
completion by job ID, installation ID, repository ID and lease token. The
worker claims only operator-approved installation IDs, increments attempts
atomically, reschedules failures with bounded exponential delay, and terminates
exhausted attempts (including an expired final lease). These are internal
worker primitives only. There is no authenticated customer API or
row-level security yet; the queue's claim method is for a privileged internal
consumer across tenants. The queue retains receipts (including completed
jobs); retention/purge and archived deduplication policies must be implemented
before public availability. The current active-job cap is not a storage cap.
The global advisory admission lock favors correctness over throughput; benchmark
it before large-scale ingress. The reverse proxy must bound request duration,
concurrency and request size; database connection/statement/lock timeouts
alone do not enforce a complete HTTP deadline.

### Start the private advisory pilot worker

The worker is disabled until explicitly launched with trusted configuration.
Only allow installation IDs whose owners have opted into the pilot and agreed
to the configured model provider receiving their repository data. Redaction
is best-effort, not a guarantee of detecting all secrets. Do not configure
private customer repositories before consent, data-retention and provider
agreements are in place. The code is not yet a public service.

```bash
# Use the same database as ingress; keep these secrets out of ingress:
export SAAS_GITHUB_APP_ID='<app-numeric-id>'
export SAAS_GITHUB_APP_PRIVATE_KEY_PATH='/secure/path/app-private-key.pem'
export SAAS_ALLOWED_INSTALLATION_IDS='<approved-installation-id>'
export SAAS_LLM_BASE_URL='https://your-approved-model-provider.example/v1'
export SAAS_LLM_MODEL='<structured-output-model>'
# For an authenticated model endpoint, set SAAS_LLM_API_KEY via secret manager.
export SAAS_LLM_DATA_TRANSFER_APPROVED=true
uv run --locked --extra saas python -m pr_review.saas_worker
```

| Worker setting | Purpose | Default |
| --- | --- | --- |
| `SAAS_GITHUB_APP_ID` | Numeric GitHub App ID | required |
| `SAAS_GITHUB_APP_PRIVATE_KEY_PATH` | Path to operator-owned RSA PEM | required |
| `SAAS_ALLOWED_INSTALLATION_IDS` | Comma-separated, nonempty approved pilot installation IDs | required |
| `SAAS_LLM_BASE_URL` | Trusted HTTPS model endpoint, or loopback HTTP for local inference | required |
| `SAAS_LLM_MODEL` | OpenAI-compatible structured-output model | required |
| `SAAS_LLM_API_KEY` | Optional model credential | empty |
| `SAAS_LLM_DATA_TRANSFER_APPROVED` | Explicit opt-in; must be true | false |
| `SAAS_WORKER_TIMEOUT_SECONDS` | Per-attempt timeout; lease is 30 seconds longer | 180 |
| `SAAS_WORKER_MAX_ATTEMPTS` | Bounded attempts per queued job | 3 |
| `SAAS_WORKER_POLL_SECONDS` | Queue polling delay | 2 |

The adapter looks up the current installation by repository, confirms the
installation ID and that it is not suspended, requests a short-lived access
token for **one numeric repository ID** with Contents, Pull requests and
Issues read permissions, rejects write permissions, and verifies the returned
repository and PR identities. The per-job scope has no cross-tenant token
cache. It rechecks current PR open/draft state, base and head SHA before
fetching, before each model call and again before result persistence. A
superseded or unauthorized job stores only a non-review status. API/inference
failures retry without raw source, exception arguments or credentials in logs.
The shared PR context includes discussion comments, submitted reviews, inline comments and
explicitly linked same-repository specifications. The worker stores a SHA-256 discussion
fingerprint and rechecks it before and after each model review. The latest terminal advisory checkpoint is accepted only within the same installation, repository, PR and base SHA and only with no security/bug findings or test-weakening findings (otherwise full review);
the shared GitHub adapter verifies its ancestry and unchanged discussion before exposing
only the delta to the model. Otherwise the review falls back to the full PR. Static test
weakening still inspects the full PR. Advice explains whether the model saw the entire PR
or a delta, and does not claim cumulative findings across prior runs.
The worker uses a short lease and fenced completion; interrupted inference may
be retried and therefore billed again. It cannot promise exactly-once model
requests, nor atomic validity across an external GitHub update and database
commit; results identify their immutable base/head SHA.

The review worker makes no GitHub mutation other than creating its scoped read-only
installation token. It sends bounded, redacted PR context to the configured
model endpoint only for approved installations. It persists advisory findings
in `saas_webhook_jobs.result` for operator-only debugging/review. Results may
contain confidential source-related evidence even after best-effort redaction.
No public/customer result read endpoint is exposed; optional check publication runs separately. With an authorized
database administration account, view metadata first, without selecting raw
evidence:

```sql
SELECT installation_id, repository_id, pr_number, status, attempt_count,
       result->>'status' AS advisory_status, finished_at, error_code
FROM saas_webhook_jobs
WHERE installation_id = 123456
ORDER BY received_at DESC LIMIT 20;
```

Replace the numeric ID with the installation you are authorized to inspect.
All processes must use the same schema/code version; stop older replicas before
applying a newer schema version. Older binaries intentionally refuse unknown
schema versions. A migration backfills eligible stored advisory results into
the publication outbox, but nothing is published until the publisher is
explicitly configured and launched. Reports created before version 4 without a discussion
fingerprint cannot be published; request a fresh review.

### Optional publisher: AI advisory review

Only enable publication after the pilot owner has authorized posting an
advisory check on that installation's PRs. Configure the **same GitHub App ID**
and an operator-managed key for the publisher process, with a separate
installation allowlist and explicit publication opt-in. The App needs Checks
write, Pull requests read and Issues read. No comment writes, PR writes or Contents write.

```bash
export SAAS_PUBLISHER_GITHUB_APP_ID='<same-app-numeric-id>'
export SAAS_PUBLISHER_GITHUB_PRIVATE_KEY_PATH='/secure/path/publisher-key.pem'
export SAAS_PUBLISHER_ALLOWED_INSTALLATION_IDS='<approved-installation-id>'
export SAAS_ADVISORY_PUBLICATION_APPROVED=true
uv run --locked --extra saas python -m pr_review.saas_publisher
```

| Publisher setting | Purpose | Default |
| --- | --- | --- |
| `SAAS_PUBLISHER_GITHUB_APP_ID` | Numeric GitHub App ID, same installation owner | required |
| `SAAS_PUBLISHER_GITHUB_PRIVATE_KEY_PATH` | Path to operator-owned RSA PEM | required |
| `SAAS_PUBLISHER_ALLOWED_INSTALLATION_IDS` | Comma-separated approved installations | required |
| `SAAS_ADVISORY_PUBLICATION_APPROVED` | Explicit opt-in; must be true | false |
| `SAAS_PUBLISHER_TIMEOUT_SECONDS` | Attempt timeout, lease 30 seconds longer | 90 |
| `SAAS_PUBLISHER_MAX_ATTEMPTS` | Bounded publication attempts | 3 |
| `SAAS_PUBLISHER_POLL_SECONDS` | Idle polling delay | 2 |

Unlike the model worker, the publisher requests a repository-scoped token
with Checks write, Pull requests read and Issues read (plus GitHub's Metadata read). It reads the PR discussion and linked issue for current identity, but its adapter cannot fetch source, post comments or create a success/failure
check. The App's private key itself can authorize every permission granted
to that App, even when separate keys are configured: this is **token-level
separation**, not a strong credential isolation boundary. Production should
use a trusted token broker that keeps App signing keys outside model workers
and exposes narrowly scoped tokens, and separate database roles.

A durable outbox is written in the same transaction as the successful
advisory report. One publication is allowed per immutable
installation/repository/PR/base/head/discussion-fingerprint snapshot. The publisher checks current
installation, repository, PR, both SHAs and the discussion fingerprint again; the check's head SHA is
immutable, and its summary identifies the base. It creates a **neutral**
check with clear findings counts and bounded, sanitized advice.
**GitHub can count neutral as passing a required status. Never configure
AI advisory review as a required check.** It is not a fail-closed merge gate.

The publisher reconciles its deterministic external ID and App ID against
the check listing before POST. It commits a single create-intent marker
under its current database lease before calling GitHub. A lost response,
process crash, or ambiguous network outcome never causes another POST for
the same outbox row. A subsequent lease only looks up the existing check;
if reconciliation cannot establish the result, the row becomes
`ambiguous` for operator reconciliation. This deliberately sacrifices
automatic creation retry to prevent duplicates. Do not clear the marker
without verifying GitHub's current state and the original request outcome.
A stale review is skipped; an already attempted but unverifiable review may
be ambiguous. Keep the publication deduplication tombstone when designing
retention. There is no absolute atomicity between a GitHub change and the
database receipt, and a check can become stale after creation. Its head
remains pinned, with the reviewed base in the summary.

Operator-only status (without exposing report contents):

```sql
SELECT installation_id, repository_id, pr_id, state, attempt_count,
       create_attempted, check_run_id, error_code
FROM saas_advisory_publications
WHERE installation_id = 123456
ORDER BY created_at DESC LIMIT 20;
```

### Before public availability

Implement installation deletion/suspension and repository-removal handling,
tenant onboarding/authorization, reconciliation for missed or reordered
events and base-branch changes, tenant-scoped result access and deletion,
retention/receipt archiving, abuse protection, daily model-spend limits,
monitoring and billing. The current allowlist is operator-managed and jobs
for unapproved installations are left queued; do not expose this to arbitrary
public installations. Queue admission limits concurrent backlog, not spend
or lifetime storage. Incremental model context still fetches a full pinned PR snapshot for deterministic static analysis. Before public publication, add authenticated customer controls, observability and operational reconciliation procedures. Keep advisory checks separate from enforcement. A real merge gate requires trusted CI
evidence or safe isolated execution; never reuse `trusted_local` for customers.

### Tests

```bash
uv run --locked --extra dev --extra saas pytest -q tests/test_saas_ingress.py
# Use a dedicated test database, never production:
SAAS_TEST_DATABASE_URL='postgresql://localhost/pr_gate_saas_test' \
  uv run --locked --extra dev --extra saas pytest -q tests/test_saas_postgres.py tests/test_saas_worker.py tests/test_saas_publisher.py
```

The PostgreSQL tests create/drop separate test schemas; the test role needs
schema creation privileges. They skip unless the test DSN is supplied.
Coverage includes an actual HTTP-to-PostgreSQL admission, restart deduplication,
concurrent claims, quotas, lease recovery, tenant-scoped completion fencing, schema upgrades through v4, real HTTP-to-queue-to-advisory processing with mocked GitHub/model HTTP, stale PR/discussion rejection, scoped checkpoint delta review, bounded retry exhaustion, publication outbox/lease fencing and lost GitHub check-create response reconciliation without duplicate POST.

## Русский

### Статус: закрытый пилот консультативного ревью, не обязательный гейт

Три самостоятельных процесса: FastAPI `pr_review.saas_app:create_app`
проверяет и ставит вебхуки в очередь; отдельный worker
`python -m pr_review.saas_worker` загружает зафиксированный контекст PR,
проверяет ослабление тестов статически и запускает два структурированных
LLM-ревью (безопасность и ошибки). Результат сохраняется в PostgreSQL. Дополнительный publisher
`python -m pr_review.saas_publisher` публикует отдельный нейтральный GitHub
Check **AI advisory review** на проверенном SHA. Ни один процесс не исполняет код PR, не запускает синтаксические проверки,
тесты, сбор покрытия или проверку CI и не публикует комментарии к PR.
Ответ 202 означает **заявка записана в очередь**, не «PR прошёл проверку».
Подключать приложение как обязательный статус проверки нельзя.

### Локальный запуск

Создай отдельную базу PostgreSQL с UTF-8 (проверено на PostgreSQL 16), установи
опциональные зависимости и запусти команду из английского раздела выше:
`uv sync --locked --extra dev --extra saas`. Обязательные переменные:
`SAAS_DATABASE_URL` (DSN) и `GITHUB_WEBHOOK_SECRET` (от 32 символов).
`EXECUTION_BACKEND` должен оставаться `unavailable`. Приложение применяет
миграции 1, 2, 3 и 4 под транзакционной блокировкой PostgreSQL; для первой
инициализации необходимы права создания объектов в отдельной схеме.
Не используй базу и секреты старого локального агента. Не коммить DSN и секреты.

### Как подключать GitHub App в дальнейшем

1. Создать GitHub App и указать HTTPS-адрес вебхука `/webhooks/github`;
   формат — JSON, секрет — тот же, что в переменной окружения. Публичный
   endpoint размещать за reverse proxy с ограничением размера, времени
   и количества запросов.
2. Подписаться на события Pull request, установить приложение только на
   тестовый репозиторий. Принимаются `opened`, `reopened`, `synchronize`,
   `ready_for_review` для открытых PR, не являющихся черновиками.
3. Для режима чтения нужны права Metadata, Contents, Pull requests и Issues
   на чтение (Issues для связанных спецификаций); для отдельного publisher добавлять только Checks write, не Pull requests write. Не выдавать права Contents write или Administration.
4. При ошибке доставки использовать redelivery GitHub. Автоматический повтор
   не гарантирован.

Сервис проверяет HMAC-SHA256 по неизменённому телу запроса до разбора JSON.
В базе хранятся идентификаторы установки, репозитория и PR, SHA базового и
головного коммитов, тип события, имя репозитория и хеш тела, но не код,
описание/комментарии или токены. Повтор той же доставки возвращает
существующую заявку; совпадение ID доставки с другим телом — 409.
Точное повторение тела с другим ID также не создаёт лишнюю заявку.
Лимит активных заявок глобальный и на установку; 503 означает очередь
переполнена или недоступна. Ограничения на размер запроса, очередь и
установку перечислены в таблице выше.

PostgreSQL обеспечивает атомарное добавление, выбор задач через
`FOR UPDATE SKIP LOCKED`, аренду задачи с истечением срока и проверку
токена аренды при завершении. Обработчик получает только разрешённые оператором установки, число попыток ограничено, повтор происходит с задержкой. Публичного API очереди, разграничения доступа клиентов к результатам и PostgreSQL RLS пока нет. Очередь
хранит квитанции бессрочно; перед публичным запуском нужны политика
хранения/удаления и архивирование ключей дедупликации.

### Запуск закрытого пилота

Используй команды английского раздела выше. Отдельно запусти
`uv run --locked --extra saas python -m pr_review.saas_worker`, задав
`SAAS_GITHUB_APP_ID`, `SAAS_GITHUB_APP_PRIVATE_KEY_PATH`,
`SAAS_ALLOWED_INSTALLATION_IDS`, `SAAS_LLM_BASE_URL`, `SAAS_LLM_MODEL`
и, при необходимости, `SAAS_LLM_API_KEY`. Для передачи контекста модели
требуется явное согласие `SAAS_LLM_DATA_TRANSFER_APPROVED=true`.
В список установок включай только участников пилота, согласившихся на
обработку кода выбранным провайдером. Редактирование секретов эвристическое
и не гарантирует обнаружение всех секретов. Ключи worker не нужны ingress.

Worker получает обсуждение PR (включая тела ревью, inline-комментарии и явно связанные спецификации), сохраняет SHA-256 отпечаток и сверяет его перед и после LLM-вызовов. Предыдущая успешная проверка ищется строго внутри той же установки, репозитория, PR и базового SHA; при подтверждённом предке и неизменном обсуждении LLM видит только дельту. Иначе анализируется весь PR. Статический анализ ослабления тестов всегда использует полный снимок; отчёт о дельте не является накопленным итогом всех проверок. Worker сверяет ID установки (и активность), выпускает короткоживущий токен
только на конкретный ID репозитория и проверяет права на чтение. Он проверяет
актуальные ID, состояние PR и SHA базы/головы до получения контекста,
до каждого LLM-вызова и перед сохранением. При изменении PR результат
отбрасывается и фиксируется статус superseded. Ошибки API/LLM повторяются
ограниченно с задержкой, просроченная аренда не даёт старому worker
перезаписать результат. При аварии возможен повторный платный LLM-вызов.
Результаты сохраняются в `saas_webhook_jobs.result`, доступны только
уполномоченному оператору БД и могут содержать конфиденциальные сведения.
Публикация отделена от worker; нет статуса pass/block. Перед применением новой миграции остановить процессы старой версии.

### Публикация консультативного Check

Только с разрешения владельца установки отдельно запусти
`uv run --locked --extra saas python -m pr_review.saas_publisher`.
Переменные: `SAAS_PUBLISHER_GITHUB_APP_ID` (ID того же GitHub App),
`SAAS_PUBLISHER_GITHUB_PRIVATE_KEY_PATH`,
`SAAS_PUBLISHER_ALLOWED_INSTALLATION_IDS`,
`SAAS_ADVISORY_PUBLICATION_APPROVED=true`. Подробнее в английской таблице.
Токен publisher ограничен конкретным ID репозитория и правами Checks write,
Pull requests read и Issues read; обсуждение читает для сверки отпечатка, но исходный код не загружает, комментарии не публикует.
Разделение здесь на уровне токенов: приватный ключ самого GitHub App
позволяет получить все выданные приложению права. До публичного запуска
нужен отдельный доверенный token broker, без ключей App в LLM-worker.

В одной транзакции с готовым результатом создаётся запись outbox, уникальная
для установки, репозитория, PR, пары SHA базы/головы и отпечатка обсуждения. Publisher повторно
проверяет актуальность и создаёт GitHub Check **AI advisory review**
с заключением neutral и явно пишет, что CI, тесты, синтаксис и покрытие
не проверялись. **Не добавлять этот Check в обязательные статусы**:
GitHub может считать neutral успешной обязательной проверкой.
Перед POST сохраняется необратимая отметка намерения. Если ответ потерян,
следующий обработчик только ищет Check по external_id и App ID,
не отправляя второй POST. Если результат не найден в пределах попыток,
статус ambiguous требует сверки оператором. Это сознательный выбор
отсутствия дублей вместо рискованного автоповтора. Не сбрасывать отметку
без проверки GitHub. Отчёт привязан к исходным SHA и может устареть после
публикации. Комментарии к PR не отправляются.

### Следующий этап

Реализовать отзыв доступа при удалении/приостановке установки, обработку
удаления репозитория, повтор пропущенных событий и изменений базы,
онбординг и авторизацию клиентов, доступ к результатам и удаление данных
по установкам, ограничение расхода модели, мониторинг и оплату. Пока
загружается полный PR-снимок для статического анализа, а LLM-контекст при подтверждённой контрольной точке сужается до дельты. Не открывать ingress любым установкам: неразрешённые задачи
останутся в очереди. Активный лимит очереди не ограничивает расходы и
долговременное хранение.

Перед публичным запуском добавить доступ клиентов к настройкам публикации, эксплуатационную сверку и наблюдаемость. Для обязательного CI/CD-гейта нужен доверенный адаптер
результатов CI или изолированное исполнение и fail-closed проверка;
`trusted_local` для пользовательских репозиториев не использовать.

Для тестов используй команды английского раздела выше и отдельную тестовую
базу, не production. Проверены реальные транзакции PostgreSQL и эмуляция
GitHub/LLM HTTP, включая webhook→очередь→результат, миграцию, повторы,
актуальность PR, ограничения установки и токены аренды, outbox, потерю ответа при создании Check и отсутствие повторного POST. Реальные GitHub App
и модельный провайдер не подключались.
