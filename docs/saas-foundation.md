# Hosted GitHub App foundation / Основа облачного GitHub App

[English](#english) | [Русский](#русский)

## English

### Status: private advisory pilot foundation, not a hosted merge gate

There are two distinct processes. The FastAPI application
(`pr_review.saas_app:create_app`) authenticates and queues webhooks. A separate
opt-in worker (`python -m pr_review.saas_worker`) retrieves immutable PR
context, runs deterministic test-weakening inspection and two bounded
structured LLM reviews (security and bugs), and persists a redacted advisory
result in PostgreSQL. Neither process runs the existing JobManager, sandbox,
syntax checks, tests, coverage tools or CI verification. There is no GitHub
publication and no merge decision. HTTP 202 means **queued**, never approved.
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

The application applies versions 1 (ingress) and 2 (advisory worker) of its schema under a PostgreSQL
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
The ingress process needs no GitHub App private key or LLM key. The worker
must receive its own credentials explicitly; do not share them with the ingress.

### GitHub App connection (future staging setup; not yet deployed)

1. Create a GitHub App owned by the operator. Set an HTTPS webhook URL ending
   in `/webhooks/github`, choose JSON payloads, and configure the same strong
   webhook secret. Keep TLS termination and request size/rate/concurrency
   limits at an operator-owned reverse proxy.
2. Subscribe to **Pull request** events. This ingress accepts non-draft open PR
   events `opened`, `reopened`, `synchronize`, `ready_for_review`. Other
   events/actions are ignored (including ping, closed PRs and draft PRs).
3. Install on a selected pilot repository only. For this read-only pilot, use Metadata, Contents, Pull requests and Issues read access (Issues supplies linked specifications). Add write access to
   checks or PRs only when advisory publication has been implemented and
   separately tested. Do not grant contents write or administration permissions.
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
The worker uses a short lease and fenced completion; interrupted inference may
be retried and therefore billed again. It cannot promise exactly-once model
requests, nor atomic validity across an external GitHub update and database
commit; results identify their immutable base/head SHA.

The worker makes no GitHub mutation other than creating its scoped read-only
installation token. It sends bounded, redacted PR context to the configured
model endpoint only for approved installations. It persists advisory findings
in `saas_webhook_jobs.result` for operator-only debugging/review. Results may
contain confidential source-related evidence even after best-effort redaction.
No public/customer read endpoint or GitHub Check is exposed. With an authorized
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
Both processes must use the same schema/code version; stop previous v1-only
ingress replicas before applying v2. A v1 binary intentionally refuses an
unknown schema version.

### Before public availability

Implement installation deletion/suspension and repository-removal handling,
tenant onboarding/authorization, reconciliation for missed or reordered
events and base-branch changes, tenant-scoped result access and deletion,
retention/receipt archiving, abuse protection, daily model-spend limits,
monitoring and billing. The current allowlist is operator-managed and jobs
for unapproved installations are left queued; do not expose this to arbitrary
public installations. Queue admission limits concurrent backlog, not spend
or lifetime storage. The existing pinned review fetches a full PR snapshot;
incremental reviewer context is a separate enhancement. Before publication,
implement idempotent and clearly advisory comments/checks that cannot be
mistaken for an enforcing pass. A real merge gate requires trusted CI
evidence or safe isolated execution; never reuse `trusted_local` for customers.

### Tests

```bash
uv run --locked --extra dev --extra saas pytest -q tests/test_saas_ingress.py
# Use a dedicated test database, never production:
SAAS_TEST_DATABASE_URL='postgresql://localhost/pr_gate_saas_test' \
  uv run --locked --extra dev --extra saas pytest -q tests/test_saas_postgres.py tests/test_saas_worker.py
```

The PostgreSQL tests create/drop separate test schemas; the test role needs
schema creation privileges. They skip unless the test DSN is supplied.
Coverage includes an actual HTTP-to-PostgreSQL admission, restart deduplication,
concurrent claims, quotas, lease recovery, tenant-scoped completion fencing, v1→v2 migration, real HTTP-to-queue-to-advisory processing with mocked GitHub/model HTTP, stale PR rejection and bounded retry exhaustion.

## Русский

### Статус: закрытый пилот консультативного ревью, не обязательный гейт

Два самостоятельных процесса: FastAPI `pr_review.saas_app:create_app`
проверяет и ставит вебхуки в очередь; отдельный worker
`python -m pr_review.saas_worker` загружает зафиксированный контекст PR,
проверяет ослабление тестов статически и запускает два структурированных
LLM-ревью (безопасность и ошибки). Результат сохраняется в PostgreSQL.
Ни один процесс не исполняет код PR, не запускает синтаксические проверки,
тесты, сбор покрытия или проверку CI и не публикует GitHub Checks.
Ответ 202 означает **заявка записана в очередь**, не «PR прошёл проверку».
Подключать приложение как обязательный статус проверки нельзя.

### Локальный запуск

Создай отдельную базу PostgreSQL с UTF-8 (проверено на PostgreSQL 16), установи
опциональные зависимости и запусти команду из английского раздела выше:
`uv sync --locked --extra dev --extra saas`. Обязательные переменные:
`SAAS_DATABASE_URL` (DSN) и `GITHUB_WEBHOOK_SECRET` (от 32 символов).
`EXECUTION_BACKEND` должен оставаться `unavailable`. Приложение применяет
миграции 1 и 2 под транзакционной блокировкой PostgreSQL; для первой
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
   на чтение (Issues для связанных спецификаций); запись в Checks/PR включать только после реализации и тестов
   публикации. Не выдавать права Contents write или Administration.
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

Worker сверяет ID установки (и активность), выпускает короткоживущий токен
только на конкретный ID репозитория и проверяет права на чтение. Он проверяет
актуальные ID, состояние PR и SHA базы/головы до получения контекста,
до каждого LLM-вызова и перед сохранением. При изменении PR результат
отбрасывается и фиксируется статус superseded. Ошибки API/LLM повторяются
ограниченно с задержкой, просроченная аренда не даёт старому worker
перезаписать результат. При аварии возможен повторный платный LLM-вызов.
Результаты сохраняются в `saas_webhook_jobs.result`, доступны только
уполномоченному оператору БД и могут содержать конфиденциальные сведения.
Публикации в GitHub нет; нет и статуса pass/block. При обновлении с v1 на v2
сначала остановить ingress старой версии.

### Следующий этап

Реализовать отзыв доступа при удалении/приостановке установки, обработку
удаления репозитория, повтор пропущенных событий и изменений базы,
онбординг и авторизацию клиентов, доступ к результатам и удаление данных
по установкам, ограничение расхода модели, мониторинг и оплату. Пока
работаем по полному PR-снимку; инкрементальная обработка — отдельная
доработка. Не открывать ingress любым установкам: неразрешённые задачи
останутся в очереди. Активный лимит очереди не ограничивает расходы и
долговременное хранение.

Затем добавить идемпотентную публикацию advisory-результатов, без ложного
разрешения на merge. Для обязательного CI/CD-гейта нужен доверенный адаптер
результатов CI или изолированное исполнение и fail-closed проверка;
`trusted_local` для пользовательских репозиториев не использовать.

Для тестов используй команды английского раздела выше и отдельную тестовую
базу, не production. Проверены реальные транзакции PostgreSQL и эмуляция
GitHub/LLM HTTP, включая webhook→очередь→результат, миграцию, повторы,
актуальность PR, ограничения установки и токены аренды. Реальные GitHub App
и модельный провайдер не подключались.
