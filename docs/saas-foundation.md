# Hosted GitHub App foundation / Основа облачного GitHub App

[English](#english) | [Русский](#русский)

## English

### Status: ingress-only beta, not a hosted review product

This is a distinct FastAPI application (`pr_review.saas_app:create_app`). It is
not the existing trusted local application and does not start its JobManager,
sandbox or LLM, execute code from a PR, or publish a GitHub check. A successful
webhook acknowledgement means **queued**, never reviewed or approved. There is
no hosted worker yet. Do not make this app a required branch-protection check.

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

The application applies version 1 of its schema under a PostgreSQL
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
The hosted process needs no GitHub App private key, installation access token
or LLM key at this stage.

### GitHub App connection (future staging setup; not yet deployed)

1. Create a GitHub App owned by the operator. Set an HTTPS webhook URL ending
   in `/webhooks/github`, choose JSON payloads, and configure the same strong
   webhook secret. Keep TLS termination and request size/rate/concurrency
   limits at an operator-owned reverse proxy.
2. Subscribe to **Pull request** events. This ingress accepts non-draft open PR
   events `opened`, `reopened`, `synchronize`, `ready_for_review`. Other
   events/actions are ignored (including ping, closed PRs and draft PRs).
3. Install on a selected pilot repository only. For eventual read-only review,
   use metadata, contents and pull requests read access. Add write access to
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
completion by job ID, installation ID, repository ID and lease token. These are
internal worker primitives only. There is no authenticated customer API or
row-level security yet; the queue's claim method is for a privileged internal
consumer across tenants. The queue retains receipts (including completed
jobs); retention/purge and archived deduplication policies must be implemented
before public availability. The current active-job cap is not a storage cap.
The global advisory admission lock favors correctness over throughput; benchmark
it before large-scale ingress. The reverse proxy must bound request duration,
concurrency and request size; database connection/statement/lock timeouts
alone do not enforce a complete HTTP deadline.

### Before enabling hosted reviews

The worker must re-authorize the installation and repository by stable ID via
GitHub before fetching anything, issue repository-scoped and short-lived
installation tokens, and recheck PR open state, draft state, base and head SHA
before review and before any result is published. A delayed or out-of-order
webhook is only a request to check, not authoritative current state. Implement
installation deletion/suspension and repository-removal handling, plus a
reconciliation/redelivery loop; such events are not handled by this foundation.
Use separate credentials for ingress and review workers. Keep the initial review
advisory-only, explicitly stating tests/syntax/coverage were not executed and
CI status was not verified. Do not reuse `trusted_local` for customer code.
A real merge-enforcement gate needs a trusted CI evidence adapter or isolated
execution infrastructure and a fail-closed check contract.

Next steps: implement tenant lifecycle and authorization, a worker with
immutable-context revalidation and bounded static/LLM review, advisory
publication, tenant-scoped result persistence and deletion, monitoring,
billing/rate limits, then pilot and production hardening. Do not deploy this
ingress indefinitely without a worker: the queue will fill.

### Tests

```bash
uv run --locked --extra dev --extra saas pytest -q tests/test_saas_ingress.py
# Use a dedicated test database, never production:
SAAS_TEST_DATABASE_URL='postgresql://localhost/pr_gate_saas_test' \
  uv run --locked --extra dev --extra saas pytest -q tests/test_saas_postgres.py
```

The PostgreSQL tests create/drop separate test schemas; the test role needs
schema creation privileges. They skip unless the test DSN is supplied.
Coverage includes an actual HTTP-to-PostgreSQL admission, restart deduplication,
concurrent claims, quotas, lease recovery and tenant-scoped completion fencing.

## Русский

### Статус: только приём вебхуков, не готовый сервис ревью

Это самостоятельное FastAPI-приложение `pr_review.saas_app:create_app`.
Оно не запускает старый локальный агент, не выполняет код PR, не вызывает
LLM и не публикует GitHub Checks. Ответ 202 означает **заявка записана
в очередь**, а не «PR проверен» или «слияние разрешено». Обработчика очереди
пока нет; подключать приложение как обязательный статус проверки нельзя.

### Локальный запуск

Создай отдельную базу PostgreSQL с UTF-8 (проверено на PostgreSQL 16), установи
опциональные зависимости и запусти команду из английского раздела выше:
`uv sync --locked --extra dev --extra saas`. Обязательные переменные:
`SAAS_DATABASE_URL` (DSN) и `GITHUB_WEBHOOK_SECRET` (от 32 символов).
`EXECUTION_BACKEND` должен оставаться `unavailable`. Приложение применяет
первую миграцию под транзакционной блокировкой PostgreSQL; для первой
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
3. Для будущего режима чтения нужны права Metadata, Contents и Pull requests
   на чтение; запись в Checks/PR включать только после реализации и тестов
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
токена аренды при завершении. Публичного API очереди, разграничения
доступа клиентов к результатам и PostgreSQL RLS пока нет. Очередь
хранит квитанции бессрочно; перед публичным запуском нужны политика
хранения/удаления и архивирование ключей дедупликации.

### Следующий этап

Реализовать жизненный цикл установки, авторизацию по ID репозитория и
проверку доступа, выпуск краткоживущего токена GitHub App на конкретный
репозиторий. Обработчик обязан проверить актуальные SHA и состояние PR
до анализа и публикации, а также удаление/приостановку установки.
Старое событие не считается текущим состоянием. Только затем добавлять
advisory-ревью по статическому анализу/LLM, честно указывая, что
тесты, синтаксис, покрытие и CI не проверялись. `trusted_local` для
пользовательских репозиториев не использовать. Для обязательного
CI/CD-гейта нужен доверенный адаптер результатов CI или изолированное
исполнение и fail-closed проверка.

Пока обработчик не готов, не оставлять ingress бесконечно принимать
события: очередь заполнится. Для тестов используй команды английского
раздела выше и отдельную тестовую базу, не production.
