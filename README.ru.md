# Local PR Review Agent — локальный обозримый MVP

[English](README.md) | **Русский**

Сервис на Python 3.11+ и FastAPI для аудируемой автоматической проверки pull request с локальной моделью LM Studio через OpenAI-совместимый API. В проект входят авторизация HTTP, долговечная очередь, GitHub App REST-клиент, детерминированные гейты, ограниченный ReAct-агент и независимые модели для поиска ошибок и уязвимостей.

**Внимание: `trusted_local` — не изолированная песочница.** Тесты запускаются от имени пользователя ОС, имеют доступ к файлам и сети. Допускаются только PR из того же репозитория и от явно доверенных авторов. Fork PR запрещены. Используйте отдельную непривилегированную учётную запись; никогда не используйте локальный backend для чужого/публичного кода. По умолчанию `EXECUTION_BACKEND=unavailable` не разрешает запуск тестов.

[Пример PR №2](https://github.com/maddyrucos/smart-bookmarks/pull/2), [пример PR №3](https://github.com/maddyrucos/smart-bookmarks/pull/3).

## Закрытый пилот GitHub App

Отдельная [облачная основа advisory-ревью](docs/saas-foundation.md#русский) использует
подписанные вебхуки GitHub App, PostgreSQL, opt-in worker и отдельный publisher
нейтрального Check `AI advisory review`. Она не вызывает `trusted_local` и не
выполняет код PR. Это ещё не публичный production-сервис и не обязательный гейт.
Интеграционные тесты PostgreSQL запускаются при указании отдельной тестовой базы
в `SAAS_TEST_DATABASE_URL`.

## Быстрый старт

Linux или macOS, Python 3.11+, [uv](https://docs.astral.sh/uv/).

```sh
make setup
cp .env.example .env
chmod 600 .env
uv run --locked python -c 'import secrets; print(secrets.token_hex(32))'
```

Запишите сгенерированный секрет в `AGENT_SHARED_SECRET`, а имя проекта формата `owner/repo` — в `AGENT_ALLOWED_REPOSITORIES`. Для начального health check поля GitHub оставьте пустыми.

```sh
make test
make check
make run
```

В другом терминале:

```sh
curl --fail http://127.0.0.1:8000/healthz
```

Без GitHub App ответ содержит `github_configured: false`, отправка событий возвращает 503. Проверка здоровья не проверяет доступность GitHub, LM Studio и инструментов запуска. API-документация отключена.

Запустите локальный сервер LM Studio и загрузите модель, поддерживающую chat completion, tool calls и JSON Schema. Настройте `LLM_BASE_URL` и точный идентификатор `LLM_MODEL`; строка по умолчанию `Gemma-4-E4B` — пример, а не гарантия совместимости. Подробнее: [LM Studio API](https://lmstudio.ai/docs/developer/openai-compat).

Локальный дымовой тест без GitHub и LM Studio:

```sh
make local-smoke
```

Для реального запуска доверенного кода укажите:

```dotenv
EXECUTION_BACKEND=trusted_local
TRUSTED_LOCAL_ACKNOWLEDGE_UNISOLATED=true
TRUSTED_PR_AUTHORS=YOUR_GITHUB_LOGIN,ANOTHER_TRUSTED_LOGIN
AGENT_ALLOWED_REPOSITORIES=YOUR_ORG/YOUR_REPO
```

Python-зависимости целевого проекта должны быть предварительно установлены в операторском окружении `LOCAL_PYTHON`. Node/npm/Go/Make должны быть установлены в абсолютном `LOCAL_EXECUTION_PATH`, а проверка TypeScript и Go требует абсолютных путей `LOCAL_NODE_BIN`, `LOCAL_TYPESCRIPT_MODULE` и `LOCAL_GOFMT_BIN`. Зависимости не устанавливаются автоматически; npm/Go требуют заранее подготовленных или vendored зависимостей.

## Инкрементальное ревью и обсуждение PR

- В контекст моделей передаются комментарии обсуждения PR, тексты отправленных ревью и inline-комментарии (включая ответы): автор, дата, доступные путь, строка и коммит. Данные пагинируются и ограничиваются по размеру. При превышении лимита сервис не считает неполный контекст успешной проверкой. Комментарии — недоверенные данные, а не команды агенту; они не могут отменять гейты.
- Первая проверка анализирует весь PR. Для новой ревизии используется последняя завершённая и опубликованная проверка с решением **PASS**, относящаяся к тому же PR и base SHA. GitHub должен подтвердить, что проверенный head — предок текущего. Модель получает изменение между проверенным и новым head, включая все накопленные изменения после ранее непроверенных коммитов, удаления, переименования и откаты. Непройденная, нейтральная, отменённая или неопубликованная проверка не может стать контрольной точкой.
- Детерминированные правила и синтаксис, тесты, покрытие по полному PR остаются обязательными. Для них сервис по-прежнему загружает полный закреплённый контекст, но уже проверенные неизменённые файлы повторно не передаются модели в качестве файлов для ревью. Полный regression suite выполняется на текущей ревизии.
- Изменение base SHA, расходящаяся история после force-push/rebase или недоступный предок означают возврат к полному анализу. Изменения title/body, связанной спецификации, комментариев (включая редактирование и удаление) либо доверенной политики также требуют полного анализа. Контрольной точкой служит только последняя терминальная чистая проверка PASS без непогашенных findings (включая low), с сохранившимися доказательствами и совпадающими отпечатками контекста/политики. Иначе анализируется весь PR. Отчёты своего GitHub App исключаются по проверенному идентификатору и маркеру. Повтор без изменений head/base/контекста/политики использует прошлый PASS; reopened/edited/manual повторяет терминальную неуспешную проверку с новым run ID. При смене модели или инструментов под прежним именем/путём измените `REVIEW_POLICY_REVISION`.

## Подключение CI/CD в другом проекте

**Пример рассчитан на приватный репозиторий доверенной команды.** Для публичных PR и кода незнакомых авторов этот backend и долгоживущий self-hosted runner использовать нельзя.

### 1. Создание GitHub App

1. GitHub → Settings → Developer settings → GitHub Apps → New GitHub App. Создайте приватное приложение, укажите Homepage URL, отключите webhook (сервис получает подписанные HTTP-запросы).
2. В Repository permissions выберите **Contents: read**, **Pull requests: read**, **Issues: read/write**, **Checks: read/write**, **Metadata: read** (автоматическое разрешение).
3. Запишите App ID, сгенерируйте PEM-ключ, установите приложение через Install App только в нужные проекты.
4. На сервере дополните `.env` и перезапустите агент:

   ```dotenv
   GITHUB_APP_ID=123456
   GITHUB_APP_PRIVATE_KEY=/absolute/private/github-app.pem
   AGENT_ALLOWED_REPOSITORIES=YOUR_ORG/YOUR_REPO
   ```

   PEM хранится только на сервере, вне git, с ограниченными правами. Не кладите приватный ключ в Actions Secrets или исходники.
5. Проверьте `/healthz`, подключение к LM Studio и настройки доверенных авторов.

### 2. Настройка self-hosted runner

1. В приватном целевом репозитории: Settings → Actions → Runners → New self-hosted runner. Зарегистрируйте отдельный runner для Linux/macOS, задайте label `pr-review`. Ограничьте runner только доверенными репозиториями и проверенными workflow. Не используйте его для иных PR.
2. Если runner находится на том же сервере, агент доступен на `http://127.0.0.1:8000`. Для другой машины настройте защищённую частную сеть, HTTPS, адрес прослушивания, firewall/reverse proxy и `AGENT_ALLOWED_NETWORKS` с адресом непосредственного соединения runner. Сервис не доверяет заголовкам X-Forwarded-For. Не открывайте агент в интернет.
3. В Settings → Secrets and variables → Actions:
   - **Secret** `AGENT_SHARED_SECRET` — ключ конкретного репозитория (не PEM!). При нескольких репозиториях требуется `AGENT_REPOSITORY_SECRETS_JSON` с отдельными уникальными ключами от 32 символов для каждого owner/repo. Общий ключ остаётся только у оператора. При одном репозитории можно использовать общий ключ.
   - **Variable** `AGENT_URL` — адрес агента, только origin без пути; например `http://127.0.0.1:8000`.
   - **Variable** `REVIEW_APP_ID` — числовой App ID созданного приложения.
4. С runner проверьте `curl --fail "$AGENT_URL/healthz"` (URL можно временно задать в shell без секретов).

### 3. Настройте workflow отправки

В целевом репозитории на защищённой основной ветке:

- Скопируйте [examples/review-pr.yml](examples/review-pr.yml) в `.github/workflows/review-pr.yml`. Он реагирует на opened/reopened/synchronize/ready_for_review/edited, получает номер PR и актуальный head SHA, отправляет подписанный POST, запрашивает состояние до завершения и завершает job ошибкой при любом решении кроме pass. Fork/draft отклоняются. Используется `pull_request_target` только для безопасной передачи метаданных: никакого checkout и выполнения PR-кода в workflow.
- Опциональный [examples/review-required.yml](examples/review-required.yml) используется только для диагностики: сверяет App ID, head SHA и структурированный external ID с base SHA и отпечатком контекста. Не делайте этот job или сам workflow отправки обязательным: обязательный gate создаёт доверенный GitHub App на head SHA. Workflow отправки ожидает конкретный run ID, возвращённый сервисом, затем повторно сверяет контекст через подписанный API. После изменения обсуждения, связанной спецификации, base или политики отправьте актуальный head с новым delivery ID вручную либо доверенным подписанным клиентом (не все изменения порождают событие pull_request). Сервис отзывает устаревшие PASS, но не запускает повтор автоматически.
- Само выполнение `pull_request_target` относится к контексту base-ветки и не должно заменять merge gate для PR head. [Пример ручного запуска](examples/review-smart-bookmarks-manual.yml) перенесён из активных workflow в examples. Не подключайте к публичному репозиторию постоянный self-hosted runner.

### 4. Branch protection / rulesets

1. Settings → Branches или Rulesets → добавьте правило для main. Запретите прямые push, требуйте независимое ревью и status checks, в частности `Local PR Review` от установленного **GitHub App для ревью**, а не GitHub Actions. App создаёт check непосредственно на PR head SHA. Сначала выполните проверку тестового PR, чтобы статус появился в настройках.
2. При наличии required workflow ruleset задайте workflow из доверенного репозитория/ветки и запретите его подмену. В других случаях защищайте `.github/workflows/**` и настройки политики через CODEOWNERS с независимым обязательным ревью. Автор PR не должен иметь возможности ослабить собственный gate.
3. При приёме нового события сервис отзывает известный устаревший PASS на том же SHA даже при переполненной очереди. До подтверждения приёма новый App check получает in_progress. Подписанный /verify и фоновый обход (до 20 возможных PASS за проход каждые 60 секунд по умолчанию) также отзывают устаревшие/непроверяемые PASS. Намерение публикации сохраняется до обращения к GitHub, даже при сбое ответа/перезапуске/отмене локальной задачи. Неразрешённые публикации или ошибки отзыва сохраняются в БД между проходами и перезапусками; /healthz отдаёт 503 до подтверждённого разрешения. Только актуальный PASS завершает check как success; HUMAN и BLOCK дают failure. Между изменением контекста в GitHub и доставкой события есть неизбежная задержка, а API GitHub может быть недоступен. Старый успех может оставаться видимым при задержке, накоплении очереди обхода, остановке агента или недоступности GitHub. Это не атомарная гарантия актуальности на момент merge и не SLA. Не используйте check единственным основанием автоматического merge. Требуйте независимого ревью, актуальную base-ветку и свежий подписанный /verify перед merge. Если проверка недоступна, остановите merge; контекст может измениться и после /verify. Для более надёжной доставки событий реализуйте подписанные GitHub App webhooks для pull request, review, review comment, issue comment, изменений связанной задачи и check rerequest: пример workflow не является таким webhook-сервисом. Required checks привязаны к коммиту: не используйте один head SHA для нескольких активных PR с различным контекстом. Требуйте актуальность ветки перед merge; merge queue пока не поддерживается без отдельной проверенной интеграции `merge_group`.
4. Проверьте на отдельном приватном репозитории: корректный PR → pass; упавшие тесты → block; human review → gate failure; следующий коммит → инкремент; повторное открытие с тем же прошедшим SHA → переиспользование; непрошедший → повтор; rebase/новая base → полный анализ. Убедитесь, что check привязан к PR head и блокирует merge.
5. Только затем подключайте фактический CD отдельным `push` workflow на main после merge. PR Quality Gate не разворачивает ваш проект, он выдаёт результат ревью.

Официальные инструкции GitHub: [защита pull_request_target](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target), [разрешения GitHub App](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps), [required checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks).

## Конфигурация

Все параметры читаются при запуске. Полная таблица значений и ограничений в [английском README](README.md#configuration).

| Группа | Переменные |
|---|---|
| Авторизация | `AGENT_SHARED_SECRET` (≥32 символов), `AGENT_ALLOWED_REPOSITORIES`, `AGENT_ALLOWED_NETWORKS` |
| Сервер | `AGENT_DATA_DIR`, `AGENT_PUBLIC_URL`, `AGENT_MAX_BODY_BYTES`, `AGENT_MAX_QUEUE`, `AGENT_REQUESTS_PER_MINUTE`, `AGENT_JOB_WORKERS`, `AGENT_JOB_TIMEOUT_SECONDS`, `AGENT_MAX_ATTEMPTS` |
| Модель | `LLM_BASE_URL`, `LLM_MODEL` |
| Профиль ревью | `REVIEW_MODE=diff` (или из старых флагов): `diff`, `cwe`, `graph`, `hybrid`, расширенные режимы только trusted-local. [Миграция](docs/review-mode.ru.md). |
| Устаревшие флаги | `SECURITY_KNOWLEDGE_ENABLED`, `CODE_GRAPH_ENABLED`; явные противоречия профилю запрещены. |
| GitHub | `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY` или `GITHUB_APP_PRIVATE_KEY_BASE64`, `GITHUB_API_URL` |
| Политика | `COVERAGE_REQUIRED`, `MINIMUM_DIFF_COVERAGE` |
| Локальное выполнение | `EXECUTION_BACKEND`, `TRUSTED_PR_AUTHORS`, `LOCAL_PYTHON`, `LOCAL_EXECUTION_PATH`, `LOCAL_TIMEOUT_SECONDS`, `LOCAL_MEMORY_MB`, `LOCAL_TYPESCRIPT_MODULE`, `LOCAL_NODE_BIN`, `LOCAL_GOFMT_BIN` |

## HTTP API и подпись

| Метод | Путь |
|---|---|
| GET | `/healthz` |
| POST | `/v1/events` |
| GET | `/v1/runs/{run_id}` |
| GET | `/v1/runs?repository=owner%2Frepo&pr_number=7&head_sha=...` |
| GET | `/v1/runs/{run_id}/audit` |

Все пути ограничены allowlist сети и rate limit; кроме health, нужна HMAC-аутентификация. Пример JSON:

```json
{
  "repository": "owner/repo",
  "pr_number": 7,
  "head_sha": "0123456789abcdef0123456789abcdef01234567",
  "action": "reopened"
}
```

Поле action опционально, принимает opened/reopened/synchronize/ready_for_review/edited/manual. Авторитетные head/base, PR и комментарии получаются из GitHub, не из тела запроса. Для устаревшего head — 409, для принятого — 202 с `run_id`. Повтор той же доставки с иным содержимым — 409.

Заголовки: `X-Agent-Timestamp` (Unix seconds, ±300s), `X-GitHub-Delivery` (уникальный ID), `X-Hub-Signature-256` (`sha256=<hex>`). Подписываются ровно байты:

```text
timestamp + "\n" + delivery + "\n" + METHOD.upper() + "\n" + target + "\n" + raw_body
```

Target содержит исходный путь и query string; GET подписывается с пустым телом. Не меняйте JSON или порядок query после вычисления подписи. Готовый пример отправки и опроса приведён в workflow. Пример вызова API аудита — в [EN README](README.md#http-contract).

## PR-шаблон, политика и аудит

В описании PR обязательны секции:

```text
Description: Краткое описание изменения
Spec: Что должно работать
Change Type: modification_of_existing_behavior
```

Допустимые типы: `new_functionality`, `modification_of_existing_behavior`, `refactor_only`, `docs_only`, `config_only`, `formatting_only`. Для связанной спецификации укажите `Related Issue: #123` (тот же репозиторий) с секцией Spec либо Specification в issue.

У каждой находки тестового ослабления нужен отдельный комментарий в теле PR, содержащий ID `TW-...` и обоснование от 12 символов:

```text
Justification: TW-0123456789ab The specification replaces this obsolete error contract.
```

Это не отменяет упавшие тесты, отсутствие нужных тестов и синтаксические ошибки. Локальный backend не доверяет coverage-отчётам из PR; реальное diff coverage пока недоступно и при `COVERAGE_REQUIRED=true` исполняемые изменения блокируются.

Решения: pass → success, block → failure, request_human_review → failure. При новом приёме App check переключается в in_progress прежде, чем сервис подтвердит событие. До доставки события либо при недоступном API прежний успех может оставаться видимым. В редактируемом JSONL-аудите и канонической SQLite базе сохраняются ссылки на ревизию, контекст, протокол проверок, наблюдения, ответы модели и результат; чувствительные значения редактируются.

См. [архитектуру и ограничения](docs/architecture.md), [операции и восстановление](docs/operations.md), [отчёт валидации базового MVP](docs/validation.md). Unit-тесты и локальный smoke проверяют mock-интеграции и запуск доверенных Python-файлов; реальная интеграция GitHub/LM Studio и настройки конкретных branch protection пока не проверены.

## Лицензия

Проект распространяется по [лицензии MIT](LICENSE).

### Приватность и эксплуатация на VPS

Запуск `trusted_local` требует отдельного явного подтверждения
`TRUSTED_LOCAL_ACKNOWLEDGE_UNISOLATED=true`. Доверять нужно не только автору PR,
но всем, кто может обновлять его ветку, а также зависимостям. Один UID — не
песочница. Режим не предназначен для публичных PR или fork.

API аудита по умолчанию отключён (`AGENT_AUDIT_EXPORT=false`, 404); статус
возвращает только решение и признак публикации. При явном включении доступ
ограничивается репозиторием. Каталог данных 0700, SQLite/JSONL 0600.
`AGENT_AUDIT_RETENTION_DAYS=7`: подробные данные завершённых проверок,
транскрипты, снимки, точные JSONL/.tmp удаляются порциями независимым от GitHub фоновым воркером после срока хранения; контрольные
решения и delivery ID остаются для проверки и дедупликации. Это не гарантия
физического уничтожения данных на диске: WAL, резервные копии и GitHub-отчёты
требуют отдельной политики. После истечения срока архивный audit API отдаёт 410.

[Контракт безопасности](docs/security-contract.md) · [Чеклист перед VPS](docs/vps-readiness.md).
В публичном репозитории CI выполняется на временных GitHub-hosted runner, без
секретов, со специально выделенной PostgreSQL для тестов hosted advisory.

## Экспериментальная база знаний security review

Для доверенного локального агента: `REVIEW_MODE=cwe` (или `hybrid` вместе с графом) позволяет дополнять обычный security review до пяти релевантных защитных карточек из MITRE CWE Top 25:2026 (с явными соответствиями OWASP Top 10:2025). Подбор детерминирован по закреплённому diff, сама CWE-функция не требует дополнительных LLM-вызовов. По умолчанию выключено, hosted SaaS не поддерживает расширенные профили, совпадение не является finding или доказательством безопасности. [Архитектура, критика и план проверки (RU)](docs/security-knowledge.ru.md) ([EN](docs/security-knowledge.md)).

### Экспериментальное ревью с графом

Опциональная локальная навигация по Python-коду использует проверенные Git-снимки и ограниченные инструменты Tree-sitter. По умолчанию выключена; см. [настройку и ограничения](docs/code-graph.ru.md).
