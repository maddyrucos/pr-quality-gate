UV ?= uv

.PHONY: install setup test check run build local-smoke
setup: install

install:
	$(UV) sync --locked --extra dev

test:
	$(UV) run --locked --extra dev --extra saas pytest -q

check:
	$(UV) run --locked --extra dev --extra saas ruff check src tests
	$(UV) run --locked --extra dev --extra saas mypy src/pr_review

run:
	$(UV) run --locked --extra dev --env-file .env uvicorn pr_review.app:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers --limit-concurrency 64 --timeout-keep-alive 5

build:
	$(UV) build

local-smoke:
	$(UV) run --locked --extra dev pytest -q tests/test_local_service.py
