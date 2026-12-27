"""Opt-in disposable PostgreSQL schema shared by hosted integration tests."""

import os
from uuid import uuid4

import pytest


@pytest.fixture
def db():
    psycopg = pytest.importorskip("psycopg")
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    url = os.environ.get("SAAS_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set SAAS_TEST_DATABASE_URL to run real PostgreSQL integration tests")
    schema = "test_saas_" + uuid4().hex
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    dsn = make_conninfo(url, options=f"-c search_path={schema}")
    try:
        yield dsn
    finally:
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))

