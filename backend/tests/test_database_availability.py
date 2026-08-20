from __future__ import annotations

import socket

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError, SQLAlchemyError

from app.database import (
    describe_connection_failure,
    is_connection_failure,
)
from app.exceptions import DatabaseUnavailableError


# ----------------------------------------------------------------------
# Telling "unreachable" apart from "rejected the statement"
#
# Regression: the Supabase host resolved only over IPv6, so every new pool
# connection raised socket.gaierror. Nothing classified it, so it escaped as an
# unhandled exception — a 500 plus the full driver traceback, repeated for each
# in-flight request. A retryable outage has to be distinguishable from a bug.
# ----------------------------------------------------------------------


def _dbapi_error(cause: BaseException, invalidated: bool) -> DBAPIError:
    error = DBAPIError("select 1", {}, cause, connection_invalidated=invalidated)
    error.__cause__ = cause
    return error


def test_dns_failure_is_a_connection_failure():
    """The exact exception the outage produced."""
    assert is_connection_failure(socket.gaierror(11001, "getaddrinfo failed"))


@pytest.mark.parametrize(
    "exc",
    [
        ConnectionResetError("reset by peer"),
        ConnectionRefusedError("refused"),
        ConnectionAbortedError("aborted"),
        TimeoutError("timed out"),
        socket.herror("host error"),
    ],
)
def test_socket_level_errors_are_connection_failures(exc):
    assert is_connection_failure(exc)


def test_a_wrapped_driver_error_is_found_through_the_chain():
    """The cause is several layers down; only the outermost type is visible."""

    class ConnectionDoesNotExistError(Exception):
        """Named to match asyncpg's, which is matched by name."""

    wrapped = _dbapi_error(ConnectionDoesNotExistError("closed mid-operation"), False)
    assert is_connection_failure(wrapped)


def test_pooler_rejection_is_a_connection_failure():
    """Supavisor reports 'no free clients' as InternalServerError."""

    class InternalServerError(Exception):
        pass

    assert is_connection_failure(_dbapi_error(InternalServerError("(ENOTFOUND)"), False))


def test_invalidated_connection_is_a_connection_failure():
    assert is_connection_failure(_dbapi_error(Exception("gone"), invalidated=True))


def test_a_constraint_violation_is_not_a_connection_failure():
    """The critical negative: a real bug must not be reported as an outage."""
    violation = IntegrityError("insert", {}, Exception("duplicate key"))
    assert not is_connection_failure(violation)


def test_a_plain_operational_error_is_not_a_connection_failure():
    error = OperationalError("select 1", {}, Exception("syntax error"))
    assert not is_connection_failure(error)


def test_a_cycle_in_the_exception_chain_terminates():
    """__context__ can point back; walking it naively would hang."""
    first = ValueError("first")
    second = ValueError("second")
    first.__context__ = second
    second.__context__ = first

    assert is_connection_failure(first) is False


def test_the_description_names_the_host_and_the_root_cause():
    message = describe_connection_failure(
        _dbapi_error(socket.gaierror(11001, "getaddrinfo failed"), False)
    )
    assert "gaierror" in message
    assert "getaddrinfo failed" in message


# ----------------------------------------------------------------------
# What the API returns
# ----------------------------------------------------------------------


def _app_raising(exc: BaseException) -> FastAPI:
    """The real handlers, mounted on a throwaway app with one failing route."""
    from app.main import (
        database_unavailable_handler,
        os_error_handler,
        sqlalchemy_error_handler,
    )

    app = FastAPI()
    app.add_exception_handler(DatabaseUnavailableError, database_unavailable_handler)
    app.add_exception_handler(SQLAlchemyError, sqlalchemy_error_handler)
    app.add_exception_handler(OSError, os_error_handler)

    @app.get("/boom")
    async def boom():  # pragma: no cover - always raises
        raise exc

    return app


def test_an_unreachable_database_returns_503_not_500():
    client = TestClient(
        _app_raising(socket.gaierror(11001, "getaddrinfo failed")),
        raise_server_exceptions=False,
    )
    response = client.get("/boom")

    assert response.status_code == 503
    assert response.json()["error"] == "DATABASE_UNAVAILABLE"
    # Tells the client it is worth trying again, which a 500 does not.
    assert response.headers["Retry-After"] == "5"


def test_a_dropped_connection_returns_503():
    class ConnectionDoesNotExistError(Exception):
        pass

    client = TestClient(
        _app_raising(_dbapi_error(ConnectionDoesNotExistError("closed"), False)),
        raise_server_exceptions=False,
    )
    assert client.get("/boom").status_code == 503


def test_a_genuine_database_bug_still_returns_500():
    """A 503 invites a retry; a constraint violation must not."""
    client = TestClient(
        _app_raising(IntegrityError("insert", {}, Exception("duplicate key"))),
        raise_server_exceptions=False,
    )
    response = client.get("/boom")

    assert response.status_code == 500
    assert response.json()["error"] == "INTERNAL_ERROR"


def test_the_handlers_are_registered_on_the_real_app():
    """
    The tests above mount the handlers by hand, so they would still pass if
    main.py forgot to register them — which is the whole fix.
    """
    from app.main import app

    registered = set(app.exception_handlers)
    assert OSError in registered, "socket errors would fall through to the 500 catch-all"
    assert SQLAlchemyError in registered
    assert DatabaseUnavailableError in registered


def test_the_specific_handler_wins_over_the_base_class_handler():
    """
    DatabaseUnavailableError also inherits AIESOBaseError, which is registered
    and answers 400. Starlette resolves by MRO, so the specific one must win —
    otherwise an outage reads as a client error.
    """
    from app.main import app

    mro = DatabaseUnavailableError.__mro__
    first_registered = next(cls for cls in mro if cls in app.exception_handlers)
    assert first_registered is DatabaseUnavailableError


def test_the_error_body_leaks_no_connection_detail():
    """The message reaches a browser; hostnames and credentials must not."""
    client = TestClient(
        _app_raising(socket.gaierror(11001, "getaddrinfo failed")),
        raise_server_exceptions=False,
    )
    body = client.get("/boom").text.lower()

    for leaked in ("supabase", "postgres", "password", "gaierror", "traceback"):
        assert leaked not in body
