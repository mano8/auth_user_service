"""Real-Redis integration fixtures (``redis_integration``, S1B).

The limiter proofs that need real Redis semantics — every created key carries a
TTL, a fault partway through the counter script never leaves a key without one,
and concurrent re-authentication attempts are pre-charged atomically — run
against an ephemeral ``redis`` container pinned to the compose examples' image.
The client authenticates as the scoped ``auth`` user with **exactly** the ACL
line the maintained stacks bootstrap (``hardened_m8``), so a command the ACL
denies fails here as it would in a deployment.

Run::

    pytest -m redis_integration tests/integration/redis --no-cov

``FA_AUTH_IT_REDIS_URL`` (an admin URL, e.g. ``redis://localhost:6379/0``)
consumes an already-running instance instead of starting a container. The
layer is excluded from the default run by ``pytest.ini``, like Layer B.
"""

from __future__ import annotations

import os
import re
import shlex
import time
import uuid
from typing import Iterator

import pytest
from redis import Redis

from tests.integration.database._engines import (
    _docker,
    _free_port,
    docker_is_available,
)
from tests.security._compose import REPO_ROOT, load_compose

#: The compose examples' Redis image (``image: redis:…`` in every stack).
REDIS_IMAGE = "redis:8.8.0-alpine"
#: The stack whose ACL bootstrap the tests replay.
ACL_STACK = REPO_ROOT / "examples" / "docker_compose" / "hardened_m8"
AUTH_USER = "auth"
_AUTH_PASSWORD = f"it-{uuid.uuid4().hex}"  # generated per run, never a fixture


def pytest_collection_modifyitems(config: pytest.Config, items: list) -> None:
    """Mark everything in this package as ``redis_integration``."""
    for item in items:
        if "integration/redis" in str(item.fspath).replace(os.sep, "/"):
            item.add_marker(pytest.mark.redis_integration)


def stack_acl_rules() -> list[str]:
    """The ``ACL SETUSER auth`` rules of the maintained stack, password replaced."""
    compose = load_compose(ACL_STACK / "docker-compose.yml")
    script = "\n".join(
        str(part) for part in compose["services"]["redis_cache"]["command"]
    )
    lines = [
        line
        for line in script.splitlines()
        if re.search(rf"\bACL SETUSER {AUTH_USER}\b", line)
    ]
    assert len(lines) == 1, lines
    tokens = shlex.split(lines[0].replace('\\>"${REDIS_PASSWORD}"', "PASSWORD_SLOT"))
    start = tokens.index(AUTH_USER) + 1
    rules = [
        f">{_AUTH_PASSWORD}" if token == "PASSWORD_SLOT" else token
        for token in tokens[start:]
    ]
    assert f">{_AUTH_PASSWORD}" in rules, "the stack's password rule was not found"
    return rules


def _wait_for(client: Redis, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            if client.ping():
                return
        except Exception:  # noqa: BLE001 — any error means "not yet"
            if time.monotonic() > deadline:
                raise
        time.sleep(0.2)


@pytest.fixture(scope="session")
def redis_admin_url() -> Iterator[str]:
    """An admin URL to a disposable Redis (or the external one)."""
    external = os.environ.get("FA_AUTH_IT_REDIS_URL")
    if external:
        yield external
        return
    if not docker_is_available():
        pytest.skip("Docker is not available for the redis_integration layer")
    port = _free_port()
    name = f"fa-auth-it-redis-{uuid.uuid4().hex[:8]}"
    _docker(
        "run",
        "--detach",
        "--rm",
        "--name",
        name,
        "--publish",
        f"127.0.0.1:{port}:6379",
        REDIS_IMAGE,
    )
    try:
        url = f"redis://127.0.0.1:{port}/0"
        _wait_for(Redis.from_url(url))
        yield url
    finally:
        _docker("rm", "--force", name, check=False, timeout=60)


@pytest.fixture(scope="session")
def redis_admin(redis_admin_url: str) -> Redis:
    """The unrestricted client: provisions the ACL user and inspects keys."""
    client = Redis.from_url(redis_admin_url)
    client.execute_command("ACL", "SETUSER", AUTH_USER, "reset", *stack_acl_rules())
    return client


@pytest.fixture
def redis_auth(redis_admin: Redis, redis_admin_url: str) -> Iterator[Redis]:
    """A client authenticated as the stack's scoped ``auth`` user, on a clean DB."""
    redis_admin.flushdb()
    client = Redis.from_url(
        redis_admin_url, username=AUTH_USER, password=_AUTH_PASSWORD
    )
    _wait_for(client)
    yield client
    client.close()
    redis_admin.flushdb()
