"""Real-Redis proofs for the S1B limiter changes (N26, N47).

- Every limiter path creates its keys with a positive TTL, run as the stacks'
  scoped ``auth`` ACL user.
- A fault after the first key's increment — the script aborted partway, or the
  client connection dropped right after sending it — never leaves a key
  without a TTL. A key the old ``INCR``-then-``EXPIRE`` shape already left
  without a TTL gets one on its next charge.
- 20 simultaneous wrong ``current_password`` attempts for one actor compute at
  most 5 hash verifications; the rest are refused with ``429`` first.
- ``EVAL`` is what the stacks' ACL grants; ``EVALSHA`` is denied there, which
  is why the counter script runs by ``EVAL``.
"""

from __future__ import annotations

import socket
import threading
import time
import uuid
from typing import Callable
from unittest.mock import MagicMock, patch

import pytest
from redis import Redis
from redis.exceptions import NoPermissionError, ResponseError

from auth_sdk_m8.schemas.base import AuthProviderType, Period

from auth_user_service.core.client import (
    _INCR_WITH_TTL_SCRIPT,
    ApiKeyPurgeRateLimiter,
    AuditLogRateLimiter,
    AuditPurgeRateLimiter,
    ExchangeRateLimiter,
    LoginIpRateLimiter,
    LoginRateLimiter,
    ReauthRateLimiter,
    RedisRateLimiter,
    RefreshRateLimiter,
    SuperuserProbeRateLimiter,
    incr_with_ttl,
)
from auth_user_service.services.auth import AuthController
from auth_user_service.services.password import (
    IncorrectCurrentPassword,
    PasswordController,
)
from auth_user_service.services.reauth import RedisReauthGate, ReauthRateLimited

pytestmark = pytest.mark.redis_integration

_IP = "203.0.113.5"
_ID = uuid.uuid4()


def _ttls(admin: Redis) -> dict[str, int]:
    return {key.decode(): admin.pttl(key) for key in admin.scan_iter("*")}


def _assert_every_key_expires(admin: Redis, expected: int) -> None:
    ttls = _ttls(admin)
    assert len(ttls) == expected, ttls
    assert all(ttl > 0 for ttl in ttls.values()), ttls


# ── every limiter path, on real Redis, under the stacks' ACL ─────────────────

_LIMITER_CALLS: dict[str, Callable[[Redis], object]] = {
    "login-email": lambda r: LoginRateLimiter(r).is_allowed("a@example.com"),
    "login-ip": lambda r: LoginIpRateLimiter(r).is_allowed(_IP),
    "refresh": lambda r: RefreshRateLimiter(r).is_allowed(str(_ID)),
    "exchange": lambda r: ExchangeRateLimiter(r).is_allowed(_IP),
    "superuser-probe": lambda r: SuperuserProbeRateLimiter(r).is_allowed("u1"),
    "audit-log": lambda r: AuditLogRateLimiter(r).is_allowed("u1"),
    "audit-purge": lambda r: AuditPurgeRateLimiter(r).is_allowed("u1"),
    "api-key-purge": lambda r: ApiKeyPurgeRateLimiter(r).is_allowed("u1"),
    "reauth": lambda r: ReauthRateLimiter(r).charge("u1", _IP),
    "api-key-window": lambda r: RedisRateLimiter(r).check_and_increment(
        _ID, 10, Period.MINUTE
    ),
}
_EXPECTED_KEYS = {"reauth": 2}


@pytest.mark.parametrize("name", sorted(_LIMITER_CALLS))
def test_every_limiter_key_carries_a_ttl(redis_auth, redis_admin, name):
    call = _LIMITER_CALLS[name]
    for _ in range(3):  # the first hit and the later ones
        call(redis_auth)
    _assert_every_key_expires(redis_admin, _EXPECTED_KEYS.get(name, 1))


def test_counts_advance_and_the_limit_holds(redis_auth):
    limiter = LoginRateLimiter(redis_auth, max_requests=2, window_seconds=60)
    assert [limiter.is_allowed("b@example.com") for _ in range(3)] == [
        True,
        True,
        False,
    ]


def test_ttl_is_not_extended_by_later_hits(redis_auth, redis_admin):
    """A fixed window: ``INCR`` keeps the TTL the first hit set."""
    incr_with_ttl(redis_auth, [("login:attempts:window", 60)])
    first = redis_admin.pttl("login:attempts:window")
    time.sleep(0.05)
    incr_with_ttl(redis_auth, [("login:attempts:window", 60)])
    assert redis_admin.pttl("login:attempts:window") <= first


# ── fault injection ───────────────────────────────────────────────────────────


def test_script_aborted_after_the_first_increment_leaves_a_ttl(redis_auth, redis_admin):
    """The second key's ``INCR`` fails (WRONGTYPE) after the first was written."""
    redis_admin.hset("security:reauth:ip:broken", "x", "1")
    with pytest.raises(ResponseError):
        incr_with_ttl(
            redis_auth,
            [
                ("security:reauth:actor:victim", 900),
                ("security:reauth:ip:broken", 900),
            ],
        )
    assert redis_admin.get("security:reauth:actor:victim") == b"1"
    assert redis_admin.pttl("security:reauth:actor:victim") > 0


def test_connection_dropped_right_after_sending_leaves_a_ttl(redis_auth, redis_admin):
    """The client vanishes before reading the reply; the key still expires."""
    pool_kwargs = redis_auth.connection_pool.connection_kwargs
    raw = socket.create_connection((pool_kwargs["host"], pool_kwargs["port"]))
    key = "login:attempts:dropped"

    def resp(*parts: str) -> bytes:
        out = f"*{len(parts)}\r\n".encode()
        for part in parts:
            data = part.encode()
            out += f"${len(data)}\r\n".encode() + data + b"\r\n"
        return out

    raw.sendall(
        resp("AUTH", pool_kwargs["username"], pool_kwargs["password"])
        + resp("EVAL", _INCR_WITH_TTL_SCRIPT, "1", key, "900000")
    )
    raw.close()  # drop the connection without reading either reply

    deadline = time.monotonic() + 5
    while redis_admin.exists(key) == 0 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert redis_admin.get(key) == b"1"
    assert redis_admin.pttl(key) > 0


def test_old_shape_failure_is_the_permanent_lockout_this_fixes(redis_auth, redis_admin):
    """``INCR`` without its ``EXPIRE`` (the crash window) leaves TTL ``-1``."""
    redis_auth.incr("login:attempts:legacy")  # the old first round trip only
    assert redis_admin.pttl("login:attempts:legacy") == -1

    # The next charge through the new primitive repairs it.
    (count,) = incr_with_ttl(redis_auth, [("login:attempts:legacy", 900)])
    assert count == 2
    assert redis_admin.pttl("login:attempts:legacy") > 0


# ── EVAL, not EVALSHA: what the stacks' ACL grants ────────────────────────────


def test_stack_acl_grants_eval_but_not_evalsha(redis_auth):
    redis_auth.eval("return 1", 0)
    with pytest.raises(NoPermissionError):
        redis_auth.evalsha("e0e1f9fabfc9d4800c877a703b823ac0578ff8db", 0)
    with pytest.raises(NoPermissionError):
        redis_auth.script_load("return 1")


# ── re-authentication concurrency (N26) ───────────────────────────────────────


def test_twenty_simultaneous_wrong_attempts_hash_at_most_five_times(redis_auth):
    attempts = 20
    barrier = threading.Barrier(attempts, timeout=30)
    hashes = 0
    hash_lock = threading.Lock()
    outcomes: list[str] = []
    outcome_lock = threading.Lock()
    user_id = uuid.uuid4()

    def slow_wrong_hash(plain: str, stored: str | None) -> bool:
        nonlocal hashes
        with hash_lock:
            hashes += 1
        time.sleep(0.05)  # a hash takes time: maximise the overlap
        return False

    def attempt() -> None:
        db_user = MagicMock()
        db_user.provider = AuthProviderType.PASSWORD
        db_user.hashed_password = "stored-hash"
        db_user.id = user_id
        barrier.wait()
        try:
            PasswordController.change_own_password(
                MagicMock(),
                db_user,
                current_password="wrong-password!",
                new_password="Rotated!Passw0rd",
                reauth=RedisReauthGate(redis_auth, user_id=user_id, ip=_IP),
            )
            result = "changed"
        except ReauthRateLimited:
            result = "429"
        except IncorrectCurrentPassword:
            result = "400"
        with outcome_lock:
            outcomes.append(result)

    with patch.object(
        AuthController, "verify_password_constant_work", side_effect=slow_wrong_hash
    ):
        threads = [threading.Thread(target=attempt) for _ in range(attempts)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            assert not thread.is_alive()

    assert len(outcomes) == attempts
    assert hashes <= ReauthRateLimiter.ACTOR_MAX_REQUESTS
    assert outcomes.count("400") == hashes
    assert outcomes.count("429") == attempts - hashes
    assert "changed" not in outcomes


def test_shared_ip_isolation_on_real_redis(redis_auth):
    limiter = ReauthRateLimiter(redis_auth)
    assert [limiter.charge("actor-a", _IP) for _ in range(6)] == [True] * 5 + [False]
    assert limiter.charge("actor-b", _IP) is True  # IP count 7 of 20
    for i in range(13):  # IP count reaches 20
        limiter.charge(f"actor-{i}", _IP)
    assert limiter.charge("actor-fresh", _IP) is False  # 21st on the IP
    assert limiter.charge("actor-fresh", "198.51.100.9") is True


def test_success_resets_only_the_actor_window(redis_auth, redis_admin):
    limiter = ReauthRateLimiter(redis_auth)
    for _ in range(4):
        limiter.charge("actor-a", _IP)
    limiter.reset_actor("actor-a")
    assert redis_admin.exists("security:reauth:actor:actor-a") == 0
    assert redis_admin.get(f"security:reauth:ip:{_IP}") == b"4"
