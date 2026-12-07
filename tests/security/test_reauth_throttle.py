"""S1B item 3 — re-authentication is throttled before any hash (N26).

``PATCH /profile/update/me/`` (email change) and ``PATCH /profile/me/password/``
pre-charge one attempt per actor (5 / 15 min) and per client IP (20 / 15 min)
**before** the constant-work ``current_password`` check. Over either limit the
route answers ``429`` and no hash is computed (a spy on the hasher counts the
calls). A verified password resets only the per-actor window; the per-IP window
is never reset. Redis down follows ``effective_failure_mode("rate_limit")``.

These unit tests drive the real routes against a database session and an
in-memory counter that follows the Lua script's semantics. The real-Redis
proofs (TTLs, fault injection, 20 concurrent attempts) are in
``tests/integration/redis``.
"""

import logging
import uuid
from contextlib import contextmanager
from typing import Iterator, Optional
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from auth_sdk_m8.schemas.base import AuthProviderType, RoleType

from auth_user_service.core.client import _INCR_WITH_TTL_SCRIPT, ReauthRateLimiter
from auth_user_service.core.security import SecurityHelper
from auth_user_service.db_models.users import UpdatePassword, User, UserUpdateMe
from auth_user_service.routes.profile import update_password_me, update_user_me
from auth_user_service.services import reauth as reauth_module
from auth_user_service.services.auth import AuthController
from auth_user_service.services.password import PasswordController
from auth_user_service.services.profile import ProfileController
from auth_user_service.services.reauth import (
    REAUTH_RATE_LIMITED_DETAIL,
    RedisReauthGate,
    ReauthRateLimited,
    ReauthUnavailable,
)
from tests.conftest import TEST_PASSWORD
from tests.security._reauth import RecordingGate
from tests.utils.fresh import fresh_user

pytestmark = pytest.mark.security

IP_X = "203.0.113.5"
IP_Y = "198.51.100.9"
_NEW_PASSWORD = "Rotated!Passw0rd"


class FakeCounterRedis:
    """In-memory stand-in for the ``incr_with_ttl`` script and ``DELETE``."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.ttls_ms: dict[str, int] = {}

    def eval(self, script: str, numkeys: int, *args: str) -> list[int]:
        assert script == _INCR_WITH_TTL_SCRIPT
        keys, ttls = args[:numkeys], args[numkeys:]
        result = []
        for key, ttl in zip(keys, ttls):
            if key not in self.counts:
                self.counts[key] = 0
                self.ttls_ms[key] = int(ttl)
            self.counts[key] += 1
            result.append(self.counts[key])
        return result

    def delete(self, key: str) -> None:
        self.counts.pop(key, None)
        self.ttls_ms.pop(key, None)

    def actor(self, user: User) -> Optional[int]:
        return self.counts.get(f"{ReauthRateLimiter.ACTOR_PREFIX}{user.id}")

    def ip(self, ip: str) -> Optional[int]:
        return self.counts.get(f"{ReauthRateLimiter.IP_PREFIX}{ip}")


@contextmanager
def hasher_spy() -> Iterator[MagicMock]:
    """Count every constant-work password verification (the "hasher")."""
    original = AuthController.verify_password_constant_work
    with patch.object(
        AuthController, "verify_password_constant_work", side_effect=original
    ) as spy:
        yield spy


def _failure_mode(mode: str):
    """Pin ``effective_failure_mode`` for the gate's settings."""
    settings = MagicMock()
    settings.effective_failure_mode.return_value = mode
    return patch.object(reauth_module, "settings", settings)


def _request(ip: str) -> MagicMock:
    request = MagicMock()
    request.client.host = ip
    return request


def _make_user(db_session) -> User:
    user = User(
        id=uuid.uuid4(),
        email=f"reauth_{uuid.uuid4().hex[:8]}@example.com",
        full_name="Reauth",
        hashed_password=SecurityHelper.get_password_hash(TEST_PASSWORD),
        provider=AuthProviderType.PASSWORD,
        is_active=True,
        email_verified=True,
        is_superuser=False,
        role=RoleType.USER,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _change_password(db_session, user, redis, ip, current: str) -> int:
    try:
        update_password_me(
            request=_request(ip),
            session=db_session,
            redis=redis,
            body=UpdatePassword(current_password=current, new_password=_NEW_PASSWORD),
            current_user=fresh_user(db_session, user),
        )
    except HTTPException as exc:
        db_session.rollback()
        return exc.status_code
    return 200


def _change_email(db_session, user, redis, ip, current: str) -> int:
    try:
        update_user_me(
            request=_request(ip),
            session=db_session,
            redis=redis,
            current_user=fresh_user(db_session, user),
            user_in=UserUpdateMe(
                email=f"new_{uuid.uuid4().hex[:8]}@example.com",
                current_password=current,
            ),
        )
    except HTTPException as exc:
        db_session.rollback()
        return exc.status_code
    return 200


ROUTES = {"password": _change_password, "email": _change_email}


@pytest.fixture(params=sorted(ROUTES))
def attempt(request):
    return ROUTES[request.param]


# ── the throttle, per route ───────────────────────────────────────────────────


def test_repeated_wrong_password_hits_429_before_another_hash(
    db_session, sample_user, attempt
) -> None:
    redis = FakeCounterRedis()
    with hasher_spy() as spy:
        statuses = [
            attempt(db_session, sample_user, redis, IP_X, "wrong-password!")
            for _ in range(5)
        ]
        assert statuses == [400] * 5
        assert spy.call_count == 5

        assert attempt(db_session, sample_user, redis, IP_X, "wrong-password!") == 429
        assert attempt(db_session, sample_user, redis, IP_X, TEST_PASSWORD) == 429
        assert spy.call_count == 5  # no hash once over the limit


def test_correct_password_within_the_limit_works_and_resets_the_actor(
    db_session, sample_user, attempt
) -> None:
    redis = FakeCounterRedis()
    for _ in range(4):
        assert attempt(db_session, sample_user, redis, IP_X, "wrong-password!") == 400

    assert attempt(db_session, sample_user, redis, IP_X, TEST_PASSWORD) == 200

    assert redis.actor(sample_user) is None  # the per-actor window was reset
    assert redis.ip(IP_X) == 5  # the per-IP window never is


def test_shared_ip_one_actor_exhausted_another_still_reauthenticates(
    db_session, attempt
) -> None:
    """Actor A's five wrong attempts from IP X never lock actor B on X."""
    redis = FakeCounterRedis()
    actor_a, actor_b = _make_user(db_session), _make_user(db_session)
    for _ in range(5):
        attempt(db_session, actor_a, redis, IP_X, "wrong-password!")
    assert attempt(db_session, actor_a, redis, IP_X, TEST_PASSWORD) == 429

    assert attempt(db_session, actor_b, redis, IP_X, TEST_PASSWORD) == 200


def test_actor_limit_follows_the_actor_across_ips(db_session, sample_user, attempt):
    redis = FakeCounterRedis()
    for _ in range(5):
        attempt(db_session, sample_user, redis, IP_X, "wrong-password!")
    with hasher_spy() as spy:
        assert attempt(db_session, sample_user, redis, IP_Y, TEST_PASSWORD) == 429
    spy.assert_not_called()


def test_ip_limit_trips_only_at_twenty_attempts_across_actors(
    db_session, attempt
) -> None:
    redis = FakeCounterRedis()
    for _ in range(5):  # 5 actors × 4 wrong attempts = 20 on IP X
        actor = _make_user(db_session)
        for _ in range(4):
            assert attempt(db_session, actor, redis, IP_X, "wrong-password!") == 400
    assert redis.ip(IP_X) == 20

    fresh = _make_user(db_session)
    with hasher_spy() as spy:
        assert attempt(db_session, fresh, redis, IP_X, TEST_PASSWORD) == 429
        spy.assert_not_called()
        # The same actor from another address is unaffected.
        assert attempt(db_session, fresh, redis, IP_Y, TEST_PASSWORD) == 200


def test_429_carries_the_documented_detail_and_log_line(
    db_session, sample_user, caplog
) -> None:
    redis = FakeCounterRedis()
    for _ in range(5):
        _change_password(db_session, sample_user, redis, IP_X, "wrong-password!")
    with (
        caplog.at_level(logging.WARNING, logger=reauth_module.logger.name),
        pytest.raises(HTTPException) as exc,
    ):
        update_password_me(
            request=_request(IP_X),
            session=db_session,
            redis=redis,
            body=UpdatePassword(
                current_password=TEST_PASSWORD, new_password=_NEW_PASSWORD
            ),
            current_user=fresh_user(db_session, sample_user),
        )
    assert exc.value.status_code == 429
    assert exc.value.detail == REAUTH_RATE_LIMITED_DETAIL
    assert f"event=reauth.rate_limited user_id={sample_user.id} ip={IP_X}" in (
        caplog.text
    )
    assert TEST_PASSWORD not in caplog.text


def test_every_window_is_charged_with_its_ttl(db_session, sample_user, attempt):
    redis = FakeCounterRedis()
    attempt(db_session, sample_user, redis, IP_X, "wrong-password!")
    assert set(redis.ttls_ms.values()) == {900_000}
    assert len(redis.ttls_ms) == 2


# ── what is not charged ───────────────────────────────────────────────────────


def test_google_email_change_is_refused_without_charging(db_session, google_user):
    redis = FakeCounterRedis()
    assert _change_email(db_session, google_user, redis, IP_X, TEST_PASSWORD) == 403
    assert redis.counts == {}


def test_google_password_change_is_refused_without_charging(db_session, google_user):
    redis = FakeCounterRedis()
    assert _change_password(db_session, google_user, redis, IP_X, TEST_PASSWORD) == 403
    assert redis.counts == {}


def test_email_change_without_current_password_is_not_an_attempt(
    db_session, sample_user
):
    redis = FakeCounterRedis()
    with pytest.raises(HTTPException) as exc:
        update_user_me(
            request=_request(IP_X),
            session=db_session,
            redis=redis,
            current_user=fresh_user(db_session, sample_user),
            user_in=UserUpdateMe(email="nopass@example.com"),
        )
    assert exc.value.status_code == 400
    assert redis.counts == {}


def test_profile_update_without_email_change_is_not_throttled(db_session, sample_user):
    redis = FakeCounterRedis()
    update_user_me(
        request=_request(IP_X),
        session=db_session,
        redis=redis,
        current_user=fresh_user(db_session, sample_user),
        user_in=UserUpdateMe(full_name="Only A Name"),
    )
    assert redis.counts == {}


# ── ordering inside the services ──────────────────────────────────────────────


@pytest.mark.parametrize("correct", [True, False])
def test_password_service_charges_before_the_hash(db_session, sample_user, correct):
    gate = RecordingGate()
    order = gate.calls
    original = AuthController.verify_password_constant_work

    def spy(*args):
        order.append("hash")
        return original(*args)

    with patch.object(AuthController, "verify_password_constant_work", spy):
        try:
            PasswordController.change_own_password(
                db_session,
                sample_user,
                current_password=TEST_PASSWORD if correct else "wrong-password!",
                new_password=_NEW_PASSWORD,
                reauth=gate,
            )
        except Exception:  # noqa: BLE001 — the wrong-password case
            db_session.rollback()
    expected = ["charge", "hash", "succeeded"] if correct else ["charge", "hash"]
    assert order == expected


@pytest.mark.parametrize("correct", [True, False])
def test_email_service_charges_before_the_hash(db_session, sample_user, correct):
    gate = RecordingGate()
    order = gate.calls
    original = AuthController.verify_password_constant_work

    def spy(*args):
        order.append("hash")
        return original(*args)

    with patch.object(AuthController, "verify_password_constant_work", spy):
        try:
            ProfileController.update_me(
                db_session,
                sample_user,
                UserUpdateMe(
                    email=f"order_{uuid.uuid4().hex[:8]}@example.com",
                    current_password=TEST_PASSWORD if correct else "wrong-password!",
                ),
                reauth=gate,
            )
        except Exception:  # noqa: BLE001 — the wrong-password case
            db_session.rollback()
    expected = ["charge", "hash", "succeeded"] if correct else ["charge", "hash"]
    assert order == expected


def test_refused_charge_computes_no_hash(db_session, sample_user):
    gate = RecordingGate(refuse_with=ReauthRateLimited("reauth_rate_limited"))
    with hasher_spy() as spy, pytest.raises(ReauthRateLimited):
        PasswordController.change_own_password(
            db_session,
            sample_user,
            current_password=TEST_PASSWORD,
            new_password=_NEW_PASSWORD,
            reauth=gate,
        )
    spy.assert_not_called()


# ── Redis unavailable ─────────────────────────────────────────────────────────


def test_redis_down_fail_closed_answers_503_without_a_hash(db_session, sample_user):
    metrics = MagicMock()
    with (
        _failure_mode("fail_closed"),
        patch.object(reauth_module, "_get_metrics", return_value=metrics),
        hasher_spy() as spy,
    ):
        status = _change_password(db_session, sample_user, None, IP_X, TEST_PASSWORD)
    assert status == 503
    spy.assert_not_called()
    metrics.degraded_decision_total.labels.assert_called_once_with(
        control="rate_limit", mode="fail_closed", reason="redis_unavailable"
    )


def test_redis_down_fail_open_lets_the_check_run(db_session, sample_user):
    with (
        _failure_mode("fail_open"),
        patch.object(reauth_module, "_get_metrics", return_value=None),
    ):
        status = _change_password(db_session, sample_user, None, IP_X, TEST_PASSWORD)
    assert status == 200


def test_email_route_maps_fail_closed_to_503(db_session, sample_user):
    with _failure_mode("fail_closed"):
        status = _change_email(db_session, sample_user, None, IP_X, TEST_PASSWORD)
    assert status == 503


def test_gate_without_redis_has_nothing_to_reset():
    RedisReauthGate(None, user_id="u1", ip=IP_X).succeeded()


def test_gate_raises_unavailable_type():
    with (
        _failure_mode("fail_closed"),
        patch.object(reauth_module, "_get_metrics", return_value=None),
        pytest.raises(ReauthUnavailable),
    ):
        RedisReauthGate(None, user_id="u1", ip=IP_X).charge()
