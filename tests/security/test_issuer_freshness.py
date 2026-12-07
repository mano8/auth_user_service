"""S1D: revocation holds at the issuer in every ``TOKEN_MODE`` (N69, N70).

Proofs, on real tokens and real session rows:

- ``stateful``: two sequential logins A then B — A is refused at the issuer as
  soon as B logs in (as v2 consumers already do), and both are refused after
  a password change; a database outage is a ``503``, never an acceptance, and
  a Redis outage does not weaken the decision;
- ``hybrid``: after a password change, A is refused on a sensitive route
  (``CurrentUserFresh``) and still accepted on a non-sensitive one until it
  expires (contract decision 5);
- ``stateless``: a sensitive route compares the token's ``gen`` with the
  owner's current generation; a stale or absent ``gen`` is refused.
"""

from __future__ import annotations

import uuid
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException
from sqlalchemy.exc import OperationalError
from sqlmodel import Session

from auth_user_service.core.config import settings
from auth_user_service.core.deps import (
    FreshUser,
    get_current_user,
    get_current_user_fresh,
)
from auth_user_service.core.session_claims import new_session_family
from auth_user_service.db_models.users import User
from auth_user_service.services.auth import AuthController
from auth_user_service.services.freshness import (
    StaleCredential,
    TokenEvidence,
    principal_is_fresh,
    require_fresh,
)
from auth_user_service.services.password import PasswordController
from tests.conftest import TEST_PASSWORD
from tests.security._reauth import RecordingGate
from tests.utils.fresh import lock_owner

_NEW_PASSWORD = "Rotated!Passw0rd1"


def _login(session: Session, user: User) -> str:
    """Log *user* in the way the login route does; return the access token."""
    family = None if settings.is_stateless else new_session_family()
    access, refresh, jti = AuthController.create_auth_tokens(
        user=user, session_family=family
    )
    if not settings.is_stateless:
        AuthController.create_auth_session(
            session=session,
            owner=lock_owner(session, user),
            jti=jti,
            refresh_token=refresh,
            session_family=family,
        )
    return access


def _change_password(session: Session, user: User) -> None:
    PasswordController.change_own_password(
        session,
        user,
        current_password=TEST_PASSWORD,
        new_password=_NEW_PASSWORD,
        reauth=RecordingGate(),
    )


@pytest.fixture
def redis_says_not_revoked():
    """The Redis blacklist accelerator is up and has no entry."""
    with (
        patch("auth_user_service.core.deps.get_redis_client", return_value=MagicMock()),
        patch("auth_user_service.core.deps.RedisSessionManager") as manager,
    ):
        manager.return_value.is_blacklisted.return_value = False
        yield


def _status(call) -> int:  # type: ignore[no-untyped-def]
    with pytest.raises(HTTPException) as exc:
        call()
    return exc.value.status_code


def _fresh(session: Session, token: str) -> FreshUser:
    return get_current_user_fresh(
        token=token,
        session=session,
        current_user=get_current_user(token=token, session=session),
    )


# ── stateful ──────────────────────────────────────────────────────────────────


@pytest.mark.usefixtures("redis_says_not_revoked")
class TestStateful:
    def test_a_newer_login_supersedes_the_earlier_one_at_the_issuer(
        self, db_session, sample_user
    ) -> None:
        token_a = _login(db_session, sample_user)
        assert get_current_user(token=token_a, session=db_session).id == sample_user.id

        token_b = _login(db_session, sample_user)

        assert get_current_user(token=token_b, session=db_session).id == sample_user.id
        assert (
            _status(lambda: get_current_user(token=token_a, session=db_session)) == 401
        )

    def test_both_logins_are_refused_after_a_password_change(
        self, db_session, sample_user
    ) -> None:
        token_a = _login(db_session, sample_user)
        token_b = _login(db_session, sample_user)

        _change_password(db_session, sample_user)

        for token in (token_a, token_b):
            assert (
                _status(lambda t=token: get_current_user(token=t, session=db_session))
                == 401
            )

    def test_deactivation_refuses_the_live_session(
        self, db_session, sample_user
    ) -> None:
        token = _login(db_session, sample_user)
        sample_user.is_active = False
        db_session.add(sample_user)
        db_session.commit()

        assert _status(lambda: get_current_user(token=token, session=db_session)) == 401

    def test_a_sensitive_route_reuses_the_stateful_decision(
        self, db_session, sample_user
    ) -> None:
        token = _login(db_session, sample_user)
        fresh = _fresh(db_session, token)
        assert fresh.evidence().generation == sample_user.auth_generation
        assert fresh.evidence().family is not None

    def test_database_down_is_503_never_accepted(self, db_session, sample_user) -> None:
        token = _login(db_session, sample_user)
        broken = MagicMock()
        broken.get.side_effect = OperationalError("SELECT 1", {}, Exception("down"))

        assert _status(lambda: get_current_user(token=token, session=broken)) == 503

    def test_redis_down_does_not_weaken_the_decision(
        self, db_session, sample_user
    ) -> None:
        token_a = _login(db_session, sample_user)
        _login(db_session, sample_user)

        with (
            patch("auth_user_service.core.deps.get_redis_client", return_value=None),
            patch.object(
                type(settings),
                "effective_failure_mode",
                lambda self, control: "fail_open",
            ),
        ):
            assert (
                _status(lambda: get_current_user(token=token_a, session=db_session))
                == 401
            )

    def test_a_malformed_subject_is_a_revoked_session(self) -> None:
        payload = MagicMock(sub="not-a-uuid", jti="j" * 16, is_active=True)
        with (
            patch(
                "auth_user_service.core.deps._access_validator.validate_access_token",
                return_value=payload,
            ),
            patch("auth_user_service.core.deps._check_jti_revocation"),
        ):
            assert (
                _status(lambda: get_current_user(token="t", session=MagicMock())) == 401
            )


# ── hybrid ────────────────────────────────────────────────────────────────────


class TestHybrid:
    @pytest.fixture(autouse=True)
    def _hybrid(self, monkeypatch) -> None:
        monkeypatch.setattr(settings, "TOKEN_MODE", "hybrid")

    def test_sensitive_route_refuses_what_a_plain_route_still_accepts(
        self, db_session, sample_user
    ) -> None:
        token = _login(db_session, sample_user)
        assert _fresh(db_session, token).id == sample_user.id

        _change_password(db_session, sample_user)

        # The documented residual: a non-sensitive route accepts it until expiry.
        assert get_current_user(token=token, session=db_session).id == sample_user.id
        # Every sensitive route refuses it at once.
        assert _status(lambda: _fresh(db_session, token)) == 401

    def test_sensitive_route_answers_503_when_the_database_is_down(
        self, db_session, sample_user
    ) -> None:
        token = _login(db_session, sample_user)
        broken = MagicMock()
        broken.get.side_effect = OperationalError("SELECT 1", {}, Exception("down"))
        current = get_current_user(token=token, session=broken)

        assert (
            _status(
                lambda: get_current_user_fresh(
                    token=token, session=broken, current_user=current
                )
            )
            == 503
        )


# ── stateless ─────────────────────────────────────────────────────────────────


class TestStateless:
    @pytest.fixture(autouse=True)
    def _stateless(self, monkeypatch) -> None:
        monkeypatch.setattr(settings, "TOKEN_MODE", "stateless")

    def test_current_generation_is_accepted(self, db_session, sample_user) -> None:
        token = _login(db_session, sample_user)
        fresh = _fresh(db_session, token)
        assert fresh.token_family is None
        assert fresh.token_generation == sample_user.auth_generation

    def test_stale_generation_is_refused(self, db_session, sample_user) -> None:
        token = _login(db_session, sample_user)
        _change_password(db_session, sample_user)
        assert _status(lambda: _fresh(db_session, token)) == 401

    def test_inactive_owner_is_refused(self, db_session, sample_user) -> None:
        token = _login(db_session, sample_user)
        sample_user.is_active = False
        db_session.add(sample_user)
        db_session.commit()
        evidence = TokenEvidence(
            user_id=sample_user.id,
            jti=str(uuid.uuid4()),
            generation=sample_user.auth_generation,
        )
        assert principal_is_fresh(db_session, evidence) is False
        assert token  # issued while active

    def test_a_token_without_gen_is_refused(self, db_session, sample_user) -> None:
        """A pre-upgrade token: one re-login after the upgrade."""
        evidence = TokenEvidence(user_id=sample_user.id, jti=str(uuid.uuid4()))
        with pytest.raises(StaleCredential):
            require_fresh(db_session, evidence)

    def test_a_deleted_owner_is_refused(self, db_session) -> None:
        evidence = TokenEvidence(user_id=uuid.uuid4(), jti="j" * 16, generation=1)
        assert principal_is_fresh(db_session, evidence) is False

    def test_a_token_whose_jti_cannot_be_read_is_refused(self, sample_user) -> None:
        current = MagicMock()
        current.id = sample_user.id
        assert (
            _status(
                lambda: get_current_user_fresh(
                    token="not.a-token", session=MagicMock(), current_user=current
                )
            )
            == 401
        )


def test_require_fresh_passes_a_current_session(db_session, sample_user) -> None:
    token = _login(db_session, sample_user)
    fresh = get_current_user_fresh(
        token=token,
        session=db_session,
        current_user=MagicMock(
            id=sample_user.id,
            model_dump=lambda: {"id": sample_user.id, "email": sample_user.email},
        ),
    )
    require_fresh(db_session, fresh.evidence())


def test_a_refusal_is_counted(db_session, sample_user) -> None:
    metrics = MagicMock()
    with (
        patch("auth_user_service.core.deps._get_metrics", return_value=metrics),
        pytest.raises(HTTPException),
    ):
        get_current_user_fresh(
            token="not.a-token",
            session=db_session,
            current_user=MagicMock(id=sample_user.id),
        )
    metrics.token_validation_failures_total.labels.assert_called_with(reason="invalid")


def test_stateless_refuses_a_claim_inconsistent_owner(monkeypatch) -> None:
    monkeypatch.setattr(settings, "TOKEN_MODE", "stateless")
    owner = MagicMock(is_active=True, role="user", is_superuser=True, auth_generation=1)
    owner.id = uuid.uuid4()
    evidence = TokenEvidence(user_id=owner.id, jti="j" * 16, generation=1)
    assert principal_is_fresh(MagicMock(), evidence, owner=owner) is False
