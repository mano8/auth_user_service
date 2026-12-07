"""S1D: logout ends its own session family, and never a newer one (N91, N100).

- **Session family** (``N91``): a refresh rotates the row while a logout
  carrying the previous credentials is in flight; after both, whatever their
  order at the server, no session of that family is live. Browser 2 logs in as
  the same user after browser 1; browser 1's logout with its superseded token
  leaves browser 2's session live. A pre-upgrade token without ``sid`` keeps
  the JTI match.
- **Mismatched credentials** (``N100``), in every mode: A's access token with
  B's cookie ends only A's family and leaves B's session, refresh JTI and
  cookie intact. A's token from family ``F1`` with A's own newer cookie from
  ``F2`` ends ``F1`` only. A matching pair ends the family and clears the
  cookie.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import pytest
from sqlmodel import Session, select

from auth_user_service.core.config import settings
from auth_user_service.db_models.outbox import (
    EFFECT_BLACKLIST,
    EFFECT_PUBLISH,
    RevocationOutbox,
)
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import User
from auth_user_service.services.auth import AuthController
from auth_user_service.services.client_sessions import RevocationTarget
from auth_user_service.services.logout import (
    LogoutController,
    LogoutPlan,
    PresentedCredential,
    plan_logout,
)
from auth_user_service.services.outbox import OutboxController
from tests.utils.fresh import lock_owner

_SOON = datetime.now(timezone.utc) + timedelta(minutes=15)


def _cred(
    user_id: uuid.UUID, *, family: Optional[str], jti: Optional[str] = None
) -> PresentedCredential:
    return PresentedCredential(
        user_id=user_id,
        jti=jti or str(uuid.uuid4()),
        family=family,
        expires_at=_SOON,
    )


def _login(session: Session, user: User, family: Optional[str]) -> str:
    """Write the user's session row as a login would; return its JTI."""
    _, refresh, jti = AuthController.create_auth_tokens(
        user=user, session_family=family
    )
    AuthController.create_auth_session(
        session=session,
        owner=lock_owner(session, user),
        jti=jti,
        refresh_token=refresh,
        session_family=family,
    )
    return jti


def _rotate(session: Session, user: User, family: Optional[str]) -> str:
    """A refresh within *family*: same row, new JTI."""
    return _login(session, user, family)


def _row(session: Session, user: User) -> Optional[ClientSession]:
    return session.exec(
        select(ClientSession).where(ClientSession.user_id == user.id)
    ).first()


def _blacklisted(session: Session, user: User) -> set[str]:
    return {
        row.payload["jti"]
        for row in session.exec(
            select(RevocationOutbox).where(
                RevocationOutbox.user_id == user.id,
                RevocationOutbox.effect_type == EFFECT_BLACKLIST,
            )
        )
    }


class TestPlanLogout:
    def test_matching_pair_ends_the_family_and_clears_the_cookie(self) -> None:
        uid = uuid.uuid4()
        access = _cred(uid, family="f" * 20)
        cookie = _cred(uid, family="f" * 20)
        plan = plan_logout(access, cookie)
        assert plan == LogoutPlan(end=access, also_revoke=(cookie,), clear_cookie=True)

    def test_matching_pair_with_the_same_jti_revokes_it_once(self) -> None:
        uid, jti = uuid.uuid4(), str(uuid.uuid4())
        access = _cred(uid, family="f" * 20, jti=jti)
        plan = plan_logout(access, _cred(uid, family="f" * 20, jti=jti))
        assert plan.also_revoke == ()

    def test_absent_cookie_ends_the_access_family(self) -> None:
        access = _cred(uuid.uuid4(), family="f" * 20)
        assert plan_logout(access, None) == LogoutPlan(end=access, clear_cookie=True)

    def test_another_subjects_cookie_is_left_alone(self) -> None:
        access = _cred(uuid.uuid4(), family="a" * 20)
        plan = plan_logout(access, _cred(uuid.uuid4(), family="b" * 20))
        assert plan == LogoutPlan(end=access, clear_cookie=False)

    def test_a_newer_family_of_the_same_subject_is_left_alone(self) -> None:
        uid = uuid.uuid4()
        access = _cred(uid, family="a" * 20)
        plan = plan_logout(access, _cred(uid, family="b" * 20))
        assert plan == LogoutPlan(end=access, clear_cookie=False)

    def test_an_unverified_access_token_lets_the_cookie_end_its_own_family(
        self,
    ) -> None:
        cookie = _cred(uuid.uuid4(), family="c" * 20)
        assert plan_logout(None, cookie) == LogoutPlan(end=cookie, clear_cookie=True)

    def test_nothing_proven_revokes_nothing(self) -> None:
        assert plan_logout(None, None) == LogoutPlan(end=None, clear_cookie=True)

    def test_stateless_keeps_another_subjects_cookie(self, monkeypatch) -> None:
        monkeypatch.setattr(settings, "TOKEN_MODE", "stateless")
        access = _cred(uuid.uuid4(), family=None)
        assert (
            plan_logout(access, _cred(uuid.uuid4(), family=None)).clear_cookie is False
        )

    def test_stateless_clears_the_callers_own_cookie(self, monkeypatch) -> None:
        monkeypatch.setattr(settings, "TOKEN_MODE", "stateless")
        uid = uuid.uuid4()
        access = _cred(uid, family=None)
        assert plan_logout(access, _cred(uid, family=None)).clear_cookie is True


class TestEndFamily:
    def test_a_rotation_before_the_logout_cannot_keep_the_family_alive(
        self, db_session, sample_user
    ) -> None:
        family = "fam-" + uuid.uuid4().hex
        first = _login(db_session, sample_user, family)
        rotated = _rotate(db_session, sample_user, family)

        LogoutController.logout(
            db_session,
            plan_logout(_cred(sample_user.id, family=family, jti=first), None),
        )

        assert _row(db_session, sample_user) is None
        assert {first, rotated} <= _blacklisted(db_session, sample_user)

    def test_a_logout_before_the_rotation_leaves_no_lineage(
        self, db_session, sample_user
    ) -> None:
        family = "fam-" + uuid.uuid4().hex
        first = _login(db_session, sample_user, family)

        LogoutController.logout(
            db_session,
            plan_logout(_cred(sample_user.id, family=family, jti=first), None),
        )

        db_session.refresh(sample_user)
        assert not AuthController.refresh_lineage_is_current(
            session=db_session, user=sample_user, session_jti=first
        )

    def test_a_newer_login_on_another_browser_is_untouched(
        self, db_session, sample_user
    ) -> None:
        browser_1 = "one-" + uuid.uuid4().hex
        old_jti = _login(db_session, sample_user, browser_1)
        new_jti = _login(db_session, sample_user, "two-" + uuid.uuid4().hex)

        LogoutController.logout(
            db_session,
            plan_logout(_cred(sample_user.id, family=browser_1, jti=old_jti), None),
        )

        row = _row(db_session, sample_user)
        assert row is not None and row.jwt_jti == new_jti
        blacklisted = _blacklisted(db_session, sample_user)
        assert old_jti in blacklisted
        assert new_jti not in blacklisted

    def test_another_subjects_cookie_keeps_its_session(
        self, db_session, sample_user, superuser
    ) -> None:
        family_a = "a-" + uuid.uuid4().hex
        family_b = "b-" + uuid.uuid4().hex
        jti_a = _login(db_session, sample_user, family_a)
        jti_b = _login(db_session, superuser, family_b)

        plan = plan_logout(
            _cred(sample_user.id, family=family_a, jti=jti_a),
            _cred(superuser.id, family=family_b, jti=jti_b),
        )
        LogoutController.logout(db_session, plan)

        assert plan.clear_cookie is False
        assert _row(db_session, sample_user) is None
        assert _row(db_session, superuser).jwt_jti == jti_b
        assert _blacklisted(db_session, superuser) == set()

    def test_a_pre_upgrade_token_falls_back_to_the_jti_match(
        self, db_session, sample_user
    ) -> None:
        jti = _login(db_session, sample_user, None)
        LogoutController.logout(
            db_session, plan_logout(_cred(sample_user.id, family=None, jti=jti), None)
        )
        assert _row(db_session, sample_user) is None

    def test_repeating_a_logout_is_harmless(self, db_session, sample_user) -> None:
        family = "rep-" + uuid.uuid4().hex
        jti = _login(db_session, sample_user, family)
        credential = _cred(sample_user.id, family=family, jti=jti)

        LogoutController.logout(db_session, plan_logout(credential, None))
        LogoutController.logout(db_session, plan_logout(credential, None))

        rows = db_session.exec(
            select(RevocationOutbox).where(RevocationOutbox.user_id == sample_user.id)
        ).all()
        assert sorted(r.effect_type for r in rows) == [EFFECT_BLACKLIST, EFFECT_PUBLISH]

    def test_a_deleted_owner_needs_nothing(self, db_session) -> None:
        ghost = _cred(uuid.uuid4(), family="g" * 20)
        assert LogoutController.end_family(db_session, ghost) == []

    def test_stateless_writes_nothing(
        self, db_session, sample_user, monkeypatch
    ) -> None:
        monkeypatch.setattr(settings, "TOKEN_MODE", "stateless")
        LogoutController.logout(
            db_session, LogoutPlan(end=_cred(sample_user.id, family=None))
        )
        assert _blacklisted(db_session, sample_user) == set()

    def test_nothing_to_end_writes_nothing(self, db_session) -> None:
        LogoutController.logout(db_session, LogoutPlan())


class TestSessionEndEffects:
    def test_one_blacklist_and_one_per_jti_publish_row(
        self, db_session, sample_user
    ) -> None:
        jti = str(uuid.uuid4())
        rows = OutboxController.enqueue_session_end_effects(
            db_session,
            user_id=sample_user.id,
            auth_generation=sample_user.auth_generation,
            targets=[RevocationTarget(jti=jti, expires_at=_SOON)],
        )
        db_session.commit()
        by_type = {row.effect_type: row for row in rows}
        assert set(by_type) == {EFFECT_BLACKLIST, EFFECT_PUBLISH}
        assert by_type[EFFECT_PUBLISH].payload["jti"] == jti
        assert by_type[EFFECT_BLACKLIST].payload["jti"] == jti

    def test_an_already_enqueued_jti_is_skipped(self, db_session, sample_user) -> None:
        target = RevocationTarget(jti=str(uuid.uuid4()), expires_at=_SOON)
        for expected in (2, 0):
            rows = OutboxController.enqueue_session_end_effects(
                db_session,
                user_id=sample_user.id,
                auth_generation=sample_user.auth_generation,
                targets=[target, target],
            )
            db_session.commit()
            assert len(rows) == expected


class TestRefreshGeneration:
    @pytest.mark.parametrize("mode", ["stateful", "hybrid", "stateless"])
    def test_a_stale_gen_is_refused_in_every_mode(
        self, sample_user, monkeypatch, mode: str
    ) -> None:
        monkeypatch.setattr(settings, "TOKEN_MODE", mode)
        assert AuthController.refresh_generation_is_current(
            user=sample_user, token_generation=sample_user.auth_generation
        )
        assert not AuthController.refresh_generation_is_current(
            user=sample_user, token_generation=sample_user.auth_generation - 1
        )

    @pytest.mark.parametrize(
        ("mode", "accepted"),
        [("stateful", True), ("hybrid", True), ("stateless", False)],
    )
    def test_a_token_without_gen(
        self, sample_user, monkeypatch, mode: str, accepted: bool
    ) -> None:
        """stateless refuses it (one re-login); lineage decides elsewhere."""
        monkeypatch.setattr(settings, "TOKEN_MODE", mode)
        assert (
            AuthController.refresh_generation_is_current(
                user=sample_user, token_generation=None
            )
            is accepted
        )

    def test_lineage_is_keyed_by_the_subject(
        self, db_session, sample_user, superuser
    ) -> None:
        jti = _login(db_session, sample_user, "lin-" + uuid.uuid4().hex)
        assert AuthController.refresh_lineage_is_current(
            session=db_session, user=sample_user, session_jti=jti
        )
        assert not AuthController.refresh_lineage_is_current(
            session=db_session, user=superuser, session_jti=jti
        )
