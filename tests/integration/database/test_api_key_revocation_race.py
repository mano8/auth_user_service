"""S1E on real dialects: key creation is ordered with credential events (N78).

``CurrentUserFresh`` is check-then-act. A creation that passed it could commit
**after** a password change revoked the keys, and the change would never have
seen the uncommitted row. Both take the owner's row lock, so only two orders
exist, and each is proved here against the real routes. The request has already
read before it locks, as its dependency does, which fixes the MySQL/MariaDB
``REPEATABLE READ`` snapshot; both sides start their transaction at the lock so
that read cannot hide the other's commit:

* the event commits while the creation is held between its dependency and its
  lock: the creation resumes, is refused, and writes no key;
* the creation holds the lock, held just before its commit: the event waits,
  commits afterwards, and revokes the new key.

The events are the self password change, the admin email change, and the
``reported`` Google-link remediation. Also proved: concurrent password changes
lose no generation bump, concurrent creations respect the per-user cap, and the
fleet-wide keyset enumeration (``N79``) orders and resumes correctly on each
engine's UUID representation.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from unittest.mock import MagicMock, patch

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlmodel import Session, col, select

from auth_sdk_m8.schemas.base import RoleType

from auth_user_service.core.config import settings
from auth_user_service.core.deps import FreshUser
from auth_user_service.core.security import SecurityHelper
from auth_user_service.db_models.api_keys import ApiKey, ApiKeyCreate
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import UpdatePassword, User, UserUpdate
from auth_user_service.routes.api_keys import create_api_key
from auth_user_service.routes.profile import update_password_me
from auth_user_service.routes.users import update_current_user
from auth_user_service.services.freshness import TokenEvidence, require_fresh
from auth_user_service.services.google_link_remediation import (
    GoogleLinkRemediationController,
    RemediationScope,
)
from tests.integration.database._factories import (
    login_actor,
    make_api_key,
    make_superuser,
    make_user,
)
from tests.integration.database._races import is_serialization_failure
from tests.security._reauth import RecordingGate

pytestmark = pytest.mark.database_integration

_JOIN_TIMEOUT = 90.0
#: How long an event must stay blocked behind a creation that holds the lock.
_BLOCKED_FOR = 1.5
_REPEATS = 4
_PASSWORD = "Layer!B-Passw0rd1"
_NEW_PASSWORD = "Rotated!Passw0rd2"


@dataclass(frozen=True)
class Scene:
    engine: sa.Engine
    owner_id: uuid.UUID
    owner: TokenEvidence
    admin_id: uuid.UUID
    admin: TokenEvidence


def _principal(engine: sa.Engine, evidence: TokenEvidence) -> FreshUser:
    """The ``CurrentUserFresh`` value the dependency would hand the route."""
    with Session(engine) as session:
        user = session.get(User, evidence.user_id)
        assert user is not None
        return FreshUser(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            is_active=user.is_active,
            email_verified=user.email_verified,
            is_superuser=user.is_superuser,
            role=user.role,
            token_jti=evidence.jti,
            token_generation=evidence.generation,
            token_family=evidence.family,
        )


def _set_scene(engine: sa.Engine) -> Scene:
    with Session(engine) as setup:
        owner = make_user(setup, role=RoleType.WRITER)
        owner.hashed_password = SecurityHelper.get_password_hash(_PASSWORD)
        setup.add(owner)
        setup.commit()
        setup.refresh(owner)
        evidence = login_actor(setup, owner)
        # The evidence the ``reported`` remediation selects the account by.
        row = setup.exec(
            select(ClientSession).where(col(ClientSession.user_id) == owner.id)
        ).one()
        row.external_access_token = "enc-access"
        setup.add(row)
        setup.commit()
        admin = make_superuser(setup)
        return Scene(
            engine=engine,
            owner_id=owner.id,
            owner=evidence,
            admin_id=admin.id,
            admin=login_actor(setup, admin),
        )


# ── the credential events, as their routes run them ───────────────────────────


def _self_password_change(scene: Scene, engine: sa.Engine) -> None:
    principal = _principal(engine, scene.owner)
    with Session(engine) as session:
        require_fresh(session, scene.owner)  # the dependency's read
        with patch(
            "auth_user_service.routes.profile._reauth_gate",
            return_value=RecordingGate(),
        ):
            update_password_me(
                request=MagicMock(),
                session=session,
                redis=MagicMock(),
                body=UpdatePassword(
                    current_password=_PASSWORD, new_password=_NEW_PASSWORD
                ),
                current_user=principal,
            )


def _admin_email_change(scene: Scene, engine: sa.Engine) -> None:
    principal = _principal(engine, scene.admin)
    with Session(engine) as session:
        require_fresh(session, scene.admin)
        update_current_user(
            session=session,
            current_user=principal,
            user_id=scene.owner_id,
            user_in=UserUpdate(email=f"moved_{uuid.uuid4().hex[:12]}@example.com"),
        )


def _remediation(scene: Scene, engine: sa.Engine) -> None:
    with Session(engine) as session:
        result = GoogleLinkRemediationController.run(session, RemediationScope.REPORTED)
        assert result.user_ids == (scene.owner_id,)


_EVENTS: dict[str, Callable[[Scene, sa.Engine], None]] = {
    "self-password-change": _self_password_change,
    "admin-email-change": _admin_email_change,
    "remediation": _remediation,
}


def _create(session: Session, principal: FreshUser) -> None:
    create_api_key(
        session=session, current_user=principal, body=ApiKeyCreate(name="raced")
    )


def _keys(engine: sa.Engine, owner_id: uuid.UUID) -> list[ApiKey]:
    with Session(engine) as check:
        return list(
            check.exec(select(ApiKey).where(col(ApiKey.user_id) == owner_id)).all()
        )


def _generation(engine: sa.Engine, user_id: uuid.UUID) -> int:
    with Session(engine) as check:
        user = check.get(User, user_id)
        assert user is not None
        return user.auth_generation


class _Thread(threading.Thread):
    """A daemon thread that keeps what its task raised."""

    def __init__(self, task: Callable[[], None]) -> None:
        super().__init__(daemon=True)
        self._task = task
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            self._task()
        except BaseException as exc:  # noqa: BLE001 — re-raised by finish()
            self.error = exc

    def finish(self) -> None:
        self.join(timeout=_JOIN_TIMEOUT)
        assert not self.is_alive(), "a concurrent task never finished"
        if self.error is not None:
            raise self.error


@pytest.mark.parametrize("event", list(_EVENTS))
class TestCreationAgainstACredentialEvent:
    def test_the_event_commits_first_and_the_held_creation_is_refused(
        self, clean_database: sa.Engine, second_engine: sa.Engine, event: str
    ) -> None:
        scene = _set_scene(clean_database)
        principal = _principal(clean_database, scene.owner)

        with Session(clean_database) as held:
            # Past the dependency, in the request's own transaction (on
            # MySQL/MariaDB this fixes the REPEATABLE READ snapshot).
            require_fresh(held, scene.owner)

            _EVENTS[event](scene, second_engine)

            with pytest.raises(HTTPException) as refused:
                _create(held, principal)

        # The creation's transaction starts at its lock, so every engine
        # reaches the application's refusal (no MariaDB ``1020``).
        assert refused.value.status_code == 401
        assert _keys(clean_database, scene.owner_id) == []

    def test_the_creation_commits_first_and_the_event_revokes_its_key(
        self, clean_database: sa.Engine, second_engine: sa.Engine, event: str
    ) -> None:
        scene = _set_scene(clean_database)
        principal = _principal(clean_database, scene.owner)
        holding, release = threading.Event(), threading.Event()

        def create() -> None:
            with Session(clean_database) as session:
                require_fresh(session, scene.owner)
                commit = session.commit

                def held_commit() -> None:
                    holding.set()
                    assert release.wait(_JOIN_TIMEOUT)
                    commit()

                session.commit = held_commit  # type: ignore[method-assign]
                _create(session, principal)

        creation = _Thread(create)
        creation.start()
        assert holding.wait(_JOIN_TIMEOUT), "the creation never reached its commit"

        change = _Thread(lambda: _EVENTS[event](scene, second_engine))
        change.start()
        change.join(timeout=_BLOCKED_FOR)
        blocked = change.is_alive()
        release.set()
        creation.finish()
        change.finish()

        assert blocked, f"{event} did not wait for the creation's row lock"
        keys = _keys(clean_database, scene.owner_id)
        assert [key.revoked for key in keys] == [True]


class TestConcurrentPasswordChanges:
    def test_no_generation_bump_is_lost(
        self, clean_database: sa.Engine, second_engine: sa.Engine
    ) -> None:
        for attempt in range(_REPEATS):
            scene = _set_scene(clean_database)
            before = _generation(clean_database, scene.owner_id)
            barrier = threading.Barrier(2, timeout=_JOIN_TIMEOUT)
            applied: list[int] = []

            def change(engine: sa.Engine) -> Callable[[], None]:
                def run() -> None:
                    barrier.wait()
                    try:
                        _self_password_change(scene, engine)
                    except HTTPException as ex:
                        # The loser: stale (401), already changed (400), or
                        # aborted by the engine (503). Nothing written.
                        assert ex.status_code in {400, 401, 503}, ex.detail
                    except Exception as exc:  # noqa: BLE001 — classified
                        if not is_serialization_failure(exc):
                            raise
                    else:
                        applied.append(1)

                return run

            threads = [
                _Thread(change(clean_database)),
                _Thread(change(second_engine)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.finish()

            assert applied, f"attempt {attempt}: neither change was applied"
            assert _generation(clean_database, scene.owner_id) - before == len(
                applied
            ), f"attempt {attempt}: a bump was lost"


class TestCapUnderConcurrentCreation:
    @pytest.fixture
    def cap_of_one(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(settings, "API_KEY_MAX_PER_USER", 1)

    @pytest.mark.usefixtures("cap_of_one")
    def test_two_requests_past_the_dependency_create_one_key(
        self, clean_database: sa.Engine, second_engine: sa.Engine
    ) -> None:
        scene = _set_scene(clean_database)
        principal = _principal(clean_database, scene.owner)
        barrier = threading.Barrier(2, timeout=_JOIN_TIMEOUT)
        outcomes: list[object] = []

        def create(engine: sa.Engine) -> Callable[[], None]:
            def run() -> None:
                with Session(engine) as session:
                    require_fresh(session, scene.owner)
                    barrier.wait()
                    try:
                        _create(session, principal)
                        outcomes.append("created")
                    except HTTPException as ex:
                        outcomes.append(ex.status_code)

            return run

        threads = [_Thread(create(clean_database)), _Thread(create(second_engine))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.finish()

        assert len(_keys(clean_database, scene.owner_id)) == 1, outcomes


class TestFleetEnumeration:
    @pytest.fixture
    def accounts(self, clean_database: sa.Engine) -> Iterator[list[uuid.UUID]]:
        """Five sessionless accounts, each with one API key, in id order.

        The order is the **database's**: MariaDB does not sort UUIDs the way
        Python does, and the keyset only needs ``ORDER BY id`` and ``id >`` to
        agree with each other.
        """
        with Session(clean_database) as setup:
            for _ in range(5):
                make_api_key(setup, make_user(setup))
            yield list(setup.exec(select(User.id).order_by(col(User.id))).all())

    def test_every_account_once_in_batches_then_resumed(
        self, clean_database: sa.Engine, accounts: list[uuid.UUID]
    ) -> None:
        with Session(clean_database) as session:
            result = GoogleLinkRemediationController.run(
                session, RemediationScope.ALL_SESSIONS, batch_size=2
            )
        assert result.user_ids == tuple(accounts)
        assert result.revoked_api_key_count == 0

        with Session(clean_database) as session:
            resumed = GoogleLinkRemediationController.run(
                session,
                RemediationScope.ALL_SESSIONS,
                include_api_keys=True,
                after_user_id=accounts[1],
                batch_size=2,
            )
        assert resumed.user_ids == tuple(accounts[2:])
        assert resumed.revoked_api_key_count == 3
        assert [_generation(clean_database, uid) for uid in accounts] == [
            2,
            2,
            3,
            3,
            3,
        ]
        revoked = {
            uid for uid in accounts if _keys(clean_database, uid)[0].revoked is True
        }
        assert revoked == set(accounts[2:])
