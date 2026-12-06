"""Layer B: admin credential changes are serialized on the user row (S1B, N39).

Contract decision 9 forbids one request from changing the email **and** setting
a password. The route compares the requested email with the row it loaded, but
that row is unlocked, so the authoritative comparison runs inside
``change_user_authorization`` against the **locked, refreshed** row. The same
lock serializes the generation bump (a Python read-modify-write), so two
concurrent credential changes can no longer lose one.

The race: an email-only update X→Y runs concurrently with "password + echoed
X", both loaded before either commits. The outcome is never one request that
changed both. Either the password request is refused (the locked row already
holds Y) or it commits before the email change, and the final generation counts
every committed credential change. Only a real engine can prove this; the
SQLite unit surrogate ignores ``FOR UPDATE``.
"""

from __future__ import annotations

import threading
import uuid
from typing import Callable

import pytest
import sqlalchemy as sa
from sqlmodel import Session

from auth_sdk_m8.schemas.base import RoleType

from auth_user_service.core.security import SecurityHelper
from auth_user_service.db_models.users import User, UserUpdate
from auth_user_service.services.role_admin import (
    CombinedCredentialChange,
    change_user_authorization,
)
from tests.integration.database._factories import make_superuser, make_user
from tests.integration.database._races import is_serialization_failure

pytestmark = pytest.mark.database_integration

_JOIN_TIMEOUT = 90.0
_REPEATS = 4
_NEW_PASSWORD = "Rotated!Passw0rd"


def _run_together(tasks: list[Callable[[], None]]) -> None:
    """Run *tasks* on real threads released by one barrier; re-raise failures."""
    barrier = threading.Barrier(len(tasks), timeout=_JOIN_TIMEOUT)
    failures: list[BaseException] = []

    def wrapped(task: Callable[[], None]) -> Callable[[], None]:
        def runner() -> None:
            try:
                barrier.wait()
                task()
            except BaseException as exc:  # noqa: BLE001 — surfaced to the test
                failures.append(exc)

        return runner

    threads = [threading.Thread(target=wrapped(task), daemon=True) for task in tasks]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=_JOIN_TIMEOUT)
        assert not thread.is_alive(), "a concurrent task never finished"
    if failures:
        raise failures[0]


class TestCombinedCredentialRace:
    """Email-only X→Y against password + echoed X, both loaded first."""

    def test_never_one_request_changing_both_and_no_lost_bump(
        self, clean_database: sa.Engine, second_engine: sa.Engine
    ) -> None:
        for attempt in range(_REPEATS):
            with Session(clean_database) as setup:
                actor = make_superuser(setup)
                target = make_user(setup)
                actor_id, target_id = actor.id, target.id
                old_email = target.email
                old_hash = target.hashed_password
                start_generation = target.auth_generation
            new_email = f"moved_{uuid.uuid4().hex[:12]}@example.com"

            outcomes: dict[str, str] = {}
            lock = threading.Lock()
            # Both requests load the row before either commits.
            email_session = Session(clean_database)
            password_session = Session(second_engine)
            email_row = email_session.get(User, target_id)
            password_row = password_session.get(User, target_id)
            assert email_row is not None and password_row is not None

            def run(name: str, session: Session, row: User, update: UserUpdate) -> None:
                try:
                    change_user_authorization(
                        session=session,
                        actor_id=actor_id,
                        actor_role=RoleType.SUPERADMIN,
                        db_user=row,
                        user_in=update,
                    )
                    result = "committed"
                except CombinedCredentialChange:
                    session.rollback()
                    result = "refused"
                except Exception as exc:  # noqa: BLE001 — classified below
                    session.rollback()
                    if not is_serialization_failure(exc):
                        raise
                    result = "aborted"
                with lock:
                    outcomes[name] = result

            try:
                _run_together(
                    [
                        lambda: run(
                            "email",
                            email_session,
                            email_row,
                            UserUpdate(email=new_email),
                        ),
                        lambda: run(
                            "password",
                            password_session,
                            password_row,
                            UserUpdate(email=old_email, password=_NEW_PASSWORD),
                        ),
                    ]
                )
            finally:
                email_session.close()
                password_session.close()

            assert set(outcomes.values()) <= {"committed", "refused", "aborted"}
            # Only the password request can be refused by the combined rule.
            assert outcomes["email"] != "refused", f"attempt {attempt}: {outcomes}"

            with Session(clean_database) as check:
                final = check.get(User, target_id)
                assert final is not None
                password_changed = final.hashed_password != old_hash
                committed = sum(v == "committed" for v in outcomes.values())

                if outcomes["password"] == "committed":
                    assert password_changed
                    assert SecurityHelper.verify_password(
                        _NEW_PASSWORD, final.hashed_password
                    )
                else:
                    assert not password_changed, f"attempt {attempt}: {outcomes}"
                if outcomes["email"] == "committed":
                    assert final.email == new_email
                else:
                    assert final.email == old_email
                # No lost bump: one generation step per committed change.
                assert final.auth_generation == start_generation + committed, (
                    f"attempt {attempt}: {outcomes}, generation "
                    f"{start_generation} → {final.auth_generation}"
                )

            with Session(clean_database) as cleanup:
                for user_id in (target_id, actor_id):
                    row = cleanup.get(User, user_id)
                    if row is not None:
                        cleanup.delete(row)
                cleanup.commit()

    def test_two_password_sets_never_lose_a_bump(
        self, clean_database: sa.Engine, second_engine: sa.Engine
    ) -> None:
        """Two concurrent credential changes on stale rows bump twice."""
        for attempt in range(_REPEATS):
            with Session(clean_database) as setup:
                actor = make_superuser(setup)
                target = make_user(setup)
                actor_id, target_id = actor.id, target.id
                start_generation = target.auth_generation

            sessions = [Session(clean_database), Session(second_engine)]
            rows = [s.get(User, target_id) for s in sessions]
            outcomes: list[str] = []
            lock = threading.Lock()

            def run(session: Session, row: User | None, password: str) -> None:
                assert row is not None
                try:
                    change_user_authorization(
                        session=session,
                        actor_id=actor_id,
                        actor_role=RoleType.SUPERADMIN,
                        db_user=row,
                        user_in=UserUpdate(password=password),
                    )
                    result = "committed"
                except Exception as exc:  # noqa: BLE001 — classified below
                    session.rollback()
                    if not is_serialization_failure(exc):
                        raise
                    result = "aborted"
                with lock:
                    outcomes.append(result)

            try:
                _run_together(
                    [
                        lambda: run(sessions[0], rows[0], "First!Passw0rd"),
                        lambda: run(sessions[1], rows[1], "Second!Passw0rd"),
                    ]
                )
            finally:
                for session in sessions:
                    session.close()

            with Session(clean_database) as check:
                final = check.get(User, target_id)
                assert final is not None
                committed = outcomes.count("committed")
                assert committed >= 1, f"attempt {attempt}: {outcomes}"
                assert final.auth_generation == start_generation + committed, (
                    f"attempt {attempt}: {outcomes}"
                )

            with Session(clean_database) as cleanup:
                for user_id in (target_id, actor_id):
                    row = cleanup.get(User, user_id)
                    if row is not None:
                        cleanup.delete(row)
                cleanup.commit()
