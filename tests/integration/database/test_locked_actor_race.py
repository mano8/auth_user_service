"""S1D on real dialects: privileged mutations re-decide their actor (N89, N91).

A sensitive route's ``CurrentUserFresh`` dependency is check-then-act. These
proofs hold a privileged request **after its dependency** — its transaction is
open and has already read the actor (on MySQL/MariaDB ``REPEATABLE READ`` that
read fixes the snapshot) — while another connection commits a change to the
actor. The request then resumes into ``lock_fresh_actor``, whose locking reads
see the committed state, and is refused with nothing written: no user row, no
audit row, no outbox effect. In the reverse order the mutation that committed
first stands.

The actor changes are the ones that end a superadmin's authority: a password
change (generation bump, sessions dropped), a remediation of a forced
role/flag mismatch (audited repair, generation bump), a demotion by another
superadmin, and a forced row with no bump at all (the token's session is still
current; the locked row's role alone refuses it).

Deadlock checks: two superadmins editing each other at once, and an admin
deactivation against the target's own API-key creation (``N78``'s overlap;
afterwards no live key survives). The session-family race (``N91``): a refresh
rotating the row while a logout of the same family is in flight leaves no
session of that family live, whatever the order.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator

import pytest
import sqlalchemy as sa
from sqlmodel import Session, col, func, select

from auth_sdk_m8.schemas.base import RoleType

from auth_user_service.core.security import SecurityHelper
from auth_user_service.db_models.api_keys import ApiKey
from auth_user_service.db_models.outbox import RevocationOutbox
from auth_user_service.db_models.privileged_action_audit import (
    AuditAction,
    PrivilegedActionAudit,
)
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import User, UserCreate, UserUpdate
from auth_user_service.routes.security import _locked_superuser_role
from auth_user_service.services.actor_lock import ActorNotAuthorized, lock_fresh_actor
from auth_user_service.services.api_keys import purge_dead_api_keys
from auth_user_service.services.audit import RetentionWindow, purge_expired_audit_rows
from auth_user_service.services.auth import AuthController
from auth_user_service.services.freshness import (
    StaleCredential,
    TokenEvidence,
    require_fresh,
)
from auth_user_service.services.generation import GenerationController
from auth_user_service.services.logout import (
    LogoutController,
    PresentedCredential,
    plan_logout,
)
from auth_user_service.services.password import PasswordController
from auth_user_service.services.role_admin import (
    change_user_authorization,
    create_user_as_superuser,
)
from auth_user_service.services.security_preflight import SecurityRepairController
from tests.integration.database._factories import (
    login_actor,
    make_api_key,
    make_superuser,
    make_user,
    uuid_literal,
)
from tests.integration.database._races import is_serialization_failure
from tests.integration.database.test_revocation_persistence import (
    drop_check_constraint,
    run_ddl,
)
from tests.security._reauth import RecordingGate
from tests.utils.fresh import lock_owner

pytestmark = pytest.mark.database_integration

_JOIN_TIMEOUT = 90.0
_REPEATS = 4
_PASSWORD = "Layer!B-Passw0rd1"
_NEW_PASSWORD = "Rotated!Passw0rd2"
_CHECK_NAME = "ck_user_superuser_role_consistency"
_FLOOR_WINDOW = RetentionWindow.THREE_MONTHS
_EXPIRED_AGE = timedelta(days=120)


def _run_together(tasks: list[Callable[[], None]]) -> None:
    """Run *tasks* on real threads released by one barrier; re-raise failures."""
    barrier = threading.Barrier(len(tasks), timeout=_JOIN_TIMEOUT)
    failures: list[BaseException] = []

    def wrapped(task: Callable[[], None]) -> Callable[[], None]:
        def run() -> None:
            try:
                barrier.wait()
                task()
            except BaseException as exc:  # noqa: BLE001 — re-raised below
                failures.append(exc)

        return run

    threads = [threading.Thread(target=wrapped(task), daemon=True) for task in tasks]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=_JOIN_TIMEOUT)
        assert not thread.is_alive(), "a concurrent task never finished"
    if failures:
        raise failures[0]


# ── the scene: an actor, a second superadmin, a target, expired audit rows ────


@dataclass
class Scene:
    engine: sa.Engine
    actor_id: uuid.UUID
    actor: TokenEvidence
    other: TokenEvidence
    target_id: uuid.UUID
    new_email: str = field(
        default_factory=lambda: f"held_{uuid.uuid4().hex[:12]}@example.com"
    )


def _set_scene(engine: sa.Engine) -> Scene:
    with Session(engine) as setup:
        actor = make_superuser(setup)
        actor.hashed_password = SecurityHelper.get_password_hash(_PASSWORD)
        setup.add(actor)
        setup.commit()
        setup.refresh(actor)
        other = make_superuser(setup)
        target = make_user(setup, role=RoleType.USER)
        for _ in range(2):
            setup.add(
                PrivilegedActionAudit(
                    id=uuid.uuid4(),
                    created_at=datetime.now(timezone.utc) - _EXPIRED_AGE,
                    actor_user_id=other.id,
                    actor_role=RoleType.SUPERADMIN,
                    action=AuditAction.EDIT,
                    table_name="auth_user",
                    row_pk=str(uuid.uuid4()),
                    target_owner_id=None,
                )
            )
        setup.commit()
        return Scene(
            engine=engine,
            actor_id=actor.id,
            actor=login_actor(setup, actor),
            other=login_actor(setup, other),
            target_id=target.id,
        )


@dataclass(frozen=True)
class Written:
    """Everything a privileged mutation could leave behind."""

    users: int
    audit: int
    outbox: int


def _written(engine: sa.Engine) -> Written:
    with Session(engine) as check:
        return Written(
            users=check.exec(select(func.count()).select_from(User)).one(),
            audit=check.exec(
                select(func.count()).select_from(PrivilegedActionAudit)
            ).one(),
            outbox=check.exec(select(func.count()).select_from(RevocationOutbox)).one(),
        )


# ── the actor changes, each committed on its own connection ───────────────────


def _change_password(scene: Scene) -> None:
    with Session(scene.engine) as session:
        actor = session.get(User, scene.actor_id)
        assert actor is not None
        PasswordController.change_own_password(
            session,
            actor,
            current_password=_PASSWORD,
            new_password=_NEW_PASSWORD,
            reauth=RecordingGate(),
        )


def _force_admin_row(engine: sa.Engine, user_id: uuid.UUID, *, flag: bool) -> None:
    """Rewrite the stored role behind the service's back: no generation bump."""
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "UPDATE auth_user SET role = 'ADMIN', is_superuser = :flag "
                "WHERE id = :id"
            ),
            {"flag": flag, "id": uuid_literal(engine, user_id)},
        )


def _remediate(scene: Scene) -> None:
    """Force a role/flag mismatch, then repair it through the audited path."""
    _force_admin_row(scene.engine, scene.actor_id, flag=True)
    with Session(scene.engine) as session:
        SecurityRepairController.repair_user(
            session,
            user_id=scene.actor_id,
            intended_role=RoleType.ADMIN,
            actor="layer-b",
            reason="s1d-overlap",
        )


def _demote(scene: Scene) -> None:
    with Session(scene.engine) as session:
        row = session.get(User, scene.actor_id)
        assert row is not None
        change_user_authorization(
            session=session,
            actor=scene.other,
            db_user=row,
            user_in=UserUpdate(role=RoleType.ADMIN),
        )


def _force_row(scene: Scene) -> None:
    _force_admin_row(scene.engine, scene.actor_id, flag=False)


#: name → (change, the refusal the held request must meet)
ACTOR_CHANGES: dict[str, tuple[Callable[[Scene], None], type[Exception]]] = {
    "password-change": (_change_password, StaleCredential),
    "remediation": (_remediate, StaleCredential),
    "demotion": (_demote, StaleCredential),
    "forced-row-no-bump": (_force_row, ActorNotAuthorized),
}


# ── the privileged mutations, run on the held request's session ───────────────


def _create_superadmin(session: Session, scene: Scene) -> None:
    create_user_as_superuser(
        session=session,
        actor=scene.actor,
        user_create=UserCreate(
            email=scene.new_email,
            password=_PASSWORD,
            role=RoleType.SUPERADMIN,
            is_superuser=True,
        ),
    )


def _promote(session: Session, scene: Scene) -> None:
    target = session.get(User, scene.target_id)
    assert target is not None
    change_user_authorization(
        session=session,
        actor=scene.actor,
        db_user=target,
        user_in=UserUpdate(role=RoleType.SUPERADMIN),
    )


def _purge(session: Session, scene: Scene) -> None:
    purge_expired_audit_rows(
        session,
        window=_FLOOR_WINDOW,
        actor_user_id=scene.actor.user_id,
        actor_role=RoleType.SUPERADMIN,
        authorize=_locked_superuser_role(scene.actor),
    )


def _purge_keys(session: Session, scene: Scene) -> None:
    """The API-key retention purge, as its route runs it (S1G, N125)."""
    purge_dead_api_keys(
        session,
        window=_FLOOR_WINDOW,
        actor_user_id=scene.actor.user_id,
        actor_role=RoleType.SUPERADMIN,
        authorize=_locked_superuser_role(scene.actor),
    )


def _created(engine: sa.Engine, scene: Scene) -> bool:
    with Session(engine) as check:
        return (
            check.exec(select(User).where(col(User.email) == scene.new_email)).first()
            is not None
        )


def _promoted(engine: sa.Engine, scene: Scene) -> bool:
    with Session(engine) as check:
        target = check.get(User, scene.target_id)
        assert target is not None
        return target.role is RoleType.SUPERADMIN


def _purged(engine: sa.Engine, scene: Scene) -> bool:
    with Session(engine) as check:
        maintenance = check.exec(
            select(PrivilegedActionAudit).where(
                col(PrivilegedActionAudit.row_pk).startswith("retention_purge:")
            )
        ).all()
        return bool(maintenance)


def _keys_purged(engine: sa.Engine, scene: Scene) -> bool:
    with Session(engine) as check:
        maintenance = check.exec(
            select(PrivilegedActionAudit)
            .where(col(PrivilegedActionAudit.table_name) == ApiKey.__tablename__)
            .where(col(PrivilegedActionAudit.row_pk).startswith("retention_purge:"))
        ).all()
        return bool(maintenance)


#: name → (mutation, "did it take effect?")
MUTATIONS: dict[
    str,
    tuple[Callable[[Session, Scene], None], Callable[[sa.Engine, Scene], bool]],
] = {
    "create-superadmin": (_create_superadmin, _created),
    "promote-user": (_promote, _promoted),
    "audit-purge": (_purge, _purged),
    "api-key-purge": (_purge_keys, _keys_purged),
}


@pytest.fixture
def check_relaxed(
    request: pytest.FixtureRequest, clean_database: sa.Engine
) -> Iterator[None]:
    """Drop the role/flag CHECK for the remediation case only, and restore it.

    A remediable mismatch can only exist without the CHECK. The DDL runs
    before any session opens and after every session closed: an open
    transaction would hold the lock the ``ALTER`` needs.
    """
    relaxed = request.node.callspec.params.get("change") == "remediation"
    if relaxed:
        drop_check_constraint(clean_database, "auth_user", _CHECK_NAME)
    try:
        yield
    finally:
        if relaxed:
            run_ddl(
                clean_database,
                f"ALTER TABLE auth_user ADD CONSTRAINT {_CHECK_NAME} CHECK "
                "(is_superuser = (role = 'SUPERADMIN'))",
            )


# ── privileged overlap (N89) ──────────────────────────────────────────────────


@pytest.mark.usefixtures("check_relaxed")
@pytest.mark.parametrize("change", list(ACTOR_CHANGES))
@pytest.mark.parametrize("mutation", list(MUTATIONS))
class TestPrivilegedOverlap:
    def test_a_held_request_is_refused_and_writes_nothing(
        self, clean_database: sa.Engine, change: str, mutation: str
    ) -> None:
        scene = _set_scene(clean_database)
        alter, refusal = ACTOR_CHANGES[change]
        run, took_effect = MUTATIONS[mutation]

        with Session(clean_database) as held:
            # The dependency: the principal is loaded and decided fresh, in the
            # request's own transaction (on MySQL/MariaDB this fixes the
            # REPEATABLE READ snapshot the resumed request starts from).
            assert held.get(User, scene.actor_id) is not None
            require_fresh(held, scene.actor)
            if mutation == "promote-user":
                assert held.get(User, scene.target_id) is not None

            alter(scene)  # commits on its own connection while the request waits
            before = _written(clean_database)

            # PostgreSQL and MySQL reach the application's refusal. MariaDB's
            # snapshot isolation may refuse first: its locking read of a row
            # changed since the request's snapshot raises ``1020 Record has
            # changed since last read``, which the service answers with 503.
            # Both write nothing; succeeding is the only failure.
            try:
                run(held, scene)
            except refusal:
                pass
            except Exception as exc:  # noqa: BLE001 — classified below
                if not is_serialization_failure(exc):
                    raise
            else:
                pytest.fail(f"{mutation} after {change} was not refused")
            held.rollback()

        assert _written(clean_database) == before, (
            f"{mutation} after {change}: the refused request left a row, an "
            "audit row, or an outbox effect"
        )
        assert not took_effect(clean_database, scene)

    def test_a_mutation_that_committed_first_stands(
        self, clean_database: sa.Engine, change: str, mutation: str
    ) -> None:
        scene = _set_scene(clean_database)
        alter, _ = ACTOR_CHANGES[change]
        run, took_effect = MUTATIONS[mutation]

        with Session(clean_database) as request:
            require_fresh(request, scene.actor)
            run(request, scene)

        alter(scene)

        assert took_effect(clean_database, scene), (
            f"{mutation} committed before {change} and must stand"
        )


# ── deadlock checks ───────────────────────────────────────────────────────────


class TestNoDeadlock:
    def test_two_superadmins_editing_each_other(
        self, clean_database: sa.Engine, second_engine: sa.Engine
    ) -> None:
        """Both user rows are locked in one statement by id: no cycle, no abort."""
        for attempt in range(_REPEATS):
            with Session(clean_database) as setup:
                first, second = make_superuser(setup), make_superuser(setup)
                ids = (first.id, second.id)
                evidence = (login_actor(setup, first), login_actor(setup, second))

            outcomes: list[str] = []
            lock = threading.Lock()

            def edit(engine: sa.Engine, actor: TokenEvidence, target_id: uuid.UUID):  # type: ignore[no-untyped-def]
                def run() -> None:
                    with Session(engine) as session:
                        target = session.get(User, target_id)
                        assert target is not None
                        try:
                            change_user_authorization(
                                session=session,
                                actor=actor,
                                db_user=target,
                                user_in=UserUpdate(full_name=f"edited {attempt}"),
                            )
                            result = "committed"
                        except Exception as exc:  # noqa: BLE001 — classified below
                            session.rollback()
                            if not is_serialization_failure(exc):
                                raise
                            deadlock = "deadlock" in str(exc).lower()
                            result = "deadlock" if deadlock else "aborted"
                    with lock:
                        outcomes.append(result)

                return run

            _run_together(
                [
                    edit(clean_database, evidence[0], ids[1]),
                    edit(second_engine, evidence[1], ids[0]),
                ]
            )

            # The rows are locked in one statement by id, so neither waits for
            # the other in a cycle. MariaDB's snapshot isolation may still
            # abort the later one with ``1020`` (a row it read changed), the
            # ordinary retryable loss; a deadlock is the only failure.
            assert "deadlock" not in outcomes, f"attempt {attempt}: {outcomes}"
            assert "committed" in outcomes, f"attempt {attempt}: {outcomes}"

    def test_deactivation_against_key_creation_leaves_no_live_key(
        self, clean_database: sa.Engine, second_engine: sa.Engine
    ) -> None:
        """Whichever commits first, the deactivated owner keeps no live key.

        Key creation locks the owner's row before it inserts (``lock_fresh_actor``),
        and deactivation revokes keys under that same row lock: a key created
        first is revoked by the deactivation, and a creation that waited is
        refused as stale.
        """
        for attempt in range(_REPEATS):
            with Session(clean_database) as setup:
                admin = login_actor(setup, make_superuser(setup))
                owner = make_user(setup, role=RoleType.WRITER)
                owner_id = owner.id
                owner_evidence = login_actor(setup, owner)

            outcomes: dict[str, str] = {}

            def deactivate() -> None:
                # A lost race (MariaDB ``1020``) is retried once, as the
                # administrator would; the invariant is about committed state.
                for remaining in (1, 0):
                    with Session(clean_database) as session:
                        target = session.get(User, owner_id)
                        assert target is not None
                        try:
                            change_user_authorization(
                                session=session,
                                actor=admin,
                                db_user=target,
                                user_in=UserUpdate(is_active=False),
                            )
                            outcomes["deactivate"] = "committed"
                            return
                        except Exception as exc:  # noqa: BLE001 — classified
                            session.rollback()
                            if not remaining or not is_serialization_failure(exc):
                                raise

            def create_key() -> None:
                with Session(second_engine) as session:
                    try:
                        locked = lock_fresh_actor(session, owner_evidence)
                        make_api_key(session, locked.actor)
                        outcomes["create"] = "committed"
                    except StaleCredential:
                        session.rollback()
                        outcomes["create"] = "stale"
                    except Exception as exc:  # noqa: BLE001 — classified below
                        session.rollback()
                        if not is_serialization_failure(exc):
                            raise
                        outcomes["create"] = "aborted"

            _run_together([deactivate, create_key])

            assert outcomes["deactivate"] == "committed", f"attempt {attempt}"
            assert outcomes["create"] in {"committed", "stale", "aborted"}, (
                f"attempt {attempt}"
            )
            with Session(clean_database) as check:
                live = check.exec(
                    select(ApiKey).where(
                        col(ApiKey.user_id) == owner_id,
                        col(ApiKey.revoked).is_(False),
                    )
                ).all()
                assert live == [], f"attempt {attempt}: {outcomes}"


# ── session family (N91) ──────────────────────────────────────────────────────


def _login(session: Session, user: User, family: str) -> tuple[str, str]:
    """A login in *family*; return its access JTI and refresh token."""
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
    return jti, refresh


def _credential(user_id: uuid.UUID, jti: str, family: str) -> PresentedCredential:
    return PresentedCredential(
        user_id=user_id,
        jti=jti,
        family=family,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
    )


class TestSessionFamily:
    def test_refresh_racing_logout_leaves_no_live_session_of_the_family(
        self, clean_database: sa.Engine, second_engine: sa.Engine
    ) -> None:
        for attempt in range(_REPEATS):
            family = uuid.uuid4().hex
            with Session(clean_database) as setup:
                user = make_user(setup)
                user_id = user.id
                old_jti, _ = _login(setup, user, family)

            rotated: list[str] = []
            outcomes: dict[str, str] = {}

            def refresh() -> None:
                """The refresh route's database steps, in its order."""
                with Session(clean_database) as session:
                    try:
                        locked = AuthController.lock_owner_for_signing(
                            session=session, user_id=user_id
                        )
                        assert locked is not None
                        owner = locked.user
                        if not AuthController.refresh_lineage_is_current(
                            session=session, user=owner, session_jti=old_jti
                        ):
                            session.rollback()
                            outcomes["refresh"] = "refused"
                            return
                        new_jti, _ = _login(session, owner, family)
                        rotated.append(new_jti)
                        outcomes["refresh"] = "rotated"
                    except Exception as exc:  # noqa: BLE001 — classified below
                        session.rollback()
                        if not is_serialization_failure(exc):
                            raise
                        outcomes["refresh"] = "aborted"

            def logout() -> None:
                credential = _credential(user_id, old_jti, family)
                with Session(second_engine) as session:
                    LogoutController.logout(
                        session, plan_logout(credential, credential)
                    )
                outcomes["logout"] = "committed"

            _run_together([refresh, logout])

            assert outcomes["logout"] == "committed", f"attempt {attempt}"
            with Session(clean_database) as check:
                live = check.exec(
                    select(ClientSession).where(
                        col(ClientSession.session_family) == family
                    )
                ).all()
                assert live == [], f"attempt {attempt}: {outcomes}"
                for token_jti in (old_jti, *rotated):
                    decision = GenerationController.decide_jti_status(
                        check, token_jti, user_id
                    )
                    assert decision.active is False, (
                        f"attempt {attempt}: {outcomes}, {token_jti} still live"
                    )

    def test_an_earlier_browsers_logout_leaves_the_newer_login_live(
        self, it_session: Session
    ) -> None:
        user = make_user(it_session)
        browser_1 = uuid.uuid4().hex
        old_jti, _ = _login(it_session, user, browser_1)
        new_jti, _ = _login(it_session, user, uuid.uuid4().hex)

        credential = _credential(user.id, old_jti, browser_1)
        LogoutController.logout(it_session, plan_logout(credential, None))

        decision = GenerationController.decide_jti_status(it_session, new_jti, user.id)
        assert decision.active is True
