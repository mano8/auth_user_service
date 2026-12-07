"""S1D (N89): privileged mutations re-decide their actor under the row lock.

A ``CurrentUserFresh`` dependency is check-then-act. Every sensitive route that
persists something therefore runs ``lock_fresh_actor`` inside the transaction
it commits: the policy row when needed, then every user row in one statement
ordered by id, then the actor's freshness on the locked rows. The locked
actor row — never the token's claims — authorizes the mutation and supplies
the audit ``actor_role``. A stale or demoted actor writes nothing: no row, no
audit row, no outbox effect.

These are the SQLite unit proofs of the decision. The real-dialect overlap
(a request held after its dependency while the actor is reset, remediated, or
demoted) is in ``tests/integration/database/test_locked_actor_race.py``.
"""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from sqlmodel import Session, func, select

from auth_sdk_m8.schemas.base import RoleType

from auth_user_service.core.config import settings
from auth_user_service.db_models.outbox import RevocationOutbox
from auth_user_service.db_models.privileged_action_audit import PrivilegedActionAudit
from auth_user_service.db_models.users import (
    User,
    UserAdminCreate,
    UserCreate,
    UserRegister,
    UserUpdate,
)
from auth_user_service.routes.users import (
    create_new_user_with_password,
    delete_user,
    register_user,
    update_current_user,
)
from auth_user_service.services.actor_lock import (
    ActorNotAuthorized,
    acquire_superuser_set_lock,
    lock_fresh_actor,
    require_locked_superuser,
)
from auth_user_service.services.freshness import StaleCredential, TokenEvidence
from auth_user_service.services.generation import GenerationController
from auth_user_service.services.role_admin import (
    EmailAlreadyRegistered,
    SuperuserSelfDeletion,
    TargetUserNotFound,
    change_user_authorization,
    create_user_as_superuser,
    delete_user_account,
)
from tests.utils.fresh import fresh_user, login_session, stale_evidence

_PASS = "testpassword123"


def _counts(session: Session, user_id: uuid.UUID) -> tuple[int, int]:
    """(audit rows authored by *user_id*, outbox rows naming anyone)."""
    audit = session.exec(
        select(func.count())
        .select_from(PrivilegedActionAudit)
        .where(PrivilegedActionAudit.actor_user_id == user_id)
    ).one()
    outbox = session.exec(select(func.count()).select_from(RevocationOutbox)).one()
    return audit, outbox


def _demote(session: Session, user: User) -> None:
    """Force the stored row to ADMIN without a generation bump (a forced row)."""
    user.role = RoleType.ADMIN
    user.is_superuser = False
    session.add(user)
    session.commit()


class TestLockFreshActor:
    def test_returns_the_locked_actor_and_targets(
        self, db_session, superuser, sample_user
    ) -> None:
        locked = lock_fresh_actor(
            db_session,
            login_session(db_session, superuser),
            target_ids=[sample_user.id],
            with_policy=True,
        )
        assert locked.actor.id == superuser.id
        assert locked.target(sample_user.id).id == sample_user.id
        assert locked.policy is not None

    def test_without_policy_takes_no_policy_lock(self, db_session, superuser) -> None:
        locked = lock_fresh_actor(db_session, login_session(db_session, superuser))
        assert locked.policy is None
        assert locked.target(uuid.uuid4()) is None

    def test_superseded_token_is_stale(self, db_session, superuser) -> None:
        with pytest.raises(StaleCredential):
            lock_fresh_actor(db_session, stale_evidence(superuser))

    def test_missing_actor_row_is_stale(self, db_session) -> None:
        evidence = TokenEvidence(user_id=uuid.uuid4(), jti="j" * 16, generation=1)
        with pytest.raises(StaleCredential):
            lock_fresh_actor(db_session, evidence)

    def test_a_bump_after_the_dependency_makes_the_actor_stale(
        self, db_session, superuser
    ) -> None:
        evidence = login_session(db_session, superuser)
        GenerationController.bump_user_generation(superuser)
        db_session.add(superuser)
        db_session.commit()
        with pytest.raises(StaleCredential):
            lock_fresh_actor(db_session, evidence)

    def test_stateless_compares_gen_on_the_locked_row(
        self, db_session, superuser, monkeypatch
    ) -> None:
        monkeypatch.setattr(settings, "TOKEN_MODE", "stateless")
        current = TokenEvidence(
            user_id=superuser.id, jti="j" * 16, generation=superuser.auth_generation
        )
        assert lock_fresh_actor(db_session, current).actor.id == superuser.id
        stale = TokenEvidence(
            user_id=superuser.id,
            jti="j" * 16,
            generation=superuser.auth_generation - 1,
        )
        with pytest.raises(StaleCredential):
            lock_fresh_actor(db_session, stale)

    def test_policy_lock_seeds_then_finds(self, db_session) -> None:
        assert acquire_superuser_set_lock(db_session) is not None


class TestRequireLockedSuperuser:
    def test_active_superuser_passes(self, superuser) -> None:
        require_locked_superuser(superuser)

    def test_a_forced_admin_row_is_refused(self, sample_user) -> None:
        with pytest.raises(ActorNotAuthorized):
            require_locked_superuser(sample_user)


class TestPrivilegedMutationsWriteNothingWhenRefused:
    def test_stale_actor_update_writes_nothing(
        self, db_session, superuser, sample_user
    ) -> None:
        before = _counts(db_session, superuser.id)
        with pytest.raises(StaleCredential):
            change_user_authorization(
                session=db_session,
                actor=stale_evidence(superuser),
                db_user=sample_user,
                user_in=UserUpdate(role=RoleType.ADMIN),
            )
        db_session.rollback()
        db_session.refresh(sample_user)
        assert sample_user.role == RoleType.USER
        assert _counts(db_session, superuser.id) == before

    def test_forced_admin_row_cannot_promote_or_audit(
        self, db_session, superuser, sample_user
    ) -> None:
        """Claims say superadmin, the locked row says admin: refused (N89)."""
        evidence = login_session(db_session, superuser)
        _demote(db_session, superuser)
        before = _counts(db_session, superuser.id)
        with pytest.raises(ActorNotAuthorized):
            change_user_authorization(
                session=db_session,
                actor=evidence,
                db_user=sample_user,
                user_in=UserUpdate(role=RoleType.SUPERADMIN),
            )
        db_session.rollback()
        db_session.refresh(sample_user)
        assert sample_user.role == RoleType.USER
        assert _counts(db_session, superuser.id) == before

    def test_audit_role_is_the_locked_rows(
        self, db_session, superuser, sample_user
    ) -> None:
        change_user_authorization(
            session=db_session,
            actor=login_session(db_session, superuser),
            db_user=sample_user,
            user_in=UserUpdate(full_name="Audited"),
        )
        row = db_session.exec(
            select(PrivilegedActionAudit)
            .where(PrivilegedActionAudit.actor_user_id == superuser.id)
            .order_by(PrivilegedActionAudit.created_at.desc())  # type: ignore[attr-defined]
        ).first()
        assert row is not None
        assert row.actor_role == RoleType.SUPERADMIN

    def test_a_target_deleted_meanwhile_is_not_found(
        self, db_session, superuser
    ) -> None:
        ghost = User(
            id=uuid.uuid4(),
            email=f"ghost_{uuid.uuid4().hex[:8]}@example.com",
            hashed_password="x" * 60,
            role=RoleType.USER,
        )
        with pytest.raises(TargetUserNotFound):
            change_user_authorization(
                session=db_session,
                actor=login_session(db_session, superuser),
                db_user=ghost,
                user_in=UserUpdate(full_name="Nobody"),
            )

    def test_stale_actor_deletes_nothing(
        self, db_session, superuser, sample_user
    ) -> None:
        with pytest.raises(StaleCredential):
            delete_user_account(
                session=db_session,
                actor=stale_evidence(superuser),
                target_id=sample_user.id,
            )
        db_session.rollback()
        assert db_session.get(User, sample_user.id) is not None

    def test_forced_admin_row_cannot_delete(
        self, db_session, superuser, sample_user
    ) -> None:
        evidence = login_session(db_session, superuser)
        _demote(db_session, superuser)
        with pytest.raises(ActorNotAuthorized):
            delete_user_account(
                session=db_session, actor=evidence, target_id=sample_user.id
            )
        db_session.rollback()
        assert db_session.get(User, sample_user.id) is not None

    def test_deleting_a_missing_target_is_not_found(
        self, db_session, superuser
    ) -> None:
        with pytest.raises(TargetUserNotFound):
            delete_user_account(
                session=db_session,
                actor=login_session(db_session, superuser),
                target_id=uuid.uuid4(),
            )

    def test_self_service_names_only_the_actor(
        self, db_session, sample_user, superuser
    ) -> None:
        with pytest.raises(TargetUserNotFound):
            delete_user_account(
                session=db_session,
                actor=login_session(db_session, sample_user),
                target_id=superuser.id,
                self_service=True,
            )

    def test_self_service_superuser_keeps_their_account(
        self, db_session, superuser
    ) -> None:
        with pytest.raises(SuperuserSelfDeletion):
            delete_user_account(
                session=db_session,
                actor=login_session(db_session, superuser),
                target_id=superuser.id,
                self_service=True,
            )


class TestCreateUserAsSuperuser:
    def test_creates_with_the_locked_role_in_the_audit(
        self, db_session, superuser
    ) -> None:
        email = f"made_{uuid.uuid4().hex[:8]}@example.com"
        user = create_user_as_superuser(
            session=db_session,
            actor=login_session(db_session, superuser),
            user_create=UserCreate(email=email, password=_PASS),
        )
        assert user.email == email
        audit = db_session.exec(
            select(PrivilegedActionAudit).where(
                PrivilegedActionAudit.row_pk == str(user.id)
            )
        ).one()
        assert audit.actor_role == RoleType.SUPERADMIN

    def test_existing_email_is_refused(
        self, db_session, superuser, sample_user
    ) -> None:
        with pytest.raises(EmailAlreadyRegistered):
            create_user_as_superuser(
                session=db_session,
                actor=login_session(db_session, superuser),
                user_create=UserCreate(email=sample_user.email, password=_PASS),
            )

    def test_stale_actor_creates_nothing(self, db_session, superuser) -> None:
        email = f"never_{uuid.uuid4().hex[:8]}@example.com"
        with pytest.raises(StaleCredential):
            create_user_as_superuser(
                session=db_session,
                actor=stale_evidence(superuser),
                user_create=UserCreate(email=email, password=_PASS),
            )
        db_session.rollback()
        assert db_session.exec(select(User).where(User.email == email)).first() is None

    def test_forced_admin_row_creates_nothing(self, db_session, superuser) -> None:
        evidence = login_session(db_session, superuser)
        _demote(db_session, superuser)
        email = f"never_{uuid.uuid4().hex[:8]}@example.com"
        with pytest.raises(ActorNotAuthorized):
            create_user_as_superuser(
                session=db_session,
                actor=evidence,
                user_create=UserCreate(email=email, password=_PASS),
            )


# ── route mapping ─────────────────────────────────────────────────────────────


def _stale_principal(db_session: Session, user: User):  # type: ignore[no-untyped-def]
    principal = fresh_user(db_session, user)
    evidence = stale_evidence(user)
    return principal.model_copy(
        update={"token_jti": evidence.jti, "token_family": evidence.family}
    )


class TestUserRoutesMapTheLockedDecision:
    def test_admin_create_maps_stale_to_401_and_demoted_to_403(
        self, db_session, superuser, sample_user
    ) -> None:
        body = UserAdminCreate(
            email=f"a_{uuid.uuid4().hex[:8]}@example.com", password=_PASS
        )
        with pytest.raises(HTTPException) as stale:
            create_new_user_with_password(
                session=db_session,
                current_user=_stale_principal(db_session, superuser),
                user_in=body,
            )
        assert stale.value.status_code == 401
        with pytest.raises(HTTPException) as demoted:
            create_new_user_with_password(
                session=db_session,
                current_user=fresh_user(db_session, sample_user),
                user_in=body,
            )
        assert demoted.value.status_code == 403

    def test_admin_create_maps_an_existing_email_to_400(
        self, db_session, superuser, sample_user
    ) -> None:
        with pytest.raises(HTTPException) as exc:
            create_new_user_with_password(
                session=db_session,
                current_user=fresh_user(db_session, superuser),
                user_in=UserAdminCreate(email=sample_user.email, password=_PASS),
            )
        assert exc.value.status_code == 400

    def test_signup_maps_stale_to_401(self, db_session, superuser) -> None:
        with pytest.raises(HTTPException) as exc:
            register_user(
                session=db_session,
                current_user=_stale_principal(db_session, superuser),
                user_in=UserRegister(
                    email=f"s_{uuid.uuid4().hex[:8]}@example.com", password=_PASS
                ),
            )
        assert exc.value.status_code == 401

    def test_update_maps_a_vanished_target_to_404(
        self, db_session, superuser, sample_user
    ) -> None:
        with (
            patch(
                "auth_user_service.routes.users.change_user_authorization",
                side_effect=TargetUserNotFound("user_not_found"),
            ),
            pytest.raises(HTTPException) as exc,
        ):
            update_current_user(
                session=db_session,
                current_user=fresh_user(db_session, superuser),
                user_id=sample_user.id,
                user_in=UserUpdate(full_name="Gone"),
            )
        assert exc.value.status_code == 404

    def test_update_maps_stale_to_401(self, db_session, superuser, sample_user) -> None:
        with pytest.raises(HTTPException) as exc:
            update_current_user(
                session=db_session,
                current_user=_stale_principal(db_session, superuser),
                user_id=sample_user.id,
                user_in=UserUpdate(full_name="Never"),
            )
        assert exc.value.status_code == 401

    def test_delete_maps_a_missing_target_to_404(self, db_session, superuser) -> None:
        with pytest.raises(HTTPException) as exc:
            delete_user(
                session=db_session,
                current_user=fresh_user(db_session, superuser),
                user_id=uuid.uuid4(),
            )
        assert exc.value.status_code == 404


@pytest.mark.parametrize("route", [create_new_user_with_password, register_user])
def test_create_routes_delegate_unexpected_errors(db_session, superuser, route) -> None:
    body = (
        UserAdminCreate if route is create_new_user_with_password else UserRegister
    )(email=f"x_{uuid.uuid4().hex[:8]}@example.com", password=_PASS)
    with (
        patch(
            "auth_user_service.routes.users.create_user_as_superuser",
            side_effect=RuntimeError("boom"),
        ),
        patch("auth_user_service.routes.users.handle_route_exception") as handle,
    ):
        route(
            session=db_session,
            current_user=fresh_user(db_session, superuser),
            user_in=body,
        )
    handle.assert_called_once()
