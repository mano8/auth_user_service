"""Unit tests for the route-owned superuser-set transaction (services.role_admin).

Covers the centralized last-superuser predicate, the portable singleton
policy-row lock (seed + existing branches), the role-administration matrix
(SUPERADMIN-only via the route guard; no self-promotion), and the atomic
role/activation/deletion transactions — including that **deactivation revokes the
owner's API keys in the same transaction** and **reactivation never un-revokes
them** (3.5, 3.5.3, 3.10, 3.11).
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlmodel import delete, select

from auth_sdk_m8.schemas.base import AuthProviderType, RoleType

from auth_user_service.core.security import SecurityHelper
from auth_user_service.db_models.api_keys import ApiKey
from auth_user_service.db_models.outbox import (
    EFFECT_BLACKLIST,
    EFFECT_PUBLISH,
    STATUS_PENDING,
    RevocationOutbox,
)
from auth_user_service.db_models.security_policy import (
    SUPERUSER_SET_POLICY_KEY,
    SecurityPolicy,
)
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.tombstones import AuthTombstone
from auth_user_service.db_models.users import User, UserUpdate
from auth_user_service.services.actor_lock import ActorNotAuthorized
from auth_user_service.services.freshness import TokenEvidence
from tests.utils.fresh import clear_other_superadmins, login_session
from auth_user_service.services.role_admin import (
    LastSuperuserError,
    SelfPromotionError,
    _UpdateIntent,
    _is_promotion,
    _reject_self_promotion,
    acquire_superuser_set_lock,
    change_user_authorization,
    count_active_canonical_superusers,
    delete_user_account,
    is_active_canonical_superuser,
)

TEST_PASSWORD = "testpassword123"


def _make_superuser(db_session, *, is_active: bool = True) -> User:
    user = User(
        id=uuid.uuid4(),
        email=f"su_{uuid.uuid4().hex[:8]}@example.com",
        full_name="Extra Super",
        hashed_password=SecurityHelper.get_password_hash(TEST_PASSWORD),
        provider=AuthProviderType.PASSWORD,
        is_active=is_active,
        email_verified=True,
        is_superuser=True,
        role=RoleType.SUPERADMIN,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _actor(db_session) -> TokenEvidence:
    """A logged-in superadmin acting on another account (S1D)."""
    return login_session(db_session, _make_superuser(db_session))


def _add_api_key(db_session, user_id, *, revoked: bool = False) -> ApiKey:
    api_key = ApiKey(
        name="key",
        key_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        user_id=user_id,
        revoked=revoked,
    )
    db_session.add(api_key)
    db_session.commit()
    db_session.refresh(api_key)
    return api_key


def _add_session(db_session, user) -> ClientSession:
    now = datetime.now(timezone.utc)
    cs = ClientSession(
        id=str(uuid.uuid4()),
        user_id=user.id,
        provider=AuthProviderType.PASSWORD,
        jwt_jti=str(uuid.uuid4()),
        refresh_token_hash="a" * 64,
        jwt_expires_at=now + timedelta(hours=1),
        refresh_expires_at=now + timedelta(days=7),
        revoked=False,
        auth_generation=user.auth_generation,
    )
    db_session.add(cs)
    db_session.commit()
    db_session.refresh(cs)
    return cs


class TestLastSuperuserPredicate:
    def test_active_superuser_is_true(self, superuser):
        assert is_active_canonical_superuser(superuser) is True

    def test_non_superuser_is_false(self, sample_user):
        assert is_active_canonical_superuser(sample_user) is False

    def test_inactive_superuser_is_false(self, db_session):
        su = _make_superuser(db_session, is_active=False)
        assert is_active_canonical_superuser(su) is False

    def test_count_excludes_requested_user(self, db_session, superuser):
        other = _make_superuser(db_session)
        assert count_active_canonical_superusers(db_session) >= 2
        excluded = count_active_canonical_superusers(
            db_session, exclude_user_id=other.id
        )
        assert excluded == count_active_canonical_superusers(db_session) - 1


class TestPromotionHelper:
    def test_strict_promotion_is_true(self):
        assert _is_promotion(RoleType.USER, RoleType.ADMIN) is True

    def test_same_role_is_false(self):
        assert _is_promotion(RoleType.ADMIN, RoleType.ADMIN) is False

    def test_demotion_is_false(self):
        assert _is_promotion(RoleType.ADMIN, RoleType.USER) is False


class TestAcquireSuperuserSetLock:
    def test_seeds_when_absent_then_finds_existing(self, db_session):
        # Remove any policy row seeded by earlier tests so the seed branch runs
        # deterministically inside this (rolled-back) transaction.
        db_session.exec(delete(SecurityPolicy))
        db_session.flush()

        seeded = acquire_superuser_set_lock(db_session)
        assert seeded is not None
        assert seeded.policy_key == SUPERUSER_SET_POLICY_KEY
        assert seeded.revision == 0

        again = acquire_superuser_set_lock(db_session)
        assert again.policy_key == SUPERUSER_SET_POLICY_KEY


class TestChangeUserAuthorizationProfileOnly:
    def test_pure_profile_update_bumps_nothing(self, db_session, sample_user):
        start_gen = sample_user.auth_generation
        result = change_user_authorization(
            session=db_session,
            actor=_actor(db_session),
            db_user=sample_user,
            user_in=UserUpdate(full_name="Renamed"),
        )
        assert result.user.full_name == "Renamed"
        assert result.auth_generation == start_gen
        # A pure profile update enqueues nothing.
        assert result.revocation_enqueued is False


class TestChangeUserAuthorizationRole:
    def test_promotion_bumps_generation_and_revokes_sessions(
        self, db_session, sample_user
    ):
        start_gen = sample_user.auth_generation
        _add_session(db_session, sample_user)

        result = change_user_authorization(
            session=db_session,
            actor=_actor(db_session),
            db_user=sample_user,
            user_in=UserUpdate(role=RoleType.ADMIN),
        )

        assert result.user.role == RoleType.ADMIN
        assert result.auth_generation == start_gen + 1
        assert result.revocation_enqueued is True
        remaining = db_session.exec(
            select(ClientSession).where(ClientSession.user_id == sample_user.id)
        ).all()
        assert remaining == []

    def test_same_role_is_noop_for_revocation(self, db_session, sample_user):
        start_gen = sample_user.auth_generation
        policy_before = db_session.get(SecurityPolicy, SUPERUSER_SET_POLICY_KEY)
        rev_before = policy_before.revision if policy_before else 0

        result = change_user_authorization(
            session=db_session,
            actor=_actor(db_session),
            db_user=sample_user,
            user_in=UserUpdate(role=RoleType.USER),  # already USER
        )

        assert result.auth_generation == start_gen
        policy_after = db_session.get(SecurityPolicy, SUPERUSER_SET_POLICY_KEY)
        assert policy_after.revision == rev_before

    def test_demoting_last_superuser_raises(self, db_session, superuser):
        # Ensure no other active canonical superuser survives this transaction.
        clear_other_superadmins(db_session, superuser.id)
        with pytest.raises(LastSuperuserError):
            change_user_authorization(
                session=db_session,
                actor=login_session(db_session, superuser),
                db_user=superuser,
                user_in=UserUpdate(role=RoleType.USER),
            )

    def test_sole_superuser_may_be_updated_while_staying_a_superuser(
        self, db_session, superuser
    ):
        # The invariant guards the set *emptying*, not every touch of a member.
        # With no other superuser present, re-asserting SUPERADMIN must still be
        # allowed: the post-mutation state is an active canonical superuser, so
        # the set never empties. Rejecting this would 409 the only admin out of
        # their own account.
        clear_other_superadmins(db_session, superuser.id)
        result = change_user_authorization(
            session=db_session,
            actor=login_session(db_session, superuser),
            db_user=superuser,
            user_in=UserUpdate(role=RoleType.SUPERADMIN),  # already SUPERADMIN
        )
        assert result.user.role == RoleType.SUPERADMIN
        assert result.user.is_superuser is True
        assert result.user.is_active is True

    def test_demoting_superuser_with_another_present_succeeds(
        self, db_session, superuser
    ):
        _make_superuser(db_session)  # a second active canonical superuser
        result = change_user_authorization(
            session=db_session,
            actor=_actor(db_session),
            db_user=superuser,
            user_in=UserUpdate(role=RoleType.USER),
        )
        assert result.user.role == RoleType.USER
        assert result.user.is_superuser is False

    def test_self_promotion_is_forbidden(self, sample_user):
        """The role matrix never lets an actor raise their own role (3.10).

        Through the service the locked actor must already be a superadmin, the
        top role, so the rule is exercised directly on the classifier.
        """
        intent = _UpdateIntent(
            role_requested=True,
            active_requested=False,
            previous_role=RoleType.USER,
            previous_active=True,
            intended_role=RoleType.ADMIN,
            intended_active=True,
        )
        with pytest.raises(SelfPromotionError):
            _reject_self_promotion(
                actor_id=sample_user.id, db_user=sample_user, intent=intent
            )

    def test_token_claims_never_authorize_a_non_superuser_row(
        self, db_session, sample_user
    ):
        """A USER row acting with a superadmin token's claims is refused (N89)."""
        role_before = sample_user.role
        with pytest.raises(ActorNotAuthorized):
            change_user_authorization(
                session=db_session,
                actor=login_session(db_session, sample_user),
                db_user=sample_user,
                user_in=UserUpdate(role=RoleType.ADMIN),
            )
        db_session.rollback()
        db_session.refresh(sample_user)
        assert sample_user.role == role_before

    def test_self_demotion_allowed_subject_to_last_superuser(
        self, db_session, superuser
    ):
        _make_superuser(db_session)  # another superuser so self-demotion is allowed
        result = change_user_authorization(
            session=db_session,
            actor=login_session(db_session, superuser),  # self-demotion
            db_user=superuser,
            user_in=UserUpdate(role=RoleType.READER),
        )
        assert result.user.role == RoleType.READER

    def test_promotion_enqueues_outbox_effects(self, db_session, sample_user):
        _add_session(db_session, sample_user)
        result = change_user_authorization(
            session=db_session,
            actor=_actor(db_session),
            db_user=sample_user,
            user_in=UserUpdate(role=RoleType.WRITER),
        )
        assert result.user.role == RoleType.WRITER
        assert result.revocation_enqueued is True
        # One blacklist row for the captured session + one user-wide publish row,
        # committed atomically with the DB revocation (3.5.2).
        rows = db_session.exec(
            select(RevocationOutbox).where(RevocationOutbox.user_id == sample_user.id)
        ).all()
        effect_types = sorted(r.effect_type for r in rows)
        assert effect_types == [EFFECT_BLACKLIST, EFFECT_PUBLISH]
        for row in rows:
            assert row.auth_generation == result.auth_generation
            assert row.status == STATUS_PENDING


class TestChangeUserAuthorizationActivation:
    def test_deactivation_revokes_api_keys_and_bumps_generation(
        self, db_session, sample_user
    ):
        start_gen = sample_user.auth_generation
        key = _add_api_key(db_session, sample_user.id)

        result = change_user_authorization(
            session=db_session,
            actor=_actor(db_session),
            db_user=sample_user,
            user_in=UserUpdate(is_active=False),
        )

        assert result.user.is_active is False
        assert result.auth_generation == start_gen + 1
        db_session.refresh(key)
        assert key.revoked is True

    def test_reactivation_never_unrevokes_keys(self, db_session):
        user = User(
            id=uuid.uuid4(),
            email=f"react_{uuid.uuid4().hex[:8]}@example.com",
            hashed_password=SecurityHelper.get_password_hash(TEST_PASSWORD),
            provider=AuthProviderType.PASSWORD,
            is_active=False,
            is_superuser=False,
            role=RoleType.USER,
        )
        db_session.add(user)
        db_session.commit()
        db_session.refresh(user)
        start_gen = user.auth_generation
        revoked_key = _add_api_key(db_session, user.id, revoked=True)

        result = change_user_authorization(
            session=db_session,
            actor=_actor(db_session),
            db_user=user,
            user_in=UserUpdate(is_active=True),
        )

        assert result.user.is_active is True
        # Reactivation is an authorization transition (generation bumps) but must
        # never clear a prior revocation.
        assert result.auth_generation == start_gen + 1
        db_session.refresh(revoked_key)
        assert revoked_key.revoked is True

    def test_deactivating_last_superuser_raises(self, db_session, superuser):
        clear_other_superadmins(db_session, superuser.id)
        with pytest.raises(LastSuperuserError):
            change_user_authorization(
                session=db_session,
                actor=login_session(db_session, superuser),
                db_user=superuser,
                user_in=UserUpdate(is_active=False),
            )


class TestDeleteUserAccount:
    def test_deletes_non_superuser_and_writes_tombstone(self, db_session, sample_user):
        expected_terminal = sample_user.auth_generation + 1
        _add_session(db_session, sample_user)
        uid = sample_user.id

        delete_user_account(
            session=db_session,
            actor=_actor(db_session),
            target_id=sample_user.id,
        )

        assert db_session.get(User, uid) is None
        tombstone = db_session.get(AuthTombstone, uid)
        assert tombstone is not None
        assert tombstone.terminal_generation == expected_terminal

    def test_deleting_last_superuser_raises(self, db_session, superuser):
        clear_other_superadmins(db_session, superuser.id)
        with pytest.raises(LastSuperuserError):
            delete_user_account(
                session=db_session,
                actor=login_session(db_session, superuser),
                target_id=superuser.id,
            )

    def test_deleting_superuser_with_another_present_succeeds(
        self, db_session, superuser
    ):
        _make_superuser(db_session)
        uid = superuser.id
        delete_user_account(
            session=db_session,
            actor=login_session(db_session, superuser),  # self-delete, admin route
            target_id=superuser.id,
        )
        assert db_session.get(User, uid) is None
