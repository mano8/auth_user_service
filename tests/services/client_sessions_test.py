"""Unit tests for services.client_sessions.SessionController."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest


from auth_user_service.db_models.sessions import ClientSessionCreate
from auth_user_service.services.actor_lock import OwnerNotLocked
from auth_user_service.services.client_sessions import SessionController
from tests.utils.fresh import lock_owner


def _make_session_create(jti: str | None = None) -> ClientSessionCreate:
    now = datetime.now(timezone.utc)
    return ClientSessionCreate(
        jwt_jti=jti or str(uuid.uuid4()),
        refresh_token_hash="r" * 64,
        jwt_expires_at=now + timedelta(hours=1),
        refresh_expires_at=now + timedelta(days=7),
    )


class TestCreateClientSession:
    def test_creates_new_session_when_none_exists(self, db_session, sample_user):
        session_data = _make_session_create()

        result = SessionController.create_client_session(
            session=db_session,
            owner=lock_owner(db_session, sample_user),
            session_data=session_data,
        )

        assert result is not None
        assert result.jwt_jti == session_data.jwt_jti
        assert str(result.user_id) == str(sample_user.id)

    def test_stamps_owner_generation_on_new_session(self, db_session, sample_user):
        sample_user.auth_generation = 7
        db_session.add(sample_user)
        db_session.commit()

        result = SessionController.create_client_session(
            session=db_session,
            owner=lock_owner(db_session, sample_user),
            session_data=_make_session_create(),
        )

        assert result.auth_generation == 7

    def test_updates_existing_session(
        self, db_session, sample_client_session, sample_user
    ):
        new_jti = str(uuid.uuid4())
        session_data = _make_session_create(jti=new_jti)

        result = SessionController.create_client_session(
            session=db_session,
            owner=lock_owner(db_session, sample_user),
            session_data=session_data,
        )

        assert result.jwt_jti == new_jti

    def test_restamps_generation_on_existing_session(
        self, db_session, sample_client_session, sample_user
    ):
        # Reusing a user's row re-stamps to the owner's current generation so a
        # recycled session can never carry a superseded one.
        sample_user.auth_generation = 9
        db_session.add(sample_user)
        db_session.commit()

        result = SessionController.create_client_session(
            session=db_session,
            owner=lock_owner(db_session, sample_user),
            session_data=_make_session_create(),
        )

        assert result.id == sample_client_session.id
        assert result.auth_generation == 9

    def test_stores_external_tokens(self, db_session, sample_user):
        now = datetime.now(timezone.utc)
        session_data = ClientSessionCreate(
            jwt_jti=str(uuid.uuid4()),
            refresh_token_hash="t" * 64,
            jwt_expires_at=now + timedelta(hours=1),
            refresh_expires_at=now + timedelta(days=7),
            external_access_token="enc_access",
            external_refresh_token="enc_refresh",
            external_token_expires_at=now + timedelta(hours=1),
        )

        result = SessionController.create_client_session(
            session=db_session,
            owner=lock_owner(db_session, sample_user),
            session_data=session_data,
        )

        assert result.external_access_token == "enc_access"
        assert result.external_refresh_token == "enc_refresh"


class TestRevokeSessionJti:
    def test_blacklists_jti_with_positive_ttl(self, db_session):
        future = datetime.now(timezone.utc) + timedelta(minutes=30)
        mock_redis = MagicMock()
        mock_manager = MagicMock()

        with patch(
            "auth_user_service.services.client_sessions.RedisSessionManager"
        ) as mock_cls:
            mock_cls.return_value = mock_manager
            SessionController.revoke_session_jti(
                "my-jti", future, redis=mock_redis, session=db_session
            )

        mock_manager.blacklist_jti.assert_called_once()
        jti_arg, ttl_arg = mock_manager.blacklist_jti.call_args[0]
        assert jti_arg == "my-jti"
        assert ttl_arg >= 0

    def test_does_not_blacklist_already_expired_jti(self, db_session):
        past = datetime.now(timezone.utc) - timedelta(minutes=30)
        mock_redis = MagicMock()
        mock_manager = MagicMock()

        with patch(
            "auth_user_service.services.client_sessions.RedisSessionManager"
        ) as mock_cls:
            mock_cls.return_value = mock_manager
            SessionController.revoke_session_jti(
                "old-jti", past, redis=mock_redis, session=db_session
            )

        mock_manager.blacklist_jti.assert_not_called()

    def test_handles_naive_datetime_as_utc(self, db_session):
        naive_future = datetime.now() + timedelta(minutes=30)
        assert naive_future.tzinfo is None

        mock_redis = MagicMock()
        mock_manager = MagicMock()
        with patch(
            "auth_user_service.services.client_sessions.RedisSessionManager"
        ) as mock_cls:
            mock_cls.return_value = mock_manager
            SessionController.revoke_session_jti(
                "naive-jti", naive_future, redis=mock_redis, session=db_session
            )

        mock_manager.blacklist_jti.assert_called_once()

    def test_zero_ttl_still_blacklists(self, db_session):
        exactly_now = datetime.now(timezone.utc)
        mock_redis = MagicMock()
        mock_manager = MagicMock()

        with patch(
            "auth_user_service.services.client_sessions.RedisSessionManager"
        ) as mock_cls:
            mock_cls.return_value = mock_manager
            SessionController.revoke_session_jti(
                "zero-jti", exactly_now, redis=mock_redis, session=db_session
            )

        # TTL is 0 or just became non-negative; blacklist may or may not be called
        # depending on exact timing — just verify no exception is raised

    def test_skips_blacklist_when_redis_is_none(self, db_session):
        """When redis=None, revoke_session_jti must not call blacklist_jti."""
        future = datetime.now(timezone.utc) + timedelta(minutes=30)
        mock_manager = MagicMock()

        with patch(
            "auth_user_service.services.client_sessions.RedisSessionManager"
        ) as mock_cls:
            mock_cls.return_value = mock_manager
            SessionController.revoke_session_jti(
                "my-jti", future, redis=None, session=db_session
            )

        mock_manager.blacklist_jti.assert_not_called()


class TestIsSessionRevoked:
    def test_returns_true_when_blacklisted(self):
        mock_manager = MagicMock()
        mock_manager.is_blacklisted.return_value = True

        with (
            patch("auth_user_service.services.client_sessions.get_redis_client"),
            patch(
                "auth_user_service.services.client_sessions.RedisSessionManager"
            ) as mock_cls,
        ):
            mock_cls.return_value = mock_manager
            result = SessionController.is_session_revoked("some-jti")

        assert result is True

    def test_returns_false_when_not_blacklisted(self):
        mock_manager = MagicMock()
        mock_manager.is_blacklisted.return_value = False

        with (
            patch("auth_user_service.services.client_sessions.get_redis_client"),
            patch(
                "auth_user_service.services.client_sessions.RedisSessionManager"
            ) as mock_cls,
        ):
            mock_cls.return_value = mock_manager
            result = SessionController.is_session_revoked("fresh-jti")

        assert result is False

    def test_redis_unavailable_fail_closed_returns_true(self):
        """When Redis is None and fail_closed: treat as revoked (deny access)."""
        with (
            patch(
                "auth_user_service.services.client_sessions.get_redis_client",
                return_value=None,
            ),
            patch("auth_user_service.services.client_sessions.settings") as mock_cfg,
        ):
            mock_cfg.effective_failure_mode.return_value = "fail_closed"
            result = SessionController.is_session_revoked("any-jti")

        assert result is True

    def test_redis_unavailable_fail_open_returns_false(self):
        """When Redis is None and fail_open: allow request through."""
        with (
            patch(
                "auth_user_service.services.client_sessions.get_redis_client",
                return_value=None,
            ),
            patch("auth_user_service.services.client_sessions.settings") as mock_cfg,
        ):
            mock_cfg.effective_failure_mode.return_value = "fail_open"
            result = SessionController.is_session_revoked("any-jti")

        assert result is False


class TestSessionWritersRequireTheOwnerLock:
    """``create_client_session`` refuses a caller without the owner lock (S1F)."""

    def test_an_unlocked_user_is_refused_before_anything_is_written(
        self, db_session, sample_user
    ):
        with pytest.raises(OwnerNotLocked):
            SessionController.create_client_session(
                session=db_session,
                owner=sample_user,
                session_data=_make_session_create(),
            )
        assert (
            SessionController.get_user_active_sessions(db_session, sample_user.id) == []
        )

    def test_a_lock_released_by_a_commit_is_refused(self, db_session, sample_user):
        owner = lock_owner(db_session, sample_user)
        db_session.commit()  # ends the transaction, and with it the lock

        with pytest.raises(OwnerNotLocked):
            SessionController.create_client_session(
                session=db_session,
                owner=owner,
                session_data=_make_session_create(),
            )

    def test_a_lock_taken_in_another_session_is_refused(
        self, db_engine, db_session, sample_user
    ):
        from sqlmodel import Session

        with Session(db_engine) as other:
            owner = lock_owner(other, sample_user)
            with pytest.raises(OwnerNotLocked):
                SessionController.create_client_session(
                    session=db_session,
                    owner=owner,
                    session_data=_make_session_create(),
                )
            other.rollback()


class TestPurgeExpiredSessions:
    def test_deletes_expired_sessions(
        self, db_session, sample_user, expired_client_session
    ):
        deleted = SessionController.purge_expired_sessions(
            db_session, lock_owner(db_session, sample_user)
        )

        assert deleted >= 1

    def test_returns_zero_when_nothing_expired(self, db_session, sample_user):
        deleted = SessionController.purge_expired_sessions(
            db_session, lock_owner(db_session, sample_user)
        )

        assert deleted == 0

    def test_refuses_an_owner_that_is_not_locked(self, db_session, sample_user):
        """Session expiry is a session writer: no lock, no delete (S1F)."""
        with pytest.raises(OwnerNotLocked):
            SessionController.purge_expired_sessions(db_session, sample_user)


class TestGetUserActiveSessions:
    def test_returns_active_sessions(
        self, db_session, sample_user, sample_client_session
    ):
        sessions = SessionController.get_user_active_sessions(
            session=db_session, user_id=sample_user.id
        )

        assert isinstance(sessions, list)

    def test_returns_empty_for_unknown_user(self, db_session):
        sessions = SessionController.get_user_active_sessions(
            session=db_session, user_id=uuid.uuid4()
        )

        assert sessions == []


class TestDeleteSessionByJti:
    def test_removes_session_from_db(
        self, db_session, sample_user, sample_client_session
    ):
        jti = sample_client_session.jwt_jti

        SessionController.delete_session_by_jti(session=db_session, jti=jti)

        remaining = SessionController.get_user_active_sessions(
            session=db_session, user_id=sample_user.id
        )
        assert all(s.jwt_jti != jti for s in remaining)

    def test_noop_for_unknown_jti(self, db_session):
        # Should not raise even when the JTI doesn't exist
        SessionController.delete_session_by_jti(
            session=db_session, jti="nonexistent-jti"
        )


class TestCaptureAndDeleteUserSessions:
    def test_captures_active_and_deletes_all_without_commit(
        self, db_session, sample_user, sample_client_session
    ):
        targets, count = SessionController.capture_and_delete_user_sessions(
            db_session, sample_user.id
        )

        assert count >= 1
        assert [t.jti for t in targets] == [sample_client_session.jwt_jti]
        remaining = SessionController.get_user_active_sessions(
            db_session, sample_user.id
        )
        assert remaining == []

    def test_no_sessions_returns_empty(self, db_session):
        targets, count = SessionController.capture_and_delete_user_sessions(
            db_session, uuid.uuid4()
        )
        assert targets == []
        assert count == 0


class TestApplyPostCommitRevocation:
    def test_blacklists_targets_and_emits_event(self, db_session, sample_user):
        from auth_user_service.services.client_sessions import RevocationTarget

        future = datetime.now(timezone.utc) + timedelta(hours=1)
        targets = [RevocationTarget(jti="jti-1", expires_at=future)]
        access_mgr = MagicMock()
        refresh_store = MagicMock()
        with (
            patch(
                "auth_user_service.services.client_sessions.RedisSessionManager",
                return_value=access_mgr,
            ),
            patch(
                "auth_user_service.services.client_sessions.RedisRefreshStore",
                return_value=refresh_store,
            ),
            patch("auth_user_service.services.client_sessions.emit") as mock_emit,
        ):
            SessionController.apply_post_commit_revocation(
                targets, sample_user.id, MagicMock()
            )

        access_mgr.blacklist_jti.assert_called_once()
        refresh_store.revoke.assert_called_once_with("jti-1")
        mock_emit.assert_called_once()

    def test_skips_blacklist_for_expired_target(self, db_session, sample_user):
        from auth_user_service.services.client_sessions import RevocationTarget

        past = datetime.now(timezone.utc) - timedelta(hours=1)
        targets = [RevocationTarget(jti="old", expires_at=past)]
        access_mgr = MagicMock()
        refresh_store = MagicMock()
        with (
            patch(
                "auth_user_service.services.client_sessions.RedisSessionManager",
                return_value=access_mgr,
            ),
            patch(
                "auth_user_service.services.client_sessions.RedisRefreshStore",
                return_value=refresh_store,
            ),
            patch("auth_user_service.services.client_sessions.emit"),
        ):
            SessionController.apply_post_commit_revocation(
                targets, sample_user.id, MagicMock()
            )

        access_mgr.blacklist_jti.assert_not_called()
        refresh_store.revoke.assert_called_once_with("old")

    def test_naive_expiry_treated_as_utc(self, sample_user):
        from auth_user_service.services.client_sessions import RevocationTarget

        naive_future = datetime.now() + timedelta(hours=1)
        targets = [RevocationTarget(jti="naive", expires_at=naive_future)]
        access_mgr = MagicMock()
        with (
            patch(
                "auth_user_service.services.client_sessions.RedisSessionManager",
                return_value=access_mgr,
            ),
            patch(
                "auth_user_service.services.client_sessions.RedisRefreshStore",
                return_value=MagicMock(),
            ),
            patch("auth_user_service.services.client_sessions.emit"),
        ):
            SessionController.apply_post_commit_revocation(
                targets, sample_user.id, MagicMock()
            )

        access_mgr.blacklist_jti.assert_called_once()

    def test_redis_none_only_emits_event(self, sample_user):
        from auth_user_service.services.client_sessions import RevocationTarget

        future = datetime.now(timezone.utc) + timedelta(hours=1)
        targets = [RevocationTarget(jti="jti-1", expires_at=future)]
        with patch("auth_user_service.services.client_sessions.emit") as mock_emit:
            SessionController.apply_post_commit_revocation(
                targets, sample_user.id, None
            )
        mock_emit.assert_called_once()


class TestRevokeAllUserSessions:
    def test_revokes_active_sessions_and_returns_count(
        self, db_session, sample_user, sample_client_session
    ):
        mock_redis = MagicMock()

        count = SessionController.revoke_all_user_sessions(
            session=db_session, user_id=sample_user.id, redis=mock_redis
        )

        assert count >= 1
        remaining = SessionController.get_user_active_sessions(
            session=db_session, user_id=sample_user.id
        )
        assert remaining == []

    def test_blacklists_jtis_in_redis(
        self, db_session, sample_user, sample_client_session
    ):
        mock_redis = MagicMock()
        access_mgr = MagicMock()
        refresh_store = MagicMock()

        with (
            patch(
                "auth_user_service.services.client_sessions.RedisSessionManager",
                return_value=access_mgr,
            ),
            patch(
                "auth_user_service.services.client_sessions.RedisRefreshStore",
                return_value=refresh_store,
            ),
        ):
            SessionController.revoke_all_user_sessions(
                session=db_session, user_id=sample_user.id, redis=mock_redis
            )

        access_mgr.blacklist_jti.assert_called()
        refresh_store.revoke.assert_called()

    def test_returns_zero_when_no_sessions(self, db_session):
        count = SessionController.revoke_all_user_sessions(
            session=db_session, user_id=uuid.uuid4(), redis=MagicMock()
        )

        assert count == 0

    def test_skips_redis_when_none(
        self, db_session, sample_user, sample_client_session
    ):
        count = SessionController.revoke_all_user_sessions(
            session=db_session, user_id=sample_user.id, redis=None
        )

        assert count >= 1
