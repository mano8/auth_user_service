"""OAuth identity binding for login, for every provider (S1, C4).

An OAuth login enters an account only through the identity it is bound to,
``(provider, oauth_user_id=<the provider's subject>)`` — never through the email
address the provider asserts. There is no implicit linking between identities
(``D-g``): an email another account already holds is refused, never entered,
whether that account is a password account, another subject of the same
provider, or an account of another provider.

The rules were Google's (``S1``); ``C4`` made them provider-neutral. They read
only an :class:`~auth_user_service.services.oauth_providers.ExternalIdentity`,
so a new provider meets them by building one.

:class:`OAuthIdentityController` owns the decision and raises
:class:`OAuthLoginRefused` with an :class:`OAuthLoginRefusal` reason. The route
maps every reason to one generic response, so the reason is for audit and
metrics only and must never reach the client.
"""

import uuid
from enum import Enum
from typing import Optional

from sqlalchemy.exc import IntegrityError
from sqlmodel import Session

from auth_user_service.db_models.users import User, UserCreate
from auth_user_service.services.identity_blocks import IdentityBlockController
from auth_user_service.services.oauth_providers.base import ExternalIdentity
from auth_user_service.services.users import UserController


class OAuthLoginRefusal(str, Enum):
    """Why an OAuth login was refused — a small, metric-label-safe vocabulary."""

    #: The provider asserted no email address (C4).
    EMAIL_MISSING = "email_missing"
    EMAIL_UNVERIFIED = "email_unverified"
    SUBJECT_MISSING = "subject_missing"
    EMAIL_IN_USE = "email_in_use"
    SUBJECT_MISMATCH = "subject_mismatch"
    INACTIVE = "inactive"
    BLOCKED = "blocked"
    PROVISIONING_CONFLICT = "provisioning_conflict"
    #: The resolved account was deleted or rebound before its row lock (S1F).
    ACCOUNT_CHANGED = "account_changed"


class OAuthLoginRefused(Exception):
    """An OAuth login that must not create or enter any account.

    ``user_id`` is the matched account, when there is one — a non-secret
    identifier for the audit log. The asserted email and the provider subject
    are deliberately not carried.
    """

    def __init__(
        self, reason: OAuthLoginRefusal, user_id: Optional[uuid.UUID] = None
    ) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.user_id = user_id


class OAuthIdentityController:
    """Resolve a verified external identity to the one account it may enter."""

    @staticmethod
    def resolve(session: Session, identity: ExternalIdentity) -> User:
        """Return the account bound to this identity, provisioning it if new.

        The provider must assert an email, and assert it verified, to create
        or enter an account; the subject must be present; the account must be
        active. An identity an administrator blocked by deleting its account
        is refused before anything is provisioned (``D-j``). Every check runs
        before the caller mints any token or session.

        A deleted account needs no check of its own here: its row is gone, so
        the subject lookup misses, and its tokens are revoked by the tombstone
        keyed by the old user id. Without a block the identity provisions a new
        account, which is what a self-deleted user coming back gets.

        Raises:
            OAuthLoginRefused: when any rule refuses the login.
        """
        if identity.email is None:
            raise OAuthLoginRefused(OAuthLoginRefusal.EMAIL_MISSING)
        if identity.email_verified is not True:
            raise OAuthLoginRefused(OAuthLoginRefusal.EMAIL_UNVERIFIED)
        if not identity.subject:
            raise OAuthLoginRefused(OAuthLoginRefusal.SUBJECT_MISSING)
        user = OAuthIdentityController._find_bound(
            session, identity.provider, identity.subject
        )
        if user is None:
            if IdentityBlockController.is_blocked(
                session, provider=identity.provider, subject=identity.subject
            ):
                raise OAuthLoginRefused(OAuthLoginRefusal.BLOCKED)
            user = OAuthIdentityController._provision(session, identity)
        if not user.is_active:
            raise OAuthLoginRefused(OAuthLoginRefusal.INACTIVE, user.id)
        return user

    @staticmethod
    def confirm_locked(
        session: Session, locked: User, provider: str, subject: str
    ) -> None:
        """Re-check the binding on the account's **locked** row (S1F, ``N98``).

        :meth:`resolve` reads without a lock, so the account can change before
        the callback writes its session. Under the owner's row lock the account
        must still exist, still be bound to ``(provider, subject)``, be active,
        and its identity must not be blocked. A row that is gone is the
        caller's :attr:`OAuthLoginRefusal.ACCOUNT_CHANGED`.

        Raises:
            OAuthLoginRefused: when any of those no longer holds.
        """
        if locked.provider != provider or locked.oauth_user_id != subject:
            raise OAuthLoginRefused(OAuthLoginRefusal.ACCOUNT_CHANGED, locked.id)
        if not locked.is_active:
            raise OAuthLoginRefused(OAuthLoginRefusal.INACTIVE, locked.id)
        if IdentityBlockController.is_blocked(
            session, provider=provider, subject=subject
        ):
            raise OAuthLoginRefused(OAuthLoginRefusal.BLOCKED, locked.id)

    @staticmethod
    def _find_bound(session: Session, provider: str, subject: str) -> Optional[User]:
        """Return the account bound to ``(provider, subject)``, if any."""
        return UserController.get_user_by_oauth_identity(
            session=session, provider=provider, oauth_user_id=subject
        )

    @staticmethod
    def _refuse_email_holder(session: Session, provider: str, email: str) -> None:
        """Refuse when another account holds *email*; no kind is linked.

        A PASSWORD holder (the first superuser included), an account of another
        provider, and an account of the same provider bound to a different
        subject are all refused.
        """
        holder = UserController.get_user_by_email(session=session, email=email)
        if holder is None:
            return
        reason = (
            OAuthLoginRefusal.SUBJECT_MISMATCH
            if holder.provider == provider
            else OAuthLoginRefusal.EMAIL_IN_USE
        )
        raise OAuthLoginRefused(reason, holder.id)

    @staticmethod
    def _provision(session: Session, identity: ExternalIdentity) -> User:
        """Create an account bound to *identity*, refusing an email another holds.

        Two first logins for the same new subject can race to insert it
        (``N22``). The loser hits a unique constraint: it rolls back and
        resolves once more, entering the winner's account when that one is
        bound to the same identity. Any other conflict is a refusal, never a
        ``500``.
        """
        # resolve() refused a missing email or subject before this point.
        assert identity.email is not None and identity.subject is not None  # nosec B101
        OAuthIdentityController._refuse_email_holder(
            session, identity.provider, identity.email
        )
        user_in = UserCreate(
            provider=identity.provider,
            oauth_user_id=identity.subject,
            email=identity.email,
            email_verified=True,
            full_name=identity.name,
        )
        try:
            return UserController.create_user(session=session, user_create=user_in)
        except IntegrityError:
            session.rollback()
        winner = OAuthIdentityController._find_bound(
            session, identity.provider, identity.subject
        )
        if winner is not None:
            return winner
        OAuthIdentityController._refuse_email_holder(
            session, identity.provider, identity.email
        )
        raise OAuthLoginRefused(OAuthLoginRefusal.PROVISIONING_CONFLICT)
