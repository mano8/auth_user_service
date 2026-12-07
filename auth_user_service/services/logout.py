"""Logout ends the caller's own session family, and nothing else (S1D).

Two flaws shaped this module:

- ``N91``: logout deleted the session row only where ``jwt_jti`` equalled the
  presented access JTI. A refresh that rotated the row concurrently (another
  tab, a late response) left the rotated session **live** after logout.
- ``N100``: the access JTI and the cookie's refresh JTI were revoked
  independently, the cookie's subject discarded. A stale tab presenting A's
  access token beside B's newer shared cookie revoked B's session.

Each login now starts a **session family** (``sid`` in both tokens, kept on
rotation, stored on the session row). Logout:

1. decodes both credentials **before** anything is revoked. The access token
   proves subject ``S`` and family ``F``. The refresh cookie proves
   ``S_c``/``F_c``;
2. :func:`plan_logout` decides, without side effects:

   - cookie absent or invalid, or ``S_c = S`` and ``F_c = F``: end family
     ``F`` and clear the cookie;
   - the cookie names another subject, or another family of the same subject
     (a stale tab beside a newer shared cookie): end only ``F`` and revoke the
     presented access JTI. The cookie's refresh JTI and family are **not**
     touched, and the cookie is **not** cleared: it belongs to the newer
     session;
   - the access token does not verify (expired, say): the cookie proves its
     own subject and family, so that family ends and the cookie is cleared.
     Holding the cookie already lets its bearer use that session, so ending
     it grants nothing;
   - no credential is revoked on the strength of a token whose subject and
     family the request did not prove;

3. in ``stateful``/``hybrid``, :meth:`LogoutController.end_family` locks the
   owner's row (the session writers' lock), deletes the row of that family
   whatever its current JTI, and enqueues the blacklist and refresh-allowlist
   effects for the row's current JTI and the presented ones through the
   durable outbox, in one transaction. A newer login (another family) is
   untouched.

A token without ``sid`` (issued before the upgrade) falls back to the former
JTI match until it expires. ``stateless`` keeps no row and no family: logout
there only decides whether to clear the cookie (contract decision 5).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from sqlmodel import Session, col, select

from auth_user_service.core.config import settings
from auth_user_service.db_models.outbox import RevocationOutbox
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.services.actor_lock import lock_user_rows
from auth_user_service.services.client_sessions import RevocationTarget
from auth_user_service.services.outbox import OutboxController
from auth_user_service.services.revocation import record_enqueued_metrics


@dataclass(frozen=True)
class PresentedCredential:
    """A verified token presented at logout.

    ``family`` is its ``sid`` (``None`` for a pre-upgrade token);
    ``expires_at`` bounds the blacklist entry written for its JTI.
    """

    user_id: uuid.UUID
    jti: str
    family: Optional[str]
    expires_at: datetime


@dataclass(frozen=True)
class LogoutPlan:
    """What one logout ends, revokes, and does with the cookie."""

    end: Optional[PresentedCredential] = None
    also_revoke: tuple[PresentedCredential, ...] = ()
    clear_cookie: bool = True


def plan_logout(
    access: Optional[PresentedCredential], cookie: Optional[PresentedCredential]
) -> LogoutPlan:
    """Decide what logout ends from what the request proved (``N100``)."""
    if access is None:
        # Only the cookie proved anything; it can end its own family.
        return LogoutPlan(end=cookie, clear_cookie=True)
    if cookie is None:
        return LogoutPlan(end=access, clear_cookie=True)
    same_subject = cookie.user_id == access.user_id
    if same_subject and cookie.family == access.family:
        extra = (cookie,) if cookie.jti != access.jti else ()
        return LogoutPlan(end=access, also_revoke=extra, clear_cookie=True)
    if settings.is_stateless:
        # No family exists there: keep a cookie that is not the caller's.
        return LogoutPlan(end=access, clear_cookie=same_subject)
    # A newer session's cookie: end only the caller's family, keep the cookie.
    return LogoutPlan(end=access, clear_cookie=False)


def _session_row(
    session: Session, credential: PresentedCredential
) -> Optional[ClientSession]:
    """The owner's session row of *credential*'s family, with a locking read.

    A pre-upgrade credential has no family: fall back to the JTI match.
    """
    statement = select(ClientSession).where(
        col(ClientSession.user_id) == credential.user_id
    )
    if credential.family is not None:
        statement = statement.where(
            col(ClientSession.session_family) == credential.family
        )
    else:
        statement = statement.where(col(ClientSession.jwt_jti) == credential.jti)
    return session.exec(statement.with_for_update()).first()


class LogoutController:
    """Server-side logout."""

    @staticmethod
    def end_family(
        session: Session,
        credential: PresentedCredential,
        also_revoke: tuple[PresentedCredential, ...] = (),
    ) -> list[RevocationOutbox]:
        """End *credential*'s session family under the owner's row lock; commit.

        Deletes the family's row whatever its current JTI, and enqueues the
        blacklist + refresh-allowlist effects for the row's current JTI, the
        presented JTI, and *also_revoke*'s JTIs. An owner that no longer
        exists needs nothing: its tombstone already refuses every token.
        """
        owners = lock_user_rows(session, [credential.user_id])
        if not owners:
            session.rollback()
            return []
        owner = owners[0]
        targets: dict[str, datetime] = {}
        row = _session_row(session, credential)
        if row is not None:
            targets[row.jwt_jti] = row.jwt_expires_at
            session.delete(row)
        for presented in (credential, *also_revoke):
            targets.setdefault(presented.jti, presented.expires_at)
        enqueued = OutboxController.enqueue_session_end_effects(
            session,
            user_id=owner.id,
            auth_generation=owner.auth_generation,
            targets=[
                RevocationTarget(jti=jti, expires_at=expires_at)
                for jti, expires_at in targets.items()
            ],
        )
        session.commit()
        return enqueued

    @staticmethod
    def logout(
        session: Session,
        plan: LogoutPlan,
    ) -> None:
        """Carry out *plan*'s server-side part (nothing in ``stateless``)."""
        if settings.is_stateless or plan.end is None:
            return
        enqueued = LogoutController.end_family(session, plan.end, plan.also_revoke)
        record_enqueued_metrics(enqueued)
