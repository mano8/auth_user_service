"""Whether a presented access token still speaks for its account (S1D).

An access token is a signed snapshot. Whether it is still **current** — its
session not replaced by a later login, revoked, or made stale by a credential
or authorization change — is a database question, answered here once per
``TOKEN_MODE``:

- ``stateful`` and ``hybrid`` keep a session row, so the answer is the one
  DB-authoritative decision v2 jti-status uses
  (:meth:`~auth_user_service.services.generation.GenerationController.decide_session_status`),
  keyed by the token's subject and JTI;
- ``stateless`` keeps no session row, so the answer compares the token's
  ``gen`` claim with the owner's current ``auth_generation`` and requires an
  active, claim-consistent owner (one primary-key read). A token without
  ``gen`` was issued before the upgrade and is refused (one re-login).

``stateful`` applies this to every issuer-authenticated request
(``core.deps.get_current_user``); every mode applies it on the sensitive routes
(``core.deps.CurrentUserFresh``) and again under the row lock of a privileged
mutation (:func:`~auth_user_service.services.actor_lock.lock_fresh_actor`).
A database error propagates; callers answer ``503`` and never fall open.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Optional

from sqlmodel import Session

from auth_sdk_m8.authorization import privilege_claims_are_consistent

from auth_user_service.core.config import settings
from auth_user_service.db_models.users import User
from auth_user_service.services.generation import GenerationController


@dataclass(frozen=True)
class TokenEvidence:
    """What a verified access token proves about its session.

    ``user_id`` and ``jti`` come from the verified token; ``generation`` and
    ``family`` are its ``gen`` and ``sid`` claims, ``None`` when the token
    predates them.
    """

    user_id: uuid.UUID
    jti: str
    generation: Optional[int] = None
    family: Optional[str] = None


class StaleCredential(Exception):
    """The presented token no longer speaks for its account.

    Mapped to ``401 Session revoked`` — the answer the Redis blacklist already
    gives — and nothing is written.
    """


#: The one client-facing detail for a superseded, revoked, or stale token.
SESSION_REVOKED_DETAIL = "Session revoked"


def _owner_matches_generation(owner: Optional[User], generation: Optional[int]) -> bool:
    """Stateless freshness: an active, canonical owner at the token's ``gen``."""
    if owner is None or not owner.is_active:
        return False
    if not privilege_claims_are_consistent(owner.role, owner.is_superuser):
        return False
    return generation is not None and generation == owner.auth_generation


def principal_is_fresh(
    session: Session,
    evidence: TokenEvidence,
    *,
    owner: Optional[User] = None,
    lock: bool = False,
) -> bool:
    """Whether *evidence* is still current, in the configured ``TOKEN_MODE``.

    *owner* is the subject's row when the caller already loaded (and locked)
    it; *lock* asks for a locking read of the session row. Raises the
    database's error when it is unreachable.
    """
    if settings.is_stateless:
        if owner is None or owner.id != evidence.user_id:
            owner = session.get(User, evidence.user_id)
        return _owner_matches_generation(owner, evidence.generation)
    decision = GenerationController.decide_session_status(
        session,
        user_id=evidence.user_id,
        jti=evidence.jti,
        owner=owner,
        lock=lock,
    )
    return decision.active


def require_fresh(session: Session, evidence: TokenEvidence) -> None:
    """Raise :class:`StaleCredential` unless *evidence* is current."""
    if not principal_is_fresh(session, evidence):
        raise StaleCredential("session_revoked")
