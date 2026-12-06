"""Route-owned role/activation transaction, superuser-set lock, and the
centralized last-superuser predicate (3.5, 3.5.3, 3.10, 3.11).

Every mutation that can add an account to, or remove one from, the **active
canonical-superuser set** — role demotion, deactivation, and hard deletion,
including the self- variants — is serialized here through one transaction owner
so the invariant holds under real concurrency:

1. ``SELECT ... FOR UPDATE`` the singleton ``security_policy`` row — the
   portable lock that serializes superuser-set mutations on every supported
   engine (3.5.3; advisory locks are prohibited because MySQL/MariaDB lack
   ``pg_advisory_xact_lock``).
2. Lock the target user row ``FOR UPDATE`` (fixed order: policy → user →
   session/API-key rows → outbox; never reversed).
3. Count the active canonical superusers under the lock.
4. Enforce the last-superuser invariant (409 ``last_superuser_required``).
5. Apply the mutation with the server-derived flag and the ``auth_generation``
   increment (3.5.1).
6. Revoke the affected sessions in the same transaction; on **deactivation**
   revoke the owner's API keys too (3.11).
7. Enqueue the revocation side effects (Redis blacklist + user-wide v2 event) as
   durable outbox rows in the same transaction (3.5.2).
8. Bump ``security_policy.revision`` and commit once.

A post-commit :class:`~auth_user_service.services.outbox.OutboxWorker` drains the
outbox and applies the Redis blacklist + event publication with at-least-once
delivery; the database delete is already the authoritative revocation (3.5.4), so
the endpoint returns ``200`` with ``revocation_enqueued: true`` as soon as the
transaction commits, never implying downstream propagation has completed.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Session, col, select

from auth_sdk_m8.authorization import has_minimum_role, has_superuser_privileges
from auth_sdk_m8.schemas.base import AuthProviderType, RoleType

from auth_user_service.db_models.outbox import (
    RevocationOutbox,
)
from auth_user_service.db_models.privileged_action_audit import AuditAction
from auth_user_service.services.audit import record_privileged_action
from auth_user_service.db_models.security_policy import (
    SUPERUSER_SET_POLICY_KEY,
    SecurityPolicy,
)
from auth_user_service.db_models.users import User, UserUpdate
from auth_user_service.services.api_keys import ApiKeyService
from auth_user_service.services.client_sessions import (
    SessionController,
)
from auth_user_service.services.generation import GenerationController
from auth_user_service.services.identity_blocks import IdentityBlockController
from auth_user_service.services.outbox import OutboxController
from auth_user_service.services.password import (
    apply_new_password,
    log_password_changed,
)
from auth_user_service.services.revocation import (
    record_enqueued_metrics,
    revoke_and_enqueue_authorization_change,
)
from auth_user_service.services.users import UserController, _derive_is_superuser


@dataclass(frozen=True)
class AuthorizationChangeResult:
    """Outcome of a role/activation change (3.5.2 endpoint contract).

    Carries the refreshed user plus the two fields the role-change response must
    surface: the post-change ``auth_generation`` and whether revocation side
    effects were durably enqueued to the outbox. ``revocation_enqueued`` is
    ``False`` for a pure profile update (no authorization transition, nothing
    enqueued).
    """

    user: User
    auth_generation: int
    revocation_enqueued: bool


class RoleAdminError(Exception):
    """Base class for role-administration authorization failures."""


class LastSuperuserError(RoleAdminError):
    """An otherwise authorized mutation would remove the last active superuser.

    Mapped by the route to ``409 last_superuser_required`` (3.7).
    """


class SelfPromotionError(RoleAdminError):
    """An actor attempted to raise their own role. Always forbidden (3.10).

    Mapped by the route to ``403``.
    """


class CombinedCredentialChange(RoleAdminError):
    """One update would change the email **and** set a password (S1B, decision 9).

    Email and password never change together: each is a separate,
    separately revoking identity transition. Mapped by the route to
    ``400 email_password_change_combined``; nothing is written.
    """


def is_active_canonical_superuser(user: User) -> bool:
    """The centralized "active canonical superuser" predicate (3.5.3).

    Defined once over fields that exist today — ``role == SUPERADMIN and
    is_superuser and is_active`` — and expressed through the shared dual-evidence
    SDK predicate so an inconsistent ``role``/``is_superuser`` pair is never
    counted as a superuser. Every last-superuser guard routes through this.
    """
    return has_superuser_privileges(user.role, user.is_superuser) and user.is_active


def _would_be_active_canonical_superuser(role: RoleType, is_active: bool) -> bool:
    """Whether the *intended* post-mutation state is an active canonical superuser."""
    return has_superuser_privileges(role, _derive_is_superuser(role)) and is_active


def count_active_canonical_superusers(
    session: Session, *, exclude_user_id: Optional[object] = None
) -> int:
    """Count active canonical superusers, optionally excluding one user id.

    Evaluated under the superuser-set lock so a concurrent transaction cannot
    change set membership between the count and the mutation (3.5.3).

    **The count is a locking read (``FOR UPDATE``), and that is load-bearing on
    MySQL/MariaDB.** Their default isolation level is ``REPEATABLE READ``, where
    a *plain* ``SELECT`` returns the transaction's snapshot — which, for the
    transaction that loses the race for the ``security_policy`` row, was
    established *before* the winner committed. Such a reader would still see the
    winner's account as an active superuser, conclude the set is safe, and
    demote the last one: two concurrent demotions both commit and the invariant
    is lost. A locking read is defined to see the latest committed row versions
    instead, so the loser counts the post-commit state — which is exactly what
    the lock protocol promises on *every* supported engine (§4.6), not only on
    PostgreSQL's ``READ COMMITTED``. Locking the counted rows is safe by
    construction: it happens only under the already-held policy-row lock, so no
    two set mutations can interleave and acquire them in conflicting orders.
    ``FOR UPDATE`` is a no-op on the SQLite unit surrogate; the real behaviour is
    certified by the two-connection race in the Layer B matrix (``TEST-DB-01``).
    """
    stmt = (
        select(User)
        .where(
            col(User.role) == RoleType.SUPERADMIN,
            User.is_superuser == True,  # noqa: E712
            User.is_active == True,  # noqa: E712
        )
        .with_for_update()
    )
    if exclude_user_id is not None:
        stmt = stmt.where(col(User.id) != exclude_user_id)
    return len(session.exec(stmt).all())


def acquire_superuser_set_lock(session: Session) -> SecurityPolicy:
    """Acquire the portable superuser-set mutation lock (3.5.3, step 1).

    ``SELECT ... FOR UPDATE`` on the singleton ``security_policy`` row. In
    production the Expand migration seeds that row; this defensively seeds it if
    absent (first run / unit-test metadata schema) and re-locks it, so the lock
    is always held on return. On SQLite ``FOR UPDATE`` is a no-op — the real
    contention behavior is certified on the engine matrix
    (``tests/integration/database/``, ``TEST-DB-01``).
    """
    policy = session.exec(
        select(SecurityPolicy)
        .where(col(SecurityPolicy.policy_key) == SUPERUSER_SET_POLICY_KEY)
        .with_for_update()
    ).first()
    if policy is None:
        policy = SecurityPolicy(
            policy_key=SUPERUSER_SET_POLICY_KEY,
            revision=0,
            updated_at=datetime.now(timezone.utc),
        )
        session.add(policy)
        session.flush()
        policy = session.exec(
            select(SecurityPolicy)
            .where(col(SecurityPolicy.policy_key) == SUPERUSER_SET_POLICY_KEY)
            .with_for_update()
        ).first()
    return policy  # type: ignore[return-value]


def _bump_policy_revision(policy: SecurityPolicy) -> None:
    """Advance the monotonic set-mutation revision under the held lock."""
    policy.revision += 1
    policy.updated_at = datetime.now(timezone.utc)


def _is_promotion(previous_role: RoleType, intended_role: RoleType) -> bool:
    """Whether *intended_role* is strictly higher than *previous_role*."""
    return intended_role != previous_role and has_minimum_role(
        intended_role, previous_role
    )


def _lock_user_row(session: Session, user: User) -> None:
    """Lock the target user row ``FOR UPDATE`` and refresh it (policy → user).

    ``populate_existing`` reloads *user* from the locked row, so every decision
    taken after the lock — the combined-change comparison, the
    last-superuser check, the generation bump — reads the committed state, not
    the copy the route loaded before the lock (S1B, N39).
    """
    session.exec(
        select(User)
        .where(col(User.id) == user.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()


def _requests_credential_change(user_in: UserUpdate) -> bool:
    """Whether the update carries an email or a password (a credential write)."""
    return user_in.email is not None or user_in.password is not None


def reject_combined_credential_change(db_user: User, user_in: UserUpdate) -> None:
    """Refuse an update that would change the email and set a password.

    *user_in*'s email is already normalized by its schema; the comparison is
    the same one that decides an applied email change below, so an echoed
    unchanged email with a password is accepted. The route runs it as a fast
    fail; :func:`change_user_authorization` runs it again against the locked
    row, where it is authoritative.
    """
    email_changes = user_in.email is not None and user_in.email != db_user.email
    if email_changes and user_in.password is not None:
        raise CombinedCredentialChange("email_password_change_combined")


@dataclass(frozen=True)
class _UpdateIntent:
    """The classified intent of one admin user update.

    Separates *what the payload asked for* (which fields it actually set) from
    *what the post-mutation state would be*, both captured before the update is
    applied. Every guard below then reads one named predicate instead of
    re-deriving the same booleans from ``fields`` at each decision point.
    """

    role_requested: bool
    active_requested: bool
    previous_role: RoleType
    previous_active: bool
    intended_role: RoleType
    intended_active: bool

    @property
    def affects_set(self) -> bool:
        """Whether this update can change active-canonical-superuser membership."""
        return self.role_requested or self.active_requested

    @property
    def activation_changed(self) -> bool:
        """Whether ``is_active`` actually flips (a no-op re-send does not count)."""
        return self.active_requested and self.intended_active != self.previous_active

    @property
    def deactivated(self) -> bool:
        """Whether this update takes an active account inactive (3.11)."""
        return (
            self.active_requested and self.previous_active and not self.intended_active
        )


def _resolve_update_intent(db_user: User, user_in: UserUpdate) -> _UpdateIntent:
    """Classify an admin update against the target's current state.

    ``exclude_unset`` distinguishes "not supplied" from "supplied as null", so an
    omitted field leaves the corresponding ``previous_*`` value as the intent.
    """
    fields = user_in.model_dump(exclude_unset=True)
    role_requested = fields.get("role") is not None
    active_requested = "is_active" in fields and fields["is_active"] is not None
    return _UpdateIntent(
        role_requested=role_requested,
        active_requested=active_requested,
        previous_role=db_user.role,
        previous_active=db_user.is_active,
        intended_role=fields["role"] if role_requested else db_user.role,
        intended_active=fields["is_active"] if active_requested else db_user.is_active,
    )


def _reject_self_promotion(
    *, actor_id: object, db_user: User, intent: _UpdateIntent
) -> None:
    """Role-administration matrix: an actor may never raise their own role (3.10)."""
    if (
        intent.role_requested
        and actor_id == db_user.id
        and _is_promotion(intent.previous_role, intent.intended_role)
    ):
        raise SelfPromotionError("self_promotion_forbidden")


def _enforce_last_superuser_invariant(
    session: Session, db_user: User, intent: _UpdateIntent
) -> None:
    """Reject a mutation that would empty the active canonical-superuser set.

    Only meaningful for a target that is currently in the set and would leave it;
    must be called with the superuser-set lock already held so the count cannot
    change between here and the mutation (3.5.3).
    """
    if not is_active_canonical_superuser(db_user):
        return
    if _would_be_active_canonical_superuser(
        intent.intended_role, intent.intended_active
    ):
        return
    if count_active_canonical_superusers(session, exclude_user_id=db_user.id) == 0:
        raise LastSuperuserError("last_superuser_required")


def change_user_authorization(
    *,
    session: Session,
    actor_id: object,
    actor_role: RoleType,
    db_user: User,
    user_in: UserUpdate,
) -> AuthorizationChangeResult:
    """Apply an admin user update as the route-owned superuser-set transaction.

    Handles role and/or ``is_active`` changes (plus any allowlisted profile
    fields) atomically: the last-superuser invariant and the role-administration
    matrix are enforced under the lock, the generation is bumped, sessions
    revoked, and the revocation side effects enqueued to the durable outbox on any
    authorization transition, and the owner's API keys are revoked on
    deactivation — all committed once. An applied email change counts as such a
    transition and also clears ``email_verified`` (S1A). A new ``password`` is
    applied through the password mutation service (A4): it is refused for a
    non-PASSWORD account (``PasswordNotAllowed``, nothing written) and, when
    applied, counts as a transition too. An update carrying an email or a
    password takes the user-row lock and re-reads the row; one that would change
    the email **and** set a password is refused (``CombinedCredentialChange``,
    nothing written) against that locked row (S1B). Any other profile update
    takes no lock and revokes nothing. Returns an :class:`AuthorizationChangeResult` carrying the
    refreshed user, its current generation, and whether revocation was enqueued.

    A single ``edit`` privileged-action audit row is written **in this
    transaction** for the mutated (non-owned) user record — ``actor_role`` comes
    from the authenticated principal, never client input — so the mutation can
    never commit without its forensic record (Phase 7).
    """
    intent = _resolve_update_intent(db_user, user_in)
    _reject_self_promotion(actor_id=actor_id, db_user=db_user, intent=intent)

    policy: Optional[SecurityPolicy] = None
    if intent.affects_set:
        policy = acquire_superuser_set_lock(session)
    if intent.affects_set or _requests_credential_change(user_in):
        # Credential writes take the user-row lock too (S1B, N39), in the same
        # order as role changes (superuser-set lock first, when needed). The
        # lock refreshes the row, so the intent is re-read from it.
        _lock_user_row(session, db_user)
        intent = _resolve_update_intent(db_user, user_in)
        _reject_self_promotion(actor_id=actor_id, db_user=db_user, intent=intent)
    if intent.affects_set:
        _enforce_last_superuser_invariant(session, db_user, intent)
    # Authoritative under the row lock: compared with the locked row's email
    # right before mutating, so a concurrent email change is seen.
    reject_combined_credential_change(db_user, user_in)

    previous_email = db_user.email
    password_changed = user_in.password is not None
    if user_in.password is not None:
        # The stored provider decides, never the client-supplied ``provider``.
        apply_new_password(db_user, user_in.password)
    outcome = UserController.apply_user_update(db_user=db_user, user_in=user_in)
    if intent.active_requested:
        db_user.is_active = intent.intended_active
    # An applied email change is an identity change (S1A, N17): the new
    # address is unverified and every session issued for the old one is revoked.
    email_changed = db_user.email != previous_email
    if email_changed:
        db_user.email_verified = False

    authorization_changed = (
        outcome.role_changed
        or intent.activation_changed
        or email_changed
        or password_changed
    )

    enqueued: list[RevocationOutbox] = []
    if authorization_changed:
        enqueued = revoke_and_enqueue_authorization_change(session, db_user)
    if intent.deactivated:
        ApiKeyService.revoke_all_user_keys_in_tx(session, db_user.id)

    session.add(db_user)
    if policy is not None and authorization_changed:
        _bump_policy_revision(policy)
    # One durable edit audit row, atomic with the mutation (Phase 7). The actor's
    # role is the authenticated principal's, and the user is its own owner.
    record_privileged_action(
        session,
        actor_user_id=actor_id,  # type: ignore[arg-type]
        actor_role=actor_role,
        action=AuditAction.EDIT,
        table_name=User.__tablename__,
        row_pk=db_user.id,
        target_owner_id=db_user.id,
    )
    session.commit()
    session.refresh(db_user)

    if authorization_changed:
        record_enqueued_metrics(enqueued)
    if password_changed:
        log_password_changed(db_user, actor_id=actor_id)
    return AuthorizationChangeResult(
        user=db_user,
        auth_generation=db_user.auth_generation,
        revocation_enqueued=authorization_changed,
    )


def delete_user_account(
    *,
    session: Session,
    actor_id: object,
    actor_role: RoleType,
    db_user: User,
    block_google_identity: bool = False,
) -> None:
    """Hard-delete a user as the route-owned superuser-set transaction (3.5.3).

    Acquires the lock, enforces the last-superuser invariant, writes the durable
    deletion tombstone, revokes the user's sessions, enqueues the revocation
    side effects (Redis blacklist + user-wide v2 event) to the durable outbox at
    the terminal generation, deletes the row (cascading its API keys and
    remaining sessions), bumps the policy revision, and commits once.
    Self-deletion is permitted subject only to the last-superuser rule (3.10);
    the durable tombstone makes every token ever minted for the subject revoked
    (3.5.1). Self-service and admin deletion both run this one transaction
    (``D-j``).

    ``block_google_identity`` is the admin decision to ban: for a GOOGLE
    account it also records a block marker for its Google ``sub``, so the
    identity cannot provision a new account until an audited unblock. A user
    deleting their own account passes ``False`` and may come back.

    A single ``delete`` privileged-action audit row is written **in this
    transaction**, capturing the target's id/owner **before** the row is removed
    (the audit has no FK to the user, so it outlives the deletion, 3.5.1). The
    ``actor_role`` comes from the authenticated principal, never client input.
    """
    policy = acquire_superuser_set_lock(session)
    _lock_user_row(session, db_user)
    if is_active_canonical_superuser(db_user):
        if count_active_canonical_superusers(session, exclude_user_id=db_user.id) == 0:
            raise LastSuperuserError("last_superuser_required")

    # Capture the target identifiers before the row is removed, then record the
    # audit row in the same transaction as the delete (Phase 7).
    record_privileged_action(
        session,
        actor_user_id=actor_id,  # type: ignore[arg-type]
        actor_role=actor_role,
        action=AuditAction.DELETE,
        table_name=User.__tablename__,
        row_pk=db_user.id,
        target_owner_id=db_user.id,
    )
    tombstone = GenerationController.write_deletion_tombstone(
        session=session, user=db_user
    )
    targets, _ = SessionController.capture_and_delete_user_sessions(session, db_user.id)
    enqueued = OutboxController.enqueue_role_change_effects(
        session,
        user_id=db_user.id,
        auth_generation=tombstone.terminal_generation,
        targets=targets,
    )
    if (
        block_google_identity
        and db_user.provider == AuthProviderType.GOOGLE
        and db_user.oauth_user_id
    ):
        IdentityBlockController.block(
            session,
            provider=AuthProviderType.GOOGLE,
            subject=db_user.oauth_user_id,
            user_id=db_user.id,
        )
    session.delete(db_user)
    _bump_policy_revision(policy)
    session.commit()
    record_enqueued_metrics(enqueued)
