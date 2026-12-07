"""Users routes"""

import uuid
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, status
from sqlmodel import func, select
from auth_user_service.services.users import UserController
from auth_user_service.services.password import (
    CREDENTIAL_OPERATIONS_REFUSED_DETAIL,
    PasswordNotAllowed,
)
from auth_user_service.services.actor_lock import (
    NOT_ENOUGH_PRIVILEGES_DETAIL,
    ActorNotAuthorized,
)
from auth_user_service.services.freshness import (
    SESSION_REVOKED_DETAIL,
    StaleCredential,
)
from auth_user_service.services.role_admin import (
    CombinedCredentialChange,
    EmailAlreadyRegistered,
    LastSuperuserError,
    SelfPromotionError,
    TargetUserNotFound,
    change_user_authorization,
    create_user_as_superuser,
    delete_user_account,
    reject_combined_credential_change,
)
from auth_user_service.core.deps import (
    CurrentUser,
    CurrentUserFresh,
    SessionDep,
    get_current_active_superuser,
)
from auth_sdk_m8.authorization import has_superuser_privileges
from auth_sdk_m8.models.shared import Message
from auth_user_service.db_models.users import (
    User,
    UserAdminCreate,
    UserAuthorizationUpdate,
    UserCreate,
    UserPublic,
    UserRegister,
    UsersPublic,
    UserUpdate,
)
from auth_sdk_m8.controllers.base import BaseController
from auth_sdk_m8.schemas.user_events import UserDeletedEvent
from auth_user_service.core.exceptions import handle_route_exception
from auth_user_service.events import EVENT_USER_DELETED, emit

# pylint: disable=not-callable, broad-exception-caught

router = APIRouter(prefix="/users", tags=["users"])


def _raise_for_actor(ex: Exception) -> None:
    """Map a refusal decided on the locked actor row (S1D) to its status.

    Returns without raising when *ex* is not such a refusal, so the caller
    falls through to its generic handler.
    """
    if isinstance(ex, StaleCredential):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=SESSION_REVOKED_DETAIL
        ) from ex
    if isinstance(ex, ActorNotAuthorized):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=NOT_ENOUGH_PRIVILEGES_DETAIL
        ) from ex


@router.get(
    "/",
    dependencies=[Depends(get_current_active_superuser)],
    response_model=UsersPublic,
    responses=BaseController.get_error_responses(),
)
def read_users(session: SessionDep, skip: int = 0, limit: int = 100) -> Any:
    """
    Retrieve users.
    """
    try:
        count_statement = select(func.count()).select_from(User)
        count = session.exec(count_statement).one()

        statement = select(User).offset(skip).limit(limit)
        users = session.exec(statement).all()

        return UsersPublic(
            data=[UserPublic.model_validate(row) for row in users],
            count=count,
        )
    except Exception as ex:
        return handle_route_exception(ex=ex, session=session)


@router.post(
    "/new_user/",
    dependencies=[Depends(get_current_active_superuser)],
    response_model=UserPublic,
    responses=BaseController.get_error_responses(),
)
def create_new_user_with_password(
    *, session: SessionDep, current_user: CurrentUserFresh, user_in: UserAdminCreate
) -> Any:
    """
    Create new user.

    A superadmin creating another user is a privileged mutation of non-owned
    data: the new row and its ``add`` audit row are committed together in one
    transaction (Phase 7), so the create can never land without its audit record.
    The actor's token is re-decided under the actor's row lock and the locked
    row must still be a superadmin (S1D): a stale token answers ``401``, a
    demoted actor ``403``, and nothing is written.
    """
    try:
        return create_user_as_superuser(
            session=session, actor=current_user.evidence(), user_create=user_in
        )
    except EmailAlreadyRegistered as ex:
        raise HTTPException(
            status_code=400,
            detail="The user with this email already exists in the system.",
        ) from ex
    except Exception as ex:
        _raise_for_actor(ex)
        return handle_route_exception(ex=ex, session=session)


@router.post(
    "/signup/",
    dependencies=[Depends(get_current_active_superuser)],
    response_model=UserPublic,
    responses=BaseController.get_error_responses(),
)
def register_user(
    session: SessionDep, current_user: CurrentUserFresh, user_in: UserRegister
) -> Any:
    """
    Create new user without the need to be logged in.

    Superadmin-gated (see the route dependency), so this too is a privileged
    creation of non-owned data: the new row and its ``add`` audit row commit
    together in one transaction (Phase 7), re-decided under the actor's row
    lock (S1D).
    """
    try:
        return create_user_as_superuser(
            session=session,
            actor=current_user.evidence(),
            user_create=UserCreate.model_validate(user_in),
        )
    except EmailAlreadyRegistered as ex:
        raise HTTPException(
            status_code=400,
            detail="The user with this email already exists in the system",
        ) from ex
    except Exception as ex:
        _raise_for_actor(ex)
        return handle_route_exception(ex=ex, session=session)


@router.get(
    "/get/{user_id}/",
    dependencies=[Depends(get_current_active_superuser)],
    response_model=UserPublic,
    responses=BaseController.get_error_responses(),
)
def read_user_by_id(
    user_id: uuid.UUID, session: SessionDep, current_user: CurrentUser
) -> Any:
    """
    Get a specific user by id.
    """
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id != current_user.id and not has_superuser_privileges(
        current_user.role, current_user.is_superuser
    ):
        raise HTTPException(
            status_code=403,
            detail="The user doesn't have enough privileges",
        )
    return user


@router.patch(
    "/update/{user_id}/",
    dependencies=[Depends(get_current_active_superuser)],
    response_model=UserAuthorizationUpdate,
    responses=BaseController.get_error_responses(),
)
def update_current_user(
    *,
    session: SessionDep,
    current_user: CurrentUserFresh,
    user_id: uuid.UUID,
    user_in: UserUpdate,
) -> Any:
    """
    Update a user.

    Role and activation changes run through the route-owned superuser-set
    transaction (``services.role_admin``): the last-superuser invariant and the
    no-self-promotion rule are enforced under the lock, sessions are revoked on
    any authorization transition, and the owner's API keys are revoked on
    deactivation, an applied email change, or a password set (S1E).
    The revocation side effects are enqueued to the durable outbox in the same
    transaction; the response returns ``200`` with the updated user plus
    ``auth_generation`` and ``revocation_enqueued`` once it commits (3.5.2).
    A new ``password`` goes through the password mutation service: refused
    (``403``) for an account that does not sign in with a password, and
    applied as a transition that revokes every session (A4). The email and the
    password never change in one request: an update that would change the
    email and sets a password answers ``400 email_password_change_combined``
    and applies nothing; an echoed unchanged email is accepted (S1B). The
    actor's token is re-decided under the row lock the update commits with,
    and the locked actor row — not the token's claims — authorizes it (S1D).
    """
    try:
        db_user = session.get(User, user_id)
        if not db_user:
            raise HTTPException(
                status_code=404,
                detail="The user with this id does not exist in the system",
            )
        # Fast fail before any lock, write, audit row, or revocation. The
        # authoritative check runs again under the row lock in the service.
        reject_combined_credential_change(db_user, user_in)
        if user_in.email:
            existing_user = UserController.get_user_by_email(
                session=session, email=user_in.email
            )
            if existing_user and existing_user.id != user_id:
                raise HTTPException(
                    status_code=409, detail="User with this email already exists"
                )

        result = change_user_authorization(
            session=session,
            actor=current_user.evidence(),
            db_user=db_user,
            user_in=user_in,
        )
        return UserAuthorizationUpdate(
            **UserPublic.model_validate(result.user).model_dump(),
            auth_generation=result.auth_generation,
            revocation_enqueued=result.revocation_enqueued,
        )
    except CombinedCredentialChange as ex:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="email_password_change_combined",
        ) from ex
    except SelfPromotionError as ex:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="A user may not raise their own role",
        ) from ex
    except LastSuperuserError as ex:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="last_superuser_required",
        ) from ex
    except PasswordNotAllowed as ex:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=CREDENTIAL_OPERATIONS_REFUSED_DETAIL,
        ) from ex
    except TargetUserNotFound as ex:
        raise HTTPException(
            status_code=404,
            detail="The user with this id does not exist in the system",
        ) from ex
    except Exception as ex:
        _raise_for_actor(ex)
        return handle_route_exception(ex=ex, session=session)


@router.delete(
    "/delete/{user_id}/",
    dependencies=[Depends(get_current_active_superuser)],
    responses=BaseController.get_error_responses(),
)
def delete_user(
    session: SessionDep, current_user: CurrentUserFresh, user_id: uuid.UUID
) -> Message:
    """
    Delete a user.

    Runs through the route-owned superuser-set transaction: the last-superuser
    invariant is enforced under the lock and a durable deletion tombstone is
    written so introspection treats every token ever minted for the subject as
    revoked (3.5.1). Self-deletion is permitted subject only to the last-superuser
    rule (3.10). The actor's token is re-decided under the lock, and the locked
    actor row authorizes the deletion (S1D).
    """
    try:
        # Deleting someone else is an operator decision to ban: a GOOGLE
        # account's identity is blocked until an audited unblock (D-j).
        delete_user_account(
            session=session,
            actor=current_user.evidence(),
            target_id=user_id,
            block_google_identity=user_id != current_user.id,
        )
        # Best-effort push so consumers drop any cached state for the deleted
        # user; the account is already gone from the DB regardless of delivery.
        emit(EVENT_USER_DELETED, UserDeletedEvent(user_id=str(user_id)).model_dump())
        return Message(message="User deleted successfully")
    except TargetUserNotFound as ex:
        raise HTTPException(status_code=404, detail="User not found") from ex
    except LastSuperuserError as ex:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="last_superuser_required",
        ) from ex
    except Exception as ex:
        _raise_for_actor(ex)
        return handle_route_exception(ex=ex, session=session)
