"""Build the per-consumer credential registry from configuration (Phase 9.1).

The issuer side of 9.1 replaces the single shared ``PRIVATE_API_SECRET`` with a
**map of consumer ids → hashed, scoped per-consumer secrets**. The verification
primitives (hashing, constant-time compare, no-enumeration lookup, scope
enforcement) live in :mod:`auth_sdk_m8.security.consumer_auth`; this module only
turns the service's ``PRIVATE_API_CONSUMERS`` setting into a ready
:class:`~auth_sdk_m8.security.consumer_auth.ConsumerCredentialRegistry`.

Each configured secret is loaded by auto-detecting its form:

- ``sha256$<salt_hex>$<digest_hex>`` → the hashed-at-rest production form, loaded
  via :meth:`ConsumerCredential.from_encoded` (no plaintext ever touches the
  process beyond config parse time);
- anything else → a plaintext bootstrap secret (dev convenience), hashed on load
  via :meth:`ConsumerCredential.create`.

An entry may list **two** secrets during a rotation overlap (auth-sdk-m8 3.3.0):
each is auto-detected on its own, and the pair becomes one credential holding
two digests (``next_digest``/``next_salt``), so either secret authenticates the
same consumer id. The registry still refuses a duplicate id, and
:attr:`ConsumerCredentialRegistry.overlapping_client_ids` names the consumers
whose overlap is still in place.

The built registry is cached per distinct configuration snapshot so the salted
digests are computed once, not per request; changing ``PRIVATE_API_CONSUMERS``
(e.g. in tests) yields a freshly built registry.
"""

from __future__ import annotations

import logging
from functools import lru_cache

from auth_sdk_m8.security.consumer_auth import (
    ConsumerCredential,
    ConsumerCredentialRegistry,
    ConsumerScope,
)

from auth_user_service.core.config import ConsumerCredentialConfig, settings

#: Prefix that marks a secret as the portable hashed form rather than plaintext.
_ENCODED_PREFIX = "sha256$"

#: One consumer as a hashable triple: (client_id, secrets, scope-tuple).
_ConsumerSnapshot = tuple[str, tuple[str, ...], tuple[str, ...]]


def _build_one(
    client_id: str, secret: str, scopes: tuple[str, ...]
) -> ConsumerCredential:
    """Build one credential, auto-detecting the hashed-at-rest vs plaintext form."""
    if secret.startswith(_ENCODED_PREFIX):
        return ConsumerCredential.from_encoded(client_id, secret, scopes)
    return ConsumerCredential.create(client_id, secret, scopes)


def _build_credential(
    client_id: str, values: tuple[str, ...], scopes: tuple[str, ...]
) -> ConsumerCredential:
    """Build one consumer's credential from one secret or a rotation pair."""
    first = _build_one(client_id, values[0], scopes)
    if len(values) == 1:
        return first
    second = _build_one(client_id, values[1], scopes)
    return ConsumerCredential(
        client_id=client_id,
        digest=first.digest,
        salt=first.salt,
        scopes=first.scopes,
        next_digest=second.digest,
        next_salt=second.salt,
    )


@lru_cache(maxsize=8)
def _build_registry(
    snapshot: tuple[_ConsumerSnapshot, ...],
) -> ConsumerCredentialRegistry | None:
    """Build (and cache) a registry from a hashable configuration *snapshot*."""
    if not snapshot:
        return None
    return ConsumerCredentialRegistry(
        _build_credential(client_id, values, scopes)
        for client_id, values, scopes in snapshot
    )


def _snapshot(
    consumers: dict[str, ConsumerCredentialConfig],
) -> tuple[_ConsumerSnapshot, ...]:
    """Render the consumers mapping as a hashable, order-stable snapshot key."""
    return tuple(
        (client_id, cfg.secret_values(), tuple(cfg.scopes))
        for client_id, cfg in sorted(consumers.items())
    )


def get_consumer_registry() -> ConsumerCredentialRegistry | None:
    """Return the configured registry, or ``None`` when no consumers are set.

    A registry signals the per-consumer model is active. ``None`` now signals a
    **misconfiguration** — the legacy single-``PRIVATE_API_SECRET`` gate has been
    retired, so callers (``require_private_scope``, the service-token exchange)
    fail closed / disable themselves when no ``PRIVATE_API_CONSUMERS`` are set.
    """
    return _build_registry(_snapshot(settings.PRIVATE_API_CONSUMERS))


def warn_rotation_overlaps(logger: logging.Logger) -> frozenset[str]:
    """Log, and return, the consumer ids that still hold two secrets.

    A two-secret entry is meant to live only for one rotation. One left in place
    keeps the previous secret valid, so startup names each such id (never a
    secret) until the operator removes the old value.
    """
    registry = get_consumer_registry()
    overlapping = registry.overlapping_client_ids if registry else frozenset()
    if overlapping:
        logger.warning(
            "STARTUP: PRIVATE_API_CONSUMERS holds a rotation overlap (two secrets) "
            "for %d consumer(s): %s. Remove the previous secret once each "
            "consumer has switched.",
            len(overlapping),
            ", ".join(sorted(overlapping)),
        )
    return overlapping


def get_introspection_audiences() -> frozenset[str]:
    """Return the consumer ids eligible to be an API-key audience (``APIKEY-AUD-01``).

    An audience is a registered consumer **explicitly granted** the dedicated
    ``api-key-introspection`` scope (§3.12). A key may only be bound to such
    consumers, so a leaked key cannot be introspected by one that was never
    permitted to. A consumer whose registration is removed (disabled) is simply
    absent from the map, so it ceases to be eligible.
    """
    scope = str(ConsumerScope.API_KEY_INTROSPECTION)
    return frozenset(
        client_id
        for client_id, cfg in settings.PRIVATE_API_CONSUMERS.items()
        if scope in cfg.scopes
    )
