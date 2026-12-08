"""
Configuration settings for the FastAPI application.
This module loads environment settings securely and applies best practices.
"""

import logging
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    PrivateAttr,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import SettingsConfigDict
from auth_sdk_m8.utils.paths import find_dotenv
from auth_sdk_m8.core.config import CommonSettings
from auth_sdk_m8.observability.settings import ObservabilitySettingsMixin
from auth_sdk_m8.schemas.auth import ASYMMETRIC_ALGORITHMS
from auth_sdk_m8.security.consumer_auth import MAX_DIGESTS_PER_CLIENT
from auth_user_service.core.key_ids import derive_kid, public_key_kind
from auth_user_service.core.trusted_proxies import (
    DEFAULT_TRUSTED_PROXY_IPS,
    IPNetwork,
    parse_trusted_proxy_networks,
)
# pylint: disable=invalid-name, import-outside-toplevel

_logger = logging.getLogger(__name__)


class ConsumerCredentialConfig(BaseModel):
    """One per-consumer private-API credential, as supplied via configuration.

    Used by the Phase 9.1 issuer side (``PRIVATE_API_CONSUMERS``): the issuer
    replaces the single shared ``PRIVATE_API_SECRET`` with a map of consumer ids
    → scoped per-consumer secrets. ``secret`` is either the plaintext bootstrap
    secret (dev convenience) or the portable ``sha256$<salt_hex>$<digest_hex>``
    encoded form (production — hashed at rest, never plaintext on disk); the
    loader auto-detects which by the ``sha256$`` prefix. ``scopes`` are
    deny-by-default — a consumer is refused every private operation until granted
    one (``introspection`` / ``api-key-introspection`` / ``event-stream`` /
    ``user-create``, or a custom string). ``api-key-introspection`` is the
    dedicated §3.12 grant, never implied by ``introspection``, and the consumer
    id holding it **is** the API-key audience — see the README's *Provisioning
    the ``API_KEY_INTROSPECTION`` scope* runbook before granting or rotating it.

    ``secret`` may also be a **list of two** distinct secrets — the current one
    and the next one — for a rotation overlap (auth-sdk-m8 3.3.0,
    ``MAX_DIGESTS_PER_CLIENT``): either authenticates the same consumer id, so
    the secret is rotated in place with no ``401``/``503`` window and the id's
    API-key audience bindings are untouched. Each entry is auto-detected
    independently. An empty list, more than two, or a repeated value is refused
    at startup. See :mod:`auth_user_service.core.consumer_registry`.
    """

    model_config = ConfigDict(extra="forbid")

    secret: SecretStr | list[SecretStr]
    scopes: list[str] = Field(default_factory=list)

    @field_validator("secret")
    @classmethod
    def _secret_overlap_bounds(
        cls, value: SecretStr | list[SecretStr]
    ) -> SecretStr | list[SecretStr]:
        """Hold one secret, or a list of 1-2 distinct ones (a rotation overlap)."""
        if isinstance(value, SecretStr):
            return value
        if not 1 <= len(value) <= MAX_DIGESTS_PER_CLIENT:
            raise ValueError(
                f"secret must hold between 1 and {MAX_DIGESTS_PER_CLIENT} "
                f"values, got {len(value)}"
            )
        raw = [item.get_secret_value() for item in value]
        if len(set(raw)) != len(raw):
            raise ValueError("secret repeats a value")
        return value

    def secret_values(self) -> tuple[str, ...]:
        """Return the configured secret(s) as plain strings, in order."""
        if isinstance(self.secret, SecretStr):
            return (self.secret.get_secret_value(),)
        return tuple(item.get_secret_value() for item in self.secret)


def _check_oauth_redirect_uri_shape(setting: str, uri: str, environment: str) -> None:
    """Refuse a provider callback URI a provider console would not register.

    It must be an absolute ``http(s)`` URL with a host and no fragment, and
    ``https`` outside ``ENVIRONMENT=local``: the provider sends the
    authorization code to it (S1, S1A; every provider, C4). *setting* is the
    setting's name, used in the message; the value is never echoed.
    """
    parsed = urlsplit(uri)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{setting} must be an absolute http(s) URL including a host")
    if parsed.fragment:
        raise ValueError(f"{setting} must not contain a fragment")
    if parsed.scheme != "https" and environment != "local":
        raise ValueError(f"{setting} must use https unless ENVIRONMENT=local")


def _check_google_redirect_uri_shape(uri: str, environment: str) -> None:
    """Google's :func:`_check_oauth_redirect_uri_shape` (the pre-C4 name)."""
    _check_oauth_redirect_uri_shape("GOOGLE_OAUTH_REDIRECT_URI", uri, environment)


def check_oauth_provider_settings(
    *,
    prefix: str,
    label: str,
    client_id: object,
    client_secret: object,
    redirect_uri: str,
    environment: str,
    callback_example: str,
) -> bool:
    """Validate one provider's ``<PREFIX>_*`` settings; return whether it is enabled.

    The rule every provider follows (C4, item 6): ``<PREFIX>_CLIENT_ID`` and
    ``<PREFIX>_CLIENT_SECRET`` are set together or not at all; once set, the
    fixed ``<PREFIX>_OAUTH_REDIRECT_URI`` is mandatory (a callback URI is never
    derived from the request host) and has the shape
    :func:`_check_oauth_redirect_uri_shape` requires. A half-set provider fails
    startup. Messages name settings, never a credential value.

    Args:
        prefix: The settings prefix, e.g. ``"GOOGLE"``.
        label: The provider's display name, e.g. ``"Google"``.
        client_id: The client id setting, ``None`` when unset.
        client_secret: The client secret setting, ``None`` when unset.
        redirect_uri: The callback URI setting, ``""`` when unset.
        environment: ``ENVIRONMENT``.
        callback_example: An example callback URI for the error message.

    Returns:
        ``True`` when the provider is fully configured, ``False`` when unset.

    Raises:
        ValueError: The provider is half-configured or its URI is malformed.
    """
    if client_id is None and client_secret is None:
        return False
    if client_id is None or client_secret is None:
        raise ValueError(
            f"{prefix}_CLIENT_ID and {prefix}_CLIENT_SECRET must be set together: "
            f"set both to enable {label} sign-in, or neither to disable it."
        )
    if not redirect_uri:
        raise ValueError(
            f"{prefix}_OAUTH_REDIRECT_URI is required when {prefix}_CLIENT_ID or "
            f"{prefix}_CLIENT_SECRET is set: the {label} callback URI is never "
            "derived from the request host. Set it to the exact callback "
            f"registered in {label} Console, e.g. {callback_example}"
        )
    _check_oauth_redirect_uri_shape(
        f"{prefix}_OAUTH_REDIRECT_URI", redirect_uri, environment
    )
    return True


class Settings(ObservabilitySettingsMixin, CommonSettings):
    """Settings for the auth_user_service: adds only new fields.

    Secret sourcing (the Docker/K8s ``<FIELD>_FILE`` convention) is inherited
    from :class:`auth_sdk_m8.core.config.CommonSettings` — this service does not
    re-implement it. For any field ``FOO`` (service-declared *or* inherited), if
    ``FOO_FILE`` points at a readable file its stripped contents become the value
    of ``FOO``, outranking a plaintext ``.env``/env value (init kwargs still win).
    The production overlay relies on this to mount runtime secrets under
    ``/run/secrets/*`` instead of inlining them. Locked in by
    ``tests/security/test_config_file_secrets.py`` (plan item 6.1)."""

    # Override env file directory if necessary
    ENV_FILE_DIR = Path(__file__).resolve().parent

    # Pydantic v2 config must be a plain class attribute (no annotation)
    model_config = SettingsConfigDict(
        env_file=find_dotenv(ENV_FILE_DIR),
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="forbid",
    )

    # Extend validation lists
    required_fields = CommonSettings.required_fields
    secret_fields = CommonSettings.secret_fields + [
        "FIRST_SUPERUSER",
        "FIRST_SUPERUSER_PASSWORD",
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "PRIVATE_API_SECRET",
        "SESSION_SECRET",
        "TOKENS_ENCRYPTION_KEY",
        "TOKENS_ENCRYPTION_KEY_OLD",
        "METRICS_SCRAPE_CREDENTIAL",
        "HEALTH_DETAIL_CREDENTIAL",
        # Holds per-consumer bootstrap secrets (plaintext or hashed); keep it out
        # of the debug dump. The strength/changethis validators skip it safely
        # (it is a mapping, not a SecretStr).
        "PRIVATE_API_CONSUMERS",
    ]
    passwords = CommonSettings.passwords + ["FIRST_SUPERUSER_PASSWORD"]
    secret_keys = CommonSettings.secret_keys + [
        "PRIVATE_API_SECRET",
        "SESSION_SECRET",
        "TOKENS_ENCRYPTION_KEY",
        # Strength-validated only when set (None is skipped); the previous key is
        # itself a real secret, so it must clear the same bar as the current one.
        "TOKENS_ENCRYPTION_KEY_OLD",
    ]
    TABLES_PREFIX: str = "auth"

    # Number of trusted reverse-proxy hops in front of this service.
    # Used to select the real client IP from X-Forwarded-For by taking
    # xff[-TRUSTED_PROXY_COUNT] (Nth entry from the right, 1-indexed, since
    # Traefik appends the peer IP). Must be >= 0.
    # Set to 1 when a single Traefik instance sits in front.
    TRUSTED_PROXY_COUNT: int = 1

    @field_validator("TRUSTED_PROXY_COUNT")
    @classmethod
    def _validate_proxy_count(cls, v: int) -> int:
        if v < 0:
            raise ValueError("TRUSTED_PROXY_COUNT must be >= 0")
        return v

    # Addresses (CIDRs or single IPs, comma-separated) of the reverse proxies
    # whose forwarded headers are trusted (S1B, N54/N120). The **raw TCP peer**
    # decides: X-Forwarded-For / X-Forwarded-Proto are read only when the
    # connecting peer is inside one of these networks; any other peer is the
    # client itself. The default is the start script's former uvicorn
    # ``--forwarded-allow-ips`` default, and an empty value keeps meaning that
    # default. ``*`` is refused: it would let any peer choose its own address.
    # TRUSTED_PROXY_COUNT and TRUSTED_PROXY_IPS must describe the same chain.
    TRUSTED_PROXY_IPS: str = DEFAULT_TRUSTED_PROXY_IPS

    @field_validator("TRUSTED_PROXY_IPS", mode="before")
    @classmethod
    def _validate_trusted_proxy_ips(cls, v: object) -> str:
        if v is None:
            return DEFAULT_TRUSTED_PROXY_IPS
        if not isinstance(v, str):
            raise ValueError("TRUSTED_PROXY_IPS must be a comma-separated string")
        return ",".join(str(n) for n in parse_trusted_proxy_networks(v))

    @property
    def trusted_proxy_networks(self) -> tuple[IPNetwork, ...]:
        """The parsed :attr:`TRUSTED_PROXY_IPS` networks."""
        return parse_trusted_proxy_networks(self.TRUSTED_PROXY_IPS)

    # Coarse per-source-IP login cap, shared across all accounts. Catches a
    # credential-spray that rotates the username every attempt (which evades
    # the per-email LOGIN_RATE_LIMIT_REQUESTS counter). Set higher than the
    # per-email limit to tolerate shared NAT / office egress IPs. Reuses the
    # per-email window (LOGIN_RATE_LIMIT_WINDOW_MINUTES). Defined here rather
    # than in the shared SDK so this hardening ships without an SDK release.
    LOGIN_IP_RATE_LIMIT_REQUESTS: int = Field(50, ge=1, le=100000)

    # ── Auth event stream (fa-auth SSE bridge) ───────────────────────────────
    # fa-auth bridges its own auth-state events (session revoked / user deleted)
    # to backend consumers over an authenticated SSE stream on the existing
    # private API. Push is a best-effort cache-eviction accelerator — the JTI
    # blacklist (jti-status) remains the revocation authority — so a disabled or
    # unreachable stream never changes correctness. Payloads are HMAC-signed with
    # the shared EVENT_SIGNING_KEY (reused, already boot-required).
    EVENT_STREAM_ENABLED: bool = True
    # Ring-buffer depth for Last-Event-ID resume. A reconnecting consumer whose
    # last id is still buffered replays exactly the missed events; once evicted
    # the server signals an unresumable gap and the consumer flushes its caches.
    EVENT_STREAM_BUFFER_SIZE: int = Field(256, ge=1, le=100000)
    # Heartbeat comment frame interval (seconds). Keeps the connection alive
    # through reverse proxies and lets a consumer detect a dead stream. Must be
    # comfortably below the consumer read timeout.
    EVENT_STREAM_HEARTBEAT_SECONDS: float = Field(15.0, gt=0, le=300)
    # Per-connection outbound queue depth before a slow consumer is disconnected
    # (it reconnects and resumes/flushes). Never blocks the emitting request.
    EVENT_STREAM_MAX_QUEUE: int = Field(64, ge=1, le=100000)

    # ── Revocation outbox worker (3.5.2) ────────────────────────────────────
    # Role-change revocation side effects (Redis blacklist + user-wide v2 event)
    # are committed as durable outbox rows atomically with the DB revocation, then
    # drained here with at-least-once delivery. The DB delete is already the
    # authoritative revocation (3.5.4), so a disabled/lagging worker only slows
    # cache eviction — it never changes correctness.
    OUTBOX_WORKER_ENABLED: bool = True
    # How often the in-process drain loop wakes to claim and deliver a batch.
    OUTBOX_DRAIN_INTERVAL_SECONDS: float = Field(1.0, gt=0, le=3600)
    # Max rows claimed per drain (FOR UPDATE SKIP LOCKED).
    OUTBOX_BATCH_SIZE: int = Field(50, ge=1, le=10000)
    # Lease duration on a claimed row; an expired lease is re-claimable so a
    # crashed worker's in-flight rows recover without an alternative claim path.
    OUTBOX_LEASE_SECONDS: int = Field(30, ge=1, le=86400)
    # Delivery attempts before a row is dead-lettered (status='dead').
    OUTBOX_MAX_ATTEMPTS: int = Field(5, ge=1, le=100)
    # Exponential-backoff base and cap (seconds) between retries.
    OUTBOX_BACKOFF_BASE_SECONDS: float = Field(2.0, gt=0, le=3600)
    OUTBOX_BACKOFF_CAP_SECONDS: float = Field(300.0, gt=0, le=86400)
    # How long a completed row is retained (idempotency window) before reaping.
    OUTBOX_COMPLETED_RETENTION_SECONDS: int = Field(3600, ge=0, le=2592000)

    # ── Deletion-tombstone retention horizon (3.5.1) ────────────────────────
    # A deletion tombstone must outlive every artefact that could still replay a
    # deleted subject's authorization. The issuer derives the token-lifetime and
    # outbox-retention parts of that horizon itself; this setting declares the
    # part it cannot observe — how long a *consumer* may still hold a positive
    # cache entry for the subject or replay a session-revoked event about it.
    # Set it to the longest consumer revocation-cache TTL / event-replay window
    # across the deployment. It is a floor, never a ceiling: the effective
    # retention is the maximum of this value, the access-token TTL, the
    # refresh-session lifetime, and the completed-outbox retention.
    TOMBSTONE_CONSUMER_HORIZON_SECONDS: int = Field(3600, ge=0, le=2592000)

    # ── Privileged-action audit retention purge (Phase 7) ───────────────────
    # The append-only privileged_action_audit table's only removal path: a
    # superadmin-gated bulk delete of rows older than a chosen window
    # (1w/1m/3m/6m/1y). This floor is the minimum retention window the purge
    # will honour; a request for a shorter window is rejected unless an
    # operator explicitly lowers this setting (config opt-in), never per-call.
    AUDIT_PURGE_MIN_RETENTION_SECONDS: int = Field(90 * 86400, ge=0, le=3155760000)
    # Rows claimed per delete batch (FOR UPDATE SKIP LOCKED), mirroring the
    # outbox worker's batching so a large purge never holds one long-lived
    # transaction/lock over the whole table.
    AUDIT_PURGE_BATCH_SIZE: int = Field(500, ge=1, le=10000)

    # Optional static scoped credential for scraping {API_PREFIX}/metrics (1.4).
    # Metrics are internal-only by default — the network boundary (internal
    # entrypoint) is the control and this stays unset. Set it only when metrics
    # must cross a less-trusted boundary: requests must then present
    # ``Authorization: Bearer <credential>`` (constant-time match via
    # auth_sdk_m8.security.guards.make_scrape_credential_guard), mapping onto
    # Prometheus ``authorization`` in scrape_configs. Deliberately a long-lived
    # static credential — short-TTL tokens are awkward for a scraper.
    METRICS_SCRAPE_CREDENTIAL: Optional[SecretStr] = None

    # Dedicated credential for the deep-/health detail gate (plan item 9.3).
    # When set, the X-Internal-Token header is matched against this value
    # (constant-time via make_internal_token_authorizer) to reveal the full
    # infrastructure detail body; anonymous callers always get a shallow
    # {"status":...} only. When unset the gate fails closed — no detail body
    # is ever revealed regardless of any presented token.
    # Must be a separate secret from PRIVATE_API_SECRET (the validator rejects
    # reuse); rotate independently without touching the private-API consumer
    # credentials. HEALTH_DETAIL_FILE is also supported for Docker/K8s secrets.
    HEALTH_DETAIL_CREDENTIAL: Optional[SecretStr] = None

    @model_validator(mode="after")
    def _assert_no_operational_secret_reuse(self) -> "Settings":
        """Fail closed if an operational credential reuses PRIVATE_API_SECRET."""
        private = self.PRIVATE_API_SECRET.get_secret_value()
        if (
            self.HEALTH_DETAIL_CREDENTIAL is not None
            and self.HEALTH_DETAIL_CREDENTIAL.get_secret_value() == private
        ):
            raise ValueError(
                "HEALTH_DETAIL_CREDENTIAL must not equal PRIVATE_API_SECRET — "
                "operational credentials must be separately rotatable (plan 9.3)"
            )
        if (
            self.METRICS_SCRAPE_CREDENTIAL is not None
            and self.METRICS_SCRAPE_CREDENTIAL.get_secret_value() == private
        ):
            raise ValueError(
                "METRICS_SCRAPE_CREDENTIAL must not equal PRIVATE_API_SECRET — "
                "operational credentials must be separately rotatable (plan 9.3)"
            )
        return self

    @model_validator(mode="after")
    def _require_consumers_in_prod_strict(self) -> "Settings":
        """Fail startup when production or strict mode has an empty PRIVATE_API_CONSUMERS.

        The legacy single-secret private-API gate is retired (v1.0.0). With no
        per-consumer registry, every /private/* call fails closed (401) and the
        service-token exchange is unavailable. In development this is a loud
        misconfiguration warning; in production/strict it is a deployment fault
        that must prevent startup (plan 11.2a).

        Permitted modes:
        - ENVIRONMENT != "production" AND STRICT_PRODUCTION_MODE=False AND
          AUTH_STRICT_MODE=False → warning at runtime, no startup failure.
        - Any production/strict condition → startup raises here.
        """
        is_prod_or_strict = (
            self.ENVIRONMENT == "production"
            or self.STRICT_PRODUCTION_MODE
            or self.AUTH_STRICT_MODE
        )
        if is_prod_or_strict and not self.PRIVATE_API_CONSUMERS:
            raise ValueError(
                "PRIVATE_API_CONSUMERS is required in production/strict mode "
                "(ENVIRONMENT=production, STRICT_PRODUCTION_MODE=true, or "
                "AUTH_STRICT_MODE=true). Mount the registry via "
                "PRIVATE_API_CONSUMERS_FILE=/run/secrets/private_api_consumers.json "
                "or set PRIVATE_API_CONSUMERS directly. "
                "Without this every /private/* call is rejected (401) and the "
                "service-token exchange is unavailable — this is a deployment fault, "
                "not a safe runtime mode."
            )
        return self

    @model_validator(mode="after")
    def _require_google_redirect_uri(self) -> "Settings":
        """Fail startup when Google credentials are set without a fixed callback URI.

        The Google callback URI used to fall back to ``request.url_for``, which
        builds it from the client-controlled ``Host`` header. It now comes from
        configuration only (S1), so any Google credential makes
        ``GOOGLE_OAUTH_REDIRECT_URI`` mandatory, and it must be an absolute
        ``http(s)`` URL with a host and no fragment (the form Google Console
        registers). Outside ``ENVIRONMENT=local`` it must be ``https`` (S1A,
        N23): Google sends the authorization code to it. The two credentials are
        only meaningful together, so one without the other is refused too. The
        message names the setting, never a credential value.
        """
        check_oauth_provider_settings(
            prefix="GOOGLE",
            label="Google",
            client_id=self.GOOGLE_CLIENT_ID,
            client_secret=self.GOOGLE_CLIENT_SECRET,
            redirect_uri=self.GOOGLE_OAUTH_REDIRECT_URI,
            environment=self.ENVIRONMENT,
            callback_example=(
                "https://auth.example.com/api/v1/oauth/google/callback/ (or the "
                "deprecated https://auth.example.com/api/v1/google-auth/oauth-callback/)"
            ),
        )
        return self

    # API key rate limiting defaults (0 = disabled for that period)
    # API_KEY_STRICT_RATE_LIMIT is an explicit opt-in, but production/strict
    # deployments inherit strict behaviour regardless — see
    # effective_api_key_strict_rate_limit below (plan 11.3).
    API_KEY_STRICT_RATE_LIMIT: bool = False
    API_KEY_DEFAULT_LIMIT_MINUTE: int = 60
    API_KEY_DEFAULT_LIMIT_HOUR: int = 1_000
    API_KEY_DEFAULT_LIMIT_DAY: int = 10_000
    API_KEY_DEFAULT_LIMIT_MONTH: int = 200_000
    API_KEY_MAX_PER_USER: int = 10
    # Maximum introspection audiences bindable to a single API key (APIKEY-AUD-01,
    # §3.12). Bounds the blast radius of one key across services; operational
    # guidance still recommends one key per integration.
    API_KEY_MAX_AUDIENCES: int = Field(3, ge=1, le=50)

    # ── Dead-key retention purge (APIKEY-LIFECYCLE-01, Phase 7 addendum) ────
    # A revoked or expired ApiKey row is never removed except via ON DELETE
    # CASCADE from a deleted owner, so dead rows (and their api_key_audiences/
    # RateLimit children) accumulate indefinitely. This floor is a dedicated
    # minimum-retention window — separate from AUDIT_PURGE_MIN_RETENTION_SECONDS
    # so the two horizons tune independently — below which the purge rejects a
    # requested window unless an operator explicitly lowers this setting.
    API_KEY_PURGE_MIN_RETENTION_SECONDS: int = Field(90 * 86400, ge=0, le=3155760000)
    # Rows claimed per delete batch (FOR UPDATE SKIP LOCKED), mirroring the
    # audit-table purge's batching so a large sweep never holds one long-lived
    # lock over the key table.
    API_KEY_PURGE_BATCH_SIZE: int = Field(500, ge=1, le=10000)

    # Per-consumer anti-abuse ceiling for POST /private/v1/api-keys/introspect
    # (§3.12 step 3), consumed on every authenticated attempt — separate from and
    # in addition to the introspected key's own functional quota. A fixed
    # per-minute window keyed by the authenticated consumer id bounds how fast a
    # single (compromised or buggy) internal consumer can probe keys, without
    # ever touching the per-key counters. Observed with bounded labels only (the
    # consumer id is a small registry-bounded set — never a JTI/key hash/user id).
    API_KEY_INTROSPECTION_ANTIABUSE_PER_MINUTE: int = Field(600, ge=1, le=1_000_000)

    @property
    def effective_api_key_strict_rate_limit(self) -> bool:
        """Whether API-key verification must fail closed when Redis is unavailable.

        API-key rate limiting is a Redis-backed abuse control. When Redis is
        down a valid key would otherwise be admitted with no minute/hour/day
        ceiling. Strict behaviour refuses the key with 503 instead. It is active
        when explicitly opted in via ``API_KEY_STRICT_RATE_LIMIT`` **or** implied
        by any production/strict posture — ``AUTH_STRICT_MODE`` (which forces
        every Redis-dependent control fail-closed), ``ENVIRONMENT=production`` or
        ``STRICT_PRODUCTION_MODE``. Only non-production, non-strict development
        stays fail-open, and that admission is logged as unsafe (plan 11.3).
        """
        return (
            self.API_KEY_STRICT_RATE_LIMIT
            or self.AUTH_STRICT_MODE
            or self.ENVIRONMENT == "production"
            or self.STRICT_PRODUCTION_MODE
        )

    # Declare only service-specific fields
    FIRST_SUPERUSER: EmailStr
    FIRST_SUPERUSER_PASSWORD: SecretStr
    GOOGLE_CLIENT_ID: Optional[SecretStr] = None
    GOOGLE_CLIENT_SECRET: Optional[SecretStr] = None
    # Fixed backend callback URI — must match Google Console exactly.
    # Never auto-generated from request host to prevent host-spoofing; required
    # whenever a Google credential is set (``_require_google_redirect_uri``).
    GOOGLE_OAUTH_REDIRECT_URI: str = ""
    PRIVATE_API_SECRET: SecretStr
    # ── Per-consumer private-API credentials (Phase 9.1, issuer side) ─────────
    # Map of consumer id → {secret, scopes}. This is now the **only** private-API
    # auth model: each consumer presents X-Internal-Client + X-Internal-Token (or a
    # short-TTL service token) and is authorized only for the scopes it was granted
    # (deny-by-default), bounding the blast radius to one consumer. The legacy
    # single shared PRIVATE_API_SECRET gate has been **retired** (v1.0.0): when this
    # map is empty every /private/* call fails closed (401) and the service-token
    # exchange is disabled (404) — startup logs the misconfiguration. It must be set
    # for any inter-service traffic. PRIVATE_API_SECRET stays required: it signs the
    # short-TTL service tokens minted at {API_PREFIX}/private/v1/service-token and
    # backs /health detail-gating + /metrics (1.4). Supply as a JSON object, e.g.
    #   PRIVATE_API_CONSUMERS='{"media-service":{"secret":"sha256$..","scopes":["introspection"]}}'
    # During a secret rotation an entry's "secret" may be a list of two (current
    # and next, auth-sdk-m8 3.3.0): either authenticates the same consumer id, so
    # the rotation has no 401/503 window. More than two is refused at startup.
    PRIVATE_API_CONSUMERS: dict[str, ConsumerCredentialConfig] = Field(
        default_factory=dict
    )
    # Lifetime (seconds) of a minted short-TTL scoped service token. Rotation
    # comes from the short TTL; the per-consumer bootstrap secret rotates rarely.
    SERVICE_TOKEN_TTL_SECONDS: int = Field(300, ge=30, le=3600)
    # Dedicated signing key for the Starlette session cookie. Kept separate
    # from TOKENS_ENCRYPTION_KEY (key separation): rotating the session key
    # must not invalidate encrypted external tokens, and vice versa.
    # NOTE on SESSION_SECRET rotation (plan item 6.2-pre decision): the Starlette
    # SessionMiddleware exposes a single ``secret_key`` with no native key-list, so
    # SESSION_SECRET has no dual-key fallback. The decision is to **accept the
    # bounded re-auth window** rather than ship a custom fallback-capable signer:
    # the session cookie's ``max_age=3600`` (main.py) caps the blast radius of a
    # rotation to ≤1h of stale cookies (holders simply re-authenticate). The 6.2
    # rotation playbook documents SESSION_SECRET as a single-key rotation with this
    # ≤1h re-auth window; no code change is required here.
    SESSION_SECRET: SecretStr
    TOKENS_ENCRYPTION_KEY: SecretStr
    # Previous TOKENS_ENCRYPTION_KEY, set only during a no-downtime key rotation
    # (plan item 6.2-pre). When present, external OAuth tokens persisted under the
    # old key remain decryptable via the SecurityHelper MultiFernet new→old
    # fallback while new writes use TOKENS_ENCRYPTION_KEY. Remove it once every
    # stored token has been re-encrypted under (or has expired past) the new key.
    TOKENS_ENCRYPTION_KEY_OLD: Optional[SecretStr] = None

    # ── JWKS key binding (2.1.0, audit J1) ───────────────────────────────────
    # BREAKING: an ``ACCESS_KEY_ID`` that is not the DER fingerprint of the key
    # it labels now refuses to boot. Before 2.1.0 it was free text with no
    # cryptographic relationship to the mounted key, so regenerating the keypair
    # without rewriting the label served a *different* public key under the
    # *same* kid — which is exactly the symptom that opened this audit. Nothing
    # detected it: no validator, no warning, no health assertion.
    #
    # Emergency break-glass only: downgrade that startup failure to a warning so
    # a deployment that is already unbound can still be brought up while it is
    # re-provisioned. It leaves consumers caching a key under a kid that does not
    # identify it. Scheduled for removal in 3.0.0 — do not build on it.
    ACCESS_KEY_ID_ALLOW_UNBOUND: bool = False

    # ── Dual-key JWKS overlap window (2.1.0, audit J3) ───────────────────────
    # The previous public key, kept published for verification while tokens
    # signed under it are still alive. Set during a no-downtime keypair
    # rotation and removed once the last old-key access token has expired.
    #
    # Same dual-key idiom as REFRESH_SECRET_KEY_OLD and TOKENS_ENCRYPTION_KEY_OLD,
    # with one asymmetry: this key is **verification-only**. Signing always uses
    # ACCESS_PRIVATE_KEY, and there is deliberately no ACCESS_PRIVATE_KEY_OLD —
    # the old private key has no remaining job and must not stay mounted.
    #
    # Before 2.1.0 the endpoint published exactly one JWK, so every rotation was
    # a hard cutover bounded by the consumer's JWKS cache TTL.
    ACCESS_PUBLIC_KEY_OLD_FILE: Optional[str] = None
    # Kid for the old key. Optional — derived from the old key when unset, which
    # is the safe default; when set it is validated against that key exactly as
    # ACCESS_KEY_ID is validated against the current one.
    ACCESS_KEY_ID_OLD: Optional[str] = None

    # Internal — populated by _load_old_public_key_file from the path above,
    # mirroring CommonSettings._load_pem_files. Not settable via environment.
    _access_public_key_old: Optional[str] = PrivateAttr(default=None)

    # Set by _validate_access_key_id_binding when the break-glass flag suppressed
    # a real binding failure, so main.py's _startup_checks can re-log it once
    # application logging is configured (a validator warning is emitted at import
    # time and is easy to miss).
    _access_key_id_binding_warning: Optional[str] = PrivateAttr(default=None)

    @property
    def ACCESS_PUBLIC_KEY_OLD(self) -> Optional[str]:
        """Previous RSA/EC public key loaded from ACCESS_PUBLIC_KEY_OLD_FILE."""
        return self._access_public_key_old

    @property
    def access_key_id_binding_warning(self) -> Optional[str]:
        """Message describing a break-glass-suppressed kid binding failure."""
        return self._access_key_id_binding_warning

    @model_validator(mode="after")
    def _load_old_public_key_file(self) -> "Settings":
        """Load the previous public key PEM, mirroring ``_load_pem_files``.

        Defined before :meth:`_validate_access_key_id_binding` so the loaded PEM
        is available to it — model validators run in definition order.
        """
        if self.ACCESS_PUBLIC_KEY_OLD_FILE:
            path = Path(self.ACCESS_PUBLIC_KEY_OLD_FILE)
            if not path.is_file():
                raise ValueError(
                    f"ACCESS_PUBLIC_KEY_OLD_FILE not found: {path}. Unset it to "
                    "close the rotation overlap window."
                )
            self._access_public_key_old = path.read_text().strip()
        return self

    def _reject_old_key_pair_under_symmetric(self, algo: str) -> None:
        """Reject a rotation overlap pair configured on an HS256 deployment."""
        if self.ACCESS_PUBLIC_KEY_OLD or self.ACCESS_KEY_ID_OLD:
            raise ValueError(
                "ACCESS_PUBLIC_KEY_OLD_FILE / ACCESS_KEY_ID_OLD are only "
                f"meaningful for asymmetric algorithms, but "
                f"ACCESS_TOKEN_ALGORITHM={algo} publishes no key set. Unset "
                "them."
            )

    def _reject_structural_old_key_errors(
        self, algo: str, old_pem: Optional[str]
    ) -> None:
        """Reject rotation overlap pairs that could never publish a valid JWKS.

        These are new in ``2.1.0``, so no deployment can already be in one of
        these states and the break-glass flag deliberately does not cover them.
        """
        if self.ACCESS_KEY_ID_OLD and not old_pem:
            raise ValueError(
                "ACCESS_KEY_ID_OLD is set without ACCESS_PUBLIC_KEY_OLD_FILE, so "
                "the kid it names is never published. Set both to open a "
                "rotation overlap window, or neither to close it."
            )
        if not old_pem:
            return

        expected_kind = "EC" if algo.startswith("ES") else "RSA"
        old_kind = public_key_kind(old_pem)
        if old_kind != expected_kind:
            raise ValueError(
                "ACCESS_PUBLIC_KEY_OLD_FILE holds a "
                f"{old_kind} key, but "
                f"ACCESS_TOKEN_ALGORITHM={algo} publishes {expected_kind} "
                "keys. A rotation overlap window cannot span key types — "
                "cut over to the new algorithm with a single key instead."
            )

        # A second JWK under the same kid is the very defect this release
        # closes, so it can never be published — with or without break-glass.
        public_pem = self.ACCESS_PUBLIC_KEY
        if public_pem and derive_kid(public_pem) == derive_kid(old_pem):
            raise ValueError(
                "ACCESS_PUBLIC_KEY_OLD_FILE and ACCESS_PUBLIC_KEY_FILE hold the "
                "same key, which would publish two JWKs under one kid. Point "
                "ACCESS_PUBLIC_KEY_OLD_FILE at the *previous* key, or unset it "
                "to close the rotation overlap window."
            )

    def _kid_binding_problems(self, old_pem: Optional[str]) -> list[str]:
        """Describe every published kid that is not its own key's fingerprint.

        Both values in each message are public labels — a kid appears in JWKS
        and in every JWT header — so naming them discloses no key material.
        """
        problems: list[str] = []

        public_pem = self.ACCESS_PUBLIC_KEY
        configured = (self.ACCESS_KEY_ID or "").strip()
        if public_pem and configured:
            expected = derive_kid(public_pem)
            if configured != expected:
                problems.append(
                    f"ACCESS_KEY_ID={configured} is not bound to the configured "
                    "signing key: it must be that key's DER fingerprint, which "
                    f"is {expected}. A kid that does not identify the key it "
                    "labels lets a keypair regeneration serve a different public "
                    "key under an unchanged kid, and consumers cache the stale "
                    "one until their JWKS TTL expires. Re-provision with "
                    "examples/docker_compose/shared/scripts/init-keys.sh, which "
                    "writes the keypair and ACCESS_KEY_ID together, or set "
                    f"ACCESS_KEY_ID={expected}."
                )

        configured_old = (self.ACCESS_KEY_ID_OLD or "").strip()
        if old_pem and configured_old:
            expected_old = derive_kid(old_pem)
            if configured_old != expected_old:
                problems.append(
                    f"ACCESS_KEY_ID_OLD={configured_old} is not bound to "
                    "ACCESS_PUBLIC_KEY_OLD_FILE: it must be that key's DER "
                    f"fingerprint, which is {expected_old}. Tokens signed under "
                    "the previous key carry the fingerprint in their kid header "
                    "and would not match the JWK published for it."
                )

        return problems

    @model_validator(mode="after")
    def _validate_access_key_id_binding(self) -> "Settings":
        """Fail closed when a configured kid does not name the key it labels.

        Covers both published keys: ``ACCESS_KEY_ID`` against
        ``ACCESS_PUBLIC_KEY``, and — when a rotation overlap window is open —
        ``ACCESS_KEY_ID_OLD`` against ``ACCESS_PUBLIC_KEY_OLD``.

        Runs after ``CommonSettings._load_pem_files`` (base-class model
        validators are collected first) and after
        :meth:`_load_old_public_key_file`, so both PEMs are already loaded.

        Deliberately silent for three legitimate configurations:

        - symmetric (HS256) deployments, which publish no key and carry no kid;
        - any service holding no public key — a consumer that resolves keys over
          ``JWKS_URI`` has nothing local to bind against;
        - a kid left unset, where it *is* the derived fingerprint of the loaded
          key and cannot drift from it.

        Structural misconfigurations of the ``_OLD`` pair raise unconditionally
        (:meth:`_reject_structural_old_key_errors`); a kid that has merely
        drifted from its key (:meth:`_kid_binding_problems`) is the only failure
        the break-glass flag can downgrade.
        """
        algo = self.ACCESS_TOKEN_ALGORITHM
        old_pem = self.ACCESS_PUBLIC_KEY_OLD
        if algo not in ASYMMETRIC_ALGORITHMS:
            self._reject_old_key_pair_under_symmetric(algo)
            return self

        self._reject_structural_old_key_errors(algo, old_pem)

        problems = self._kid_binding_problems(old_pem)
        if not problems:
            return self

        message = " ".join(problems) + (
            " Emergency only: ACCESS_KEY_ID_ALLOW_UNBOUND=true downgrades this "
            "to a warning (removed in 3.0.0)."
        )
        if self.ACCESS_KEY_ID_ALLOW_UNBOUND:
            self._access_key_id_binding_warning = message
            _logger.warning("ACCESS_KEY_ID_ALLOW_UNBOUND=true — %s", message)
            return self
        raise ValueError(message)


try:
    settings = Settings()
except Exception as e:
    # Raise with a clear error message if validation fails.
    raise RuntimeError(f"Configuration validation error:\n {str(e)}") from e

if __name__ == "__main__":
    # For debugging, print out public settings without exposing secrets.
    public_settings = settings.model_dump()
    for field in settings.secret_fields:
        public_settings.pop(field, None)
    print(public_settings)
