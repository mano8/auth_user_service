"""
Module for security and authentication utilities.

This module provides functions for:
- Creating JWT access tokens with expiration.
- Creating JWT refresh tokens with unique JTI.
- Extracting the JTI from tokens.
- Hashing tokens for secure storage.
- Decoding refresh tokens (subject and JTI).
- Password hashing and verification.
"""

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional
import uuid

import bcrypt
import jwt
from cryptography.fernet import Fernet, MultiFernet

from auth_sdk_m8.schemas.auth import TokenMinimalData, TokenAccessData, TokenSecret
from auth_sdk_m8.core.security import ComSecurityHelper

from auth_user_service.core.session_claims import SessionClaims


class SecurityHelper(ComSecurityHelper):
    """
    A helper class for security-related operations, including token creation,
    hashing, and password verification.
    """

    @staticmethod
    def create_access_token(
        data: TokenAccessData,
        expires_delta: timedelta,
        secrets: TokenSecret,
        issuer: Optional[str] = None,
        audience: Optional[str] = None,
        kid: Optional[str] = None,
        session_claims: Optional[SessionClaims] = None,
    ) -> tuple[str, str]:
        """
        Create a JWT access token.

        Parameters:
            data (TokenAccessData):
                The payload data for the token.
            expires_delta (timedelta):
                The time duration after which the token expires.
            issuer: Optional ``iss`` claim embedded in the token.
            audience: Optional ``aud`` claim embedded in the token.
            kid: Optional key ID embedded in the JWT ``kid`` header.
                Required for JWKS-based key rotation with RS256/ES256.
            session_claims: Optional issuer ``gen``/``sid`` claims (S1D).

        Returns:
            str:
                The encoded JWT access token as a string.
        """
        now = datetime.now(timezone.utc)
        expire = now + expires_delta
        jti = str(uuid.uuid4())
        to_encode = data.model_dump()
        # iat/nbf are part of the SDK's strict() required-claims set, so the
        # issuer must embed them for self-issued tokens to validate under the
        # secure-by-default profile (TOKEN_STRICT_VALIDATION=true).
        to_encode.update(
            {"exp": expire, "iat": now, "nbf": now, "jti": jti, "type": "access"}
        )
        if session_claims is not None:
            to_encode.update(session_claims.as_token_claims())
        if issuer:
            to_encode["iss"] = issuer
        if audience:
            to_encode["aud"] = audience
        encoded_jwt = jwt.encode(
            to_encode,
            secrets.secret_key.get_secret_value(),
            algorithm=secrets.algorithm,
            headers={"kid": kid} if kid else None,
        )
        return encoded_jwt, jti

    @staticmethod
    def create_refresh_token(
        data: TokenMinimalData,
        expires_delta: timedelta,
        secrets: TokenSecret,
        jti: str | None = None,
        session_claims: Optional[SessionClaims] = None,
    ) -> tuple[str, str]:
        """
        Create a JWT refresh token.

        Parameters:
            subject (str | Any):
                The subject for the token, typically a user identifier.
            expires_delta (timedelta):
                The time duration after which the token expires.
            session_claims: Optional issuer ``gen``/``sid`` claims (S1D).

        Returns:
            str:
                The encoded JWT refresh token as a string.
        """
        expire = datetime.now(timezone.utc) + expires_delta
        if jti is None:
            jti = str(uuid.uuid4())
        to_encode = data.model_dump()
        to_encode.update({"exp": expire, "jti": jti, "type": "refresh"})
        if session_claims is not None:
            to_encode.update(session_claims.as_token_claims())
        encoded_jwt = jwt.encode(
            to_encode,
            secrets.secret_key.get_secret_value(),
            algorithm=secrets.algorithm,
        )
        return encoded_jwt, jti

    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        """
        Verify a plain text password against a hashed password.

        Parameters:
            plain_password (str):
                The plain text password to verify.
            hashed_password (str):
                The hashed password to compare against.

        Returns:
            bool:
                True if the plain password matches the hashed password,
                False otherwise.
        """
        try:
            return bcrypt.checkpw(
                plain_password.encode("utf-8"), hashed_password.encode("utf-8")
            )
        except ValueError:
            return False

    @staticmethod
    def _fernet(encryption_key: str) -> Fernet:
        """Derive a Fernet instance from the given key string via SHA-256."""
        raw = hashlib.sha256(encryption_key.encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(raw))

    @staticmethod
    def _multifernet(
        encryption_key: str, old_encryption_key: Optional[str] = None
    ) -> MultiFernet:
        """Build a ``MultiFernet`` for no-downtime ``TOKENS_ENCRYPTION_KEY`` rotation.

        Encryption always uses the **primary** (current) key — ``MultiFernet``
        encrypts with the first key in the list. Decryption tries the primary key
        first and falls back to ``old_encryption_key`` when supplied, so tokens
        persisted under the previous key stay decryptable while a rotation is in
        flight. Pass ``old_encryption_key=None`` (the steady state) for a
        single-key ``MultiFernet``. See plan item 6.2-pre.
        """
        keys = [SecurityHelper._fernet(encryption_key)]
        if old_encryption_key:
            keys.append(SecurityHelper._fernet(old_encryption_key))
        return MultiFernet(keys)

    @staticmethod
    def encrypt_token(
        token: str, encryption_key: str, old_encryption_key: Optional[str] = None
    ) -> str:
        """Encrypt a plaintext token for secure storage.

        ``old_encryption_key`` is accepted for call-site symmetry with
        :meth:`decrypt_token`; encryption always uses the current
        ``encryption_key`` (the primary ``MultiFernet`` key).
        """
        return (
            SecurityHelper._multifernet(encryption_key, old_encryption_key)
            .encrypt(token.encode("utf-8"))
            .decode("utf-8")
        )

    @staticmethod
    def decrypt_token(
        encrypted: str, encryption_key: str, old_encryption_key: Optional[str] = None
    ) -> str:
        """Decrypt a stored token back to plaintext.

        When ``old_encryption_key`` is supplied, a token encrypted under either
        the current or the previous key decrypts successfully (new→old fallback),
        enabling a no-downtime ``TOKENS_ENCRYPTION_KEY`` rotation.
        """
        return (
            SecurityHelper._multifernet(encryption_key, old_encryption_key)
            .decrypt(encrypted.encode("utf-8"))
            .decode("utf-8")
        )

    @staticmethod
    def get_password_hash(password: str) -> str:
        """
        Generate a hashed password from a plain text password.

        Parameters:
            password (str):
                The plain text password to hash.

        Returns:
            str:
                The generated hashed password.
        """
        salt = bcrypt.gensalt(rounds=12)
        return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")
