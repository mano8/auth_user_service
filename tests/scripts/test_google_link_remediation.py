"""Tests for the audited implicit-Google-link remediation CLI (S1A).

The CLI is a thin wrapper: it checks the mode's confirmation token, opens a
session, delegates to ``GoogleLinkRemediationController.run``, and logs the
actor, reason, scope, ids, and counts. The revocation itself is covered by
``tests/services/test_google_link_remediation.py`` and
``tests/security/test_api_key_revocation.py``.
"""

import uuid
from unittest.mock import MagicMock, patch

import pytest

from auth_user_service.scripts import google_link_remediation as cli
from auth_user_service.services.google_link_remediation import (
    RemediationResult,
    RemediationScope,
)

_AUDIT = ["--actor", "ops", "--reason", "S1 rollout"]


def _run(argv: list[str], result: RemediationResult | None = None):
    result = result or RemediationResult(
        scope=RemediationScope.REPORTED, user_ids=(), revoked_session_count=0
    )
    with (
        patch.object(cli, "Session", return_value=MagicMock()),
        patch.object(
            cli.GoogleLinkRemediationController, "run", return_value=result
        ) as run,
    ):
        return cli.main(argv), run


@pytest.mark.parametrize(
    "scope,token,expected",
    [
        (None, "REVOKE-GOOGLE-LINKED-SESSIONS", RemediationScope.REPORTED),
        ("reported", "REVOKE-GOOGLE-LINKED-SESSIONS", RemediationScope.REPORTED),
        ("all-sessions", "REVOKE-ALL-SESSIONS", RemediationScope.ALL_SESSIONS),
    ],
)
def test_matching_token_runs_the_scope(scope, token, expected) -> None:
    argv = (["--scope", scope] if scope else []) + ["--confirm", token, *_AUDIT]

    code, run = _run(argv)

    assert code == 0
    assert run.call_args.args[1] is expected


@pytest.mark.parametrize(
    "scope,token",
    [
        ("reported", "REVOKE-ALL-SESSIONS"),
        ("all-sessions", "REVOKE-GOOGLE-LINKED-SESSIONS"),
        ("reported", "yes"),
    ],
)
def test_wrong_token_refuses_without_touching_the_database(scope, token) -> None:
    code, run = _run(["--scope", scope, "--confirm", token, *_AUDIT])

    assert code == 2
    run.assert_not_called()


_WITH_KEYS = ["--scope", "all-sessions", "--include-api-keys", "--confirm"]


@pytest.mark.parametrize(
    "argv,include_api_keys,after_user_id",
    [
        (
            [*_WITH_KEYS, "REVOKE-ALL-SESSIONS-AND-API-KEYS"],
            True,
            None,
        ),
        (
            ["--scope", "all-sessions", "--confirm", "REVOKE-ALL-SESSIONS"],
            False,
            None,
        ),
        (
            [
                *["--scope", "all-sessions", "--confirm", "REVOKE-ALL-SESSIONS"],
                *["--after-user-id", str(uuid.UUID(int=7))],
            ],
            False,
            uuid.UUID(int=7),
        ),
    ],
)
def test_options_reach_the_service(argv, include_api_keys, after_user_id) -> None:
    code, run = _run([*argv, *_AUDIT])

    assert code == 0
    assert run.call_args.kwargs["include_api_keys"] is include_api_keys
    assert run.call_args.kwargs["after_user_id"] == after_user_id


@pytest.mark.parametrize(
    "argv",
    [
        # Revoking keys fleet-wide needs its own token.
        [*_WITH_KEYS, "REVOKE-ALL-SESSIONS"],
        # ...which does not unlock the keep-the-keys mode either.
        [
            "--scope",
            "all-sessions",
            "--confirm",
            "REVOKE-ALL-SESSIONS-AND-API-KEYS",
        ],
        ["--include-api-keys", "--confirm", "REVOKE-GOOGLE-LINKED-SESSIONS"],
        [
            "--after-user-id",
            str(uuid.UUID(int=7)),
            "--confirm",
            "REVOKE-GOOGLE-LINKED-SESSIONS",
        ],
    ],
)
def test_misused_options_refuse_without_touching_the_database(argv) -> None:
    code, run = _run([*argv, *_AUDIT])

    assert code == 2
    run.assert_not_called()


def test_a_malformed_resume_id_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as exc:
        _run(
            [
                *["--scope", "all-sessions", "--confirm", "REVOKE-ALL-SESSIONS"],
                *["--after-user-id", "not-a-uuid", *_AUDIT],
            ]
        )
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "argv,included",
    [
        # 'reported' always revokes its accounts' keys.
        (["--confirm", "REVOKE-GOOGLE-LINKED-SESSIONS"], True),
        (["--scope", "all-sessions", "--confirm", "REVOKE-ALL-SESSIONS"], False),
        ([*_WITH_KEYS, "REVOKE-ALL-SESSIONS-AND-API-KEYS"], True),
    ],
)
def test_batch_and_summary_logs_carry_the_audit_fields(caplog, argv, included) -> None:
    first, last = uuid.uuid4(), uuid.uuid4()
    result = RemediationResult(
        scope=RemediationScope.ALL_SESSIONS,
        user_ids=(first, last),
        revoked_session_count=3,
        revoked_api_key_count=4,
    )

    def run(session, scope, *, on_batch, **kwargs):
        on_batch(result)
        return result

    with (
        patch.object(cli, "Session", return_value=MagicMock()),
        patch.object(cli.GoogleLinkRemediationController, "run", side_effect=run),
        caplog.at_level("INFO", logger=cli.logger.name),
    ):
        assert cli.main([*argv, *_AUDIT]) == 0

    batch, summary = (r.getMessage() for r in caplog.records)
    for line in (batch, summary):
        assert "actor=ops reason=S1 rollout" in line
        assert f"include_api_keys={included}" in line
        assert "account_count=2 revoked_session_count=3" in line
        assert "revoked_api_key_count=4" in line
    assert "outcome=batch" in batch
    assert f"last_user_id={last}" in batch
    assert str(first) in batch
    assert "outcome=revoked" in summary
    assert str(first) not in summary
