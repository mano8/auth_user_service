# Changelog

All notable changes to `fa-auth-m8` are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

> Versions correspond to git tags. Earlier drafts carried two mis-numbered
> entries (`0.10.0`, `0.11.0`) that predated the `0.9.0` release by date; they
> have been folded back onto the real `0.8.x` line (`0.8.3`, `0.8.4`) so the
> history descends monotonically and matches the tags and the codebase (`0.9.6`).
> `2.0.1` and `2.0.2` (below) are reconstructed from Git history under
> `A32-changelog-version-parity` — both were tagged and released with no
> changelog entry; nothing here was invented past what the commits record.

---

## [2.5.0] - 2026-12-08

OAuth release. Google sign-in no longer sends an empty avatar or name to the
client, which made every first Google sign-in fail in the host (`S1FA`,
finding `N131`). OAuth is provider-neutral: adding a provider is one adapter,
its settings and its tests in this repository, with no SDK, `fastapi-m8`,
schema-enum, plugin or host release (`C4`, finding `N132`). No new provider
ships. Requires `auth-sdk-m8` `3.4.0`; the examples require `fastapi-m8`
`4.8.0`. `CONTRACT_VERSION` stays `"2.0"`: the new routes are additive and the
Google routes keep their behaviour. One revision per tracked compose migration
chain changes `auth_user.provider` to `VARCHAR(32)` and replaces
`UNIQUE(oauth_user_id)` with `UNIQUE(provider, oauth_user_id)`. It rewrites no
data and `2.4.0` still runs on it, so it can be applied ahead of the rollout.

### Fixed

- **Google sign-in no longer sends `""` as the avatar or name** (`N131`). The
  one-time auth-code payload built its user object with
  `(value or "")[:limit]`, so an account without an avatar (every account
  Google created) sent `"avatar": ""`, which the published `astro-auth-m8`
  exchange schema refuses as a URL. The user object now comes only from
  `auth-sdk-m8`'s `normalize_profile_fields`. A missing or empty name or avatar
  is `null`. An avatar that is not an absolute `https` URL of at most 255
  characters (`http` too under `ENVIRONMENT=local`) is `null`, never
  truncated. The name is cut at the 100-character column. The email is
  normalized, and a missing one fails before the code is stored.

### Added

- **Provider-neutral OAuth routes:** `GET /oauth/{provider}/login-url/`,
  `GET` and `POST /oauth/{provider}/callback/` (a `form_post` callback answers
  `303`), and `POST /oauth/exchange/`. The state, the PKCE verifier and the
  redirect target stay server-side, keyed by state; a state never crosses
  providers; code and state are bounded. An id with no enabled adapter is
  `404`. A failed sign-in of a provider other than Google redirects to
  `<redirect_target>#auth_error=oauth_signin_failed`.
- **`/meta` lists the enabled providers** in `oauth_providers` (e.g.
  `["google"]`), so a client renders one button per provider.
- **One identity model and adapter protocol**
  (`auth_user_service.services.oauth_providers`). `ExternalIdentity` is built
  only through `ExternalIdentity.build`:
  - the profile fields follow the `auth-sdk-m8` rules;
  - the subject is non-empty, at most 255 characters, and an integer becomes
    its decimal string;
  - `email_verified` is true only for `true` or `"true"`.

  Google runs on this protocol (`GoogleOAuthAdapter`) with unchanged
  behaviour; a Google answer without a name or picture now maps to `null`
  instead of failing validation.
- `check_oauth_provider_settings`: the settings rule every provider follows
  (client id and secret together, a fixed callback URI, `https` outside
  `local`; a half-set provider fails startup). Google's setting names and
  messages are unchanged.
- The refusal reason `email_missing`
  (`oauth_attempts_total{result="refused_email_missing"}`).

### Changed

- **Accounts bind per provider.** An OAuth account is found by
  `(provider, subject)` only: the same subject under two providers is two
  accounts. A second provider's verified email never enters the first
  provider's account, a password account, or another subject's account; it is
  refused, never linked. `S1`'s rules hold for every provider: an asserted,
  verified email is required, deletion blocks the identity, the email of an
  OAuth account cannot be changed, and the locked re-check applies.
- **Storage:** `auth_user.provider` is `VARCHAR(32)`, read and written as an
  open provider id (the upper-case id is stored as the enum stored it; a
  malformed id is refused on write). Revisions `47ba271c0e92`
  (`postgres_m8`), `94f44ff568fe` (`rs256_m8`), `9c8520e91cb4`
  (`quickstart_m8`) and `d7057baf42ad` (`metrics_m8`). Their downgrade refuses
  while any row holds a provider other than `PASSWORD`/`GOOGLE`, or one
  subject is bound under two providers. A stack that autogenerates its first
  revision at boot (`hardened_m8`) gets the column as a plain `VARCHAR(32)`:
  the generated revision imports no application code. Such a stack keeps the
  schema it generated at its first boot. `2.5.0` runs on a schema `2.4.0`
  generated (the provider enum and the old unique constraint), which holds
  `password` and `google` only.
- **Deprecated:** `/google-api/login-url/`, `/google-api/exchange/` and
  `/google-auth/oauth-callback/` remain as aliases of the generic routes with
  identical behaviour: the same details, `google_signin_failed`, and `503`
  when Google is not configured. They are marked deprecated in the OpenAPI
  schema and the route inventory.
- `oauth_attempts_total`: the `provider` label is the provider id.
- The `role_admin` parameter `block_google_identity` is renamed
  `block_oauth_identity`.
- `auth-sdk-m8` floor `>=3.4.0`, service lock `3.4.0`. Examples:
  `fastapi-m8` floor `>=4.8.0` (`fastapi_full`, `fastapi_minimal`, the
  database-integration workflow); the `fastapi_full` lock moves to
  `fastapi-m8` `4.8.0` and `auth-sdk-m8` `3.4.0`.
- **Compose stacks pinned to `tepochtli/fa-auth-m8:2.5.0`**: `hardened_m8`
  (base + `production`) and `vault_dev_m8`, with `README.md`, `DOCKERHUB.md`
  and the stack READMEs.

### Documentation

- README: the route table, an *OAuth providers* section (adding a provider),
  the identity-binding rules for every provider, and the metrics row. The env
  template comments name `/oauth/{provider}/login-url/` beside its alias.

---

## [2.4.0] - 2026-12-07

Account-security release: Google login is bound to the Google identity
and to the account state (`S1`, findings `N1` and `N2`), the gaps found
reviewing it are closed (`S1A`, findings `N3` re-auth part and `N16`–`N23`),
every password mutation revokes the account's sessions (`A4`, finding
`ACCT-G5`), and the follow-up fixes throttle re-authentication, make every
rate-limit counter expire, take the client IP from trusted proxies only, and
forbid changing the email and the password in one request (`S1B`, findings
`N25`, `N26`, `N39`, `N47`, `N54`, `N120`). Revocation then holds at the
issuer in every token mode, privileged changes are authorized from the stored
account, and logout ends its own session family (`S1D`, findings `N69`,
`N70`, `N89`, `N91`, `N100`). Credential changes and the remediation now
revoke API keys, key creation is serialized with them, and the fleet-wide
remediation reaches every account (`S1E`, findings `N71`, `N78`, `N79`).
Every session writer is serialized on the account's row lock, and Google
sign-in sets its cookies when the code is exchanged rather than on the callback
redirect (`S1F`, findings `N97`, `N98`). The API-key purge joins the sensitive
routes, every maintained stack trusts only its own proxy, the env templates
document every setting, and Google's refresh cookie matches the password
login's (`S1G`, findings `N125`–`N128`). No
route is added and `CONTRACT_VERSION` stays
`"2.0"`. `PATCH /profile/update/me/` gains one optional request field,
`current_password`. One table, `auth_identity_block`, and one nullable column,
`auth_client_session.session_family`, are added by additive revisions in each
tracked compose migration chain; nothing reads them before the new code runs,
so they can be applied ahead of the rollout.

### Security

- **A Google login can no longer enter an account just because the email
  matches** (`N1`). Up to `2.2.3` the callback looked up the account by the
  email Google asserted and ignored its `provider`, `oauth_user_id`, and
  Google's `email_verified` claim. Any Google identity asserting a PASSWORD
  account's email, the first superuser's included, got tokens and a session
  for that account. The account is now found only by
  `(provider=GOOGLE, oauth_user_id=<Google sub>)`. A new identity whose email
  another account already holds is refused. That covers a PASSWORD account
  and a Google account bound to a different `sub`. There is no implicit
  linking.
- **Google must assert `email_verified: true`** to create or enter an
  account. A missing claim is refused as well, instead of failing schema
  validation with a `500`.
- **Disabled accounts get no token or session from Google login** (`N2`).
  `is_active` was checked for password login only. The check now runs before
  anything is minted.
- **The Google callback URI comes from configuration only.** When
  `GOOGLE_OAUTH_REDIRECT_URI` was empty, the callback rebuilt it from the
  request's `Host` header through `request.url_for`, and `/google-api/login-url/`
  sent no `redirect_uri` at all. Both routes now answer `503` without it.
- **Sessions obtained through the old implicit link can be evicted** (`N16`).
  The new audited command `google_link_remediation` revokes them like a role
  change: generation bump, session rows deleted, and the durable outbox
  effects (Redis blacklist per access JTI, user-wide v2 session-revoked event
  for consumer caches). Run it right after deploying this release; see the
  README runbook. The default scope covers a lower bound of the affected
  accounts; `--scope all-sessions` is the only full-fleet guarantee.
- **Changing an email needs re-authentication** (`N3`, `N17`). On
  `PATCH /profile/update/me/`, a GOOGLE account can no longer change its email
  (`403`), and a PASSWORD account must send `current_password` (`400` when it
  is missing or wrong). The password is checked with constant work **before**
  the new address is looked up, so the `409` for an address in use no longer
  answers a caller without the password. Before, a stolen access token was
  enough to move the account to another address, and a Google account could
  squat an unused address whose real owner's Google sign-in was then refused.
- **An applied email change revokes** — self-service and admin
  (`PATCH /users/update/{user_id}/`) alike: `email_verified` becomes `false`,
  `auth_generation` is bumped, and every session is revoked with the durable
  outbox effects. The admin response reports `revocation_enqueued: true`.
- **Self-service deletion revokes like admin deletion** (`N19`).
  `DELETE /profile/delete/me/` deleted the row directly: no tombstone, no
  session revocation, no outbox effect, so consumer caches and stateless
  validators kept honoring the subject's tokens until they expired. Both paths
  now run one transaction: privileged-action audit row, tombstone, session
  revocation, durable outbox effects (new for admin deletion too), and the
  `user.deleted` event.
- **An administrator's deletion of a Google account bans its Google identity**
  (`N18`, decision `D-j`). Deletion removed the row, the tombstone is keyed by
  the old user id, and the next Google login provisioned a fresh account for
  the same `sub`. An admin deletion of another GOOGLE account now records a
  block keyed by the SHA-256 of `google:<sub>` (the `sub` itself is never
  stored), and that identity is refused (`refused_blocked`) until the audited
  `google_identity_unblock` command lifts it. A user who deletes their own
  account is not blocked and can sign in again as a new account; the old
  account's tokens stay revoked by its tombstone.
- **A failed Google token exchange no longer echoes its exception** (`N20`).
  `Token exchange failed: {ex}` and `Authentication error: {ex}` became fixed
  details; the exception type and the upstream status go to the server log
  only. A missing `id_token` keeps its own `400` instead of being rewrapped as
  a `500`.
- **A password change signs every session out** (`ACCT-G5`, decision `D-c`).
  `PATCH /profile/me/password/` replaced the hash and left every session and
  refresh token alive, so a thief holding a session kept it after the owner
  changed the password. The change now bumps `auth_generation`, revokes every
  session — the caller's included — and enqueues the durable outbox effects,
  in the same transaction as the new hash. It is logged as
  `event=password.changed user_id=<id> actor=self` (never the password or the
  hash).
- **An administrator's password set revokes too.** A `password` sent to
  `PATCH /users/update/{user_id}/` was hashed and saved with no generation bump
  and no revocation. It now counts as an authorization transition like a role
  or email change: the target's sessions are revoked, the response reports
  `revocation_enqueued: true`, and the existing `edit` audit row is written,
  plus an `event=password.changed … actor=admin actor_id=<id>` log line.
- **What "revokes every session" covers depends on `TOKEN_MODE`** (`N25`).
  For a password change, an email change, a role change, a deactivation, a
  deletion, and the remediation, the database revocation is immediate:
  `jti-status` denies the sessions at once, and so do the issuer's refresh and
  its sensitive routes, in every mode (below). In `hybrid` and `stateless`,
  the issuer's other routes still accept an issued access token until it
  expires (`ACCESS_TOKEN_EXPIRE_MINUTES`, default 30). `stateful` is required
  for immediate revocation everywhere.
- **The issuer refuses superseded access tokens in `stateful`** (`N69`). The
  issuer's `get_current_user` checked only the Redis JTI blacklist, which
  holds the access token of an account's latest login only: an account keeps
  one session row, and each login overwrites it. So an access token from an
  earlier login stayed valid on issuer routes after a password change or a
  remediation, though `jti-status` already refused it. Every
  issuer-authenticated request in `stateful` now applies the database decision
  `jti-status` uses, keyed by subject and JTI: the tombstone, the session row
  holding that JTI, an active owner whose stored role and flag are consistent,
  and the current `auth_generation`. A refused token answers
  `401 Session revoked`; an unreachable database answers `503`, never an
  acceptance. The Redis blacklist stays an accelerator, so a Redis outage does
  not weaken the decision. `jti-status` answers are unchanged.
- **Sensitive routes decide every token freshly, in every mode.** Password
  change, profile and email update, self-deletion, API-key creation, the admin
  API-key routes, admin user create (`/users/new_user/`, `/users/signup/`),
  update and delete, and the audit-log purge apply the `stateful` decision in
  `hybrid` too. In `stateless`, which keeps no session rows, they compare the
  token's new `gen` claim with the owner's current `auth_generation` and
  `is_active`; a token without `gen` is refused.
- **Refresh is bound to the account's generation in every mode** (`N70`). In
  `stateless` the refresh route checked no allowlist, lineage, or rotation, and
  the refresh token carried no generation, so a stolen refresh token kept
  minting successors after a password change or a reset. Access and refresh
  tokens now carry `gen`, and a refresh whose `gen` is not the owner's current
  generation is refused (`401 Session revoked or superseded`) in every mode.
- **Privileged changes are authorized from the stored account** (`N89`).
  A route's dependency check is check-then-act, and the admin decisions (the
  role matrix, self-promotion, the last-superuser rule, the audit `actor_role`)
  used the role from the token's claims. A superadmin request held after its
  dependency could commit a new superadmin after that superadmin's password
  change, remediation, or demotion. Every sensitive route that writes now
  re-decides its caller inside the transaction it commits: it locks the
  policy row when the superuser set can change, then every user row it needs
  in one statement ordered by id, then re-applies the decision above on the
  locked rows. The locked row's `role`, `is_superuser`, and `is_active` replace
  the token's claims for every decision and for the audit row. A stale caller
  gets `401`, a caller whose stored role no longer allows the change gets
  `403`, and nothing is written: no row, no audit row, no outbox effect. The
  audit-log purge re-decides before every batch. Admin session and API-key
  revocation are exempt; a stale caller can only remove access there.
- **Logout ends its own session family** (`N91`). Logout deleted the session
  row only where its JTI equalled the presented access JTI, so a refresh that
  rotated the row concurrently (another tab, a late response) left a live
  session after logout. Sessions now record a family, started at login and kept
  on every refresh (the `sid` claim), and logout deletes that family's row
  under the owner's row lock whatever its current JTI, then revokes its JTIs
  through the durable outbox. A newer login of the same account (another
  family) is untouched.
- **Logout no longer revokes another session's cookie** (`N100`). Logout
  revoked the access JTI and the cookie's refresh JTI independently, and
  discarded the cookie's subject, so a stale tab presenting an old access
  token beside a newer login's shared cookie revoked the newer session. The
  access token now decides whose family ends; a cookie of another account or
  another family is neither revoked nor cleared. A matching cookie ends with
  its family and is cleared.
- **A credential change revokes API keys** (`N71`). Keys were revoked only on
  deactivation, so a key created from a stolen session outlived the password
  change, the email change, and the remediation meant to evict the thief. A
  password change (self-service or administrator set), an applied email change
  (self-service or administrator), and `google_link_remediation --scope
  reported` now revoke every API key of the account, issuer-local and
  audience-bound alike, in the same transaction. A role change keeps them.
- **Key creation is serialized with those events** (`N78`). Creation takes the
  owner's row lock, re-decides the caller's token under it, and holds it to the
  commit, so a creation racing an event is refused or revoked, never left live.
  The creation and the credential change start their transaction at that lock.
  On MySQL and MariaDB, whose snapshot could otherwise predate it, this also
  stops concurrent creations from exceeding `API_KEY_MAX_PER_USER`, and a
  change that waited on a creation from failing with `503` on MariaDB.
- **The fleet-wide remediation reaches every account** (`N79`). It enumerated
  only accounts holding a session row, so it missed `stateless` token holders,
  signed-out accounts, and accounts that only use API keys. `--scope
  all-sessions` now bumps every account.
- **Logins are serialized with refresh, logout, and every revocation**
  (`N98`). An account keeps one session row. Refresh locked the account's row
  before rotating it, but password login and the Google callback wrote it with
  no lock. So a refresh could validate session A, a newer login commit
  session B, and the refresh then overwrite B with A's rotation. A password
  login also verified against a hash it had read before any lock, so it could
  commit a session after a concurrent password change. Every writer of the
  session row now locks the account's row first: password login, the Google
  callback, refresh, logout, the credential and role events, remediation,
  deletion, expired-session cleanup, and the administrator's and the Google
  token session routes. The live row is always the later writer's. The
  password check still runs before the lock, so login timing is unchanged.
  Under the lock the login proceeds only if the account is still active, still
  a password account, and still holds the checked hash at the same
  `auth_generation`. Otherwise it gets the wrong-password answer (`400`, the
  same detail), and the login rate-limit counter is not reset. The Google
  callback re-checks its binding under the lock as well (refusal reason
  `account_changed` when the account was deleted or rebound since it was
  resolved), and runs that section off the event loop.
- **Google sign-in sets its cookies when the code is exchanged** (`N97`). The
  callback set the `access_token` and `refresh_token` cookies on its top-level
  redirect, outside any ordering a client can apply, so a refresh of the
  previous session still in flight in another tab could overwrite the new
  cookie. The redirect now sets no cookie. The one-time code's payload (Redis,
  single use, 60 s) carries the refresh token as well, and `POST
  /google-api/exchange/` sets the refresh cookie on its own response.
- **Google sign-in's refresh cookie matches the password login's** (`N128`).
  The Google path set `refresh_token` with `SameSite=Lax`, where the password
  login and refresh use `Strict`, and also set an `access_token` cookie that no
  route reads, against the rule that an access token is never stored in a
  cookie. The exchange now sets only `refresh_token`, with `HttpOnly`,
  `SameSite=Strict`, `Secure` outside `local`, and the same `Max-Age`; the
  access token stays in the response body.
- **Re-authentication is throttled** (`N26`). `PATCH /profile/update/me/`
  (email change) and `PATCH /profile/me/password/` ran the `current_password`
  check unthrottled, so a stolen session could guess the password at hash
  speed. Each attempt is now pre-charged, before the hash, to two windows: 5
  per account and 20 per client IP per 15 minutes. Over either limit the
  route answers **`429`** and computes no hash, so concurrent wrong guesses
  cannot all reach it. A verified password resets the account window; the IP
  window is never reset. With Redis down, the throttle follows
  `RATE_LIMIT_FAILURE_MODE` (`503` when it fails closed).
- **Rate-limit counters always expire** (`N47`). The login (per email and per
  IP), refresh, Google exchange, superuser-probe, audit-log, audit-purge, and
  API-key-purge limiters charged their counters with `INCR`, then `EXPIRE` on
  the first hit: two round trips. A crash or a Redis error between them left a
  counter with no TTL, a permanent lockout, in every release since `2.2.3`. One
  Lua script, run by `EVAL` (which the compose ACLs already grant), now creates
  each key with its TTL before incrementing it, and gives a TTL to a key the
  old shape left without one. Thresholds and key names are unchanged.
- **Forwarded headers are trusted from real proxies only** (`N54`, `N120`).
  The login limiters took the client IP from `X-Forwarded-For` whatever the
  connecting peer, and uvicorn rewrote the Google exchange limiter's address
  with a rule of its own, which a client inside `172.16.0.0/12` could forge
  even through Traefik. Any container on the API's network, or the image run
  without its proxy, could rotate the header for a fresh per-IP budget. One
  middleware now resolves the address for every limiter and log line: the
  headers count only when the TCP peer is inside `TRUSTED_PROXY_IPS`, and the
  client is then the `TRUSTED_PROXY_COUNT`-th entry from the right. Uvicorn
  starts with `--no-proxy-headers`. **A deployment whose proxy is outside
  `172.16.0.0/12` must add the proxy's address to `TRUSTED_PROXY_IPS`, or every
  client shares the proxy's rate-limit budget.** The default still covers every
  Docker bridge network, so a container on the API's network stays a trusted
  peer until `TRUSTED_PROXY_IPS` is narrowed to the proxy's own address. Every
  maintained stack now does that: Traefik is pinned to `172.16.0.2`
  (`ipv4_address`; dynamic addresses come from `ip_range: 172.16.1.0/24`), and
  `auth.env` sets `TRUSTED_PROXY_IPS=172.16.0.2/32`.
- **The API-key purge is a sensitive route** (`N89`). `POST
  /security/api-keys/purge` took the caller's role from the token's claims and
  ran without the freshness decision, so a superadmin token that was
  superseded, revoked, or demoted could still delete dead key rows (forensic
  records) until it expired in `hybrid` and `stateless`. Like the audit-log
  purge, it now refuses a stale token (`401`), re-decides the caller under its
  row lock before every batch (`401`/`403`, nothing more deleted), and records
  the stored role in its maintenance row.
- **The email and the password can no longer change in one request**
  (contract decision 9). For any actor and any target role, superusers and
  self-edits included, `PATCH /users/update/{user_id}/` answers
  **`400 email_password_change_combined`** when it would change the email and
  set a password. Nothing is applied: no write, audit row, revocation, or
  outbox row. An echoed unchanged email with a password is still accepted.
- **Admin credential changes are serialized** (`N39`). An admin email or
  password update now takes the user-row lock (`SELECT … FOR UPDATE`) and
  re-reads the row, like a role change. The combined-change refusal is decided
  against the locked row, and two concurrent credential changes can no longer
  lose an `auth_generation` bump.
- **A Google account has no password to change or set.** Both routes now
  answer `403` (`Password operations are not available for this account`) for
  an account whose stored provider is not PASSWORD. The admin route used to
  trust the client-supplied `provider` field, so omitting it let an
  administrator give a Google account a password. Every password write of an
  existing account now goes through one service, `services/password.py`.

### Changed

- **Behavior change: Google sign-in's cookie arrives on the exchange.** The
  `oauth-callback` redirect no longer sets `access_token` or `refresh_token`;
  `POST /google-api/exchange/` sets `refresh_token` (`SameSite=Strict`, like
  the password login) and no `access_token` cookie: the access token is in
  the JSON body, as before. The body is otherwise unchanged: the refresh
  token is stripped from it, as the `code_challenge` already was. A client
  stores the cookie only when it sends the exchange with credentials, as the
  published `astro-auth-m8` client does (`credentials: "include"`). A client
  that never called the exchange got no tokens before either. No shipped
  client or service reads an `access_token` cookie.
- **Behavior change: integrations must create new API keys after their owner
  changes the password or the email**, or an administrator does it for them.
  Revoked keys are not restored.
- **Behavior change: `google_link_remediation`.** `--scope reported` also
  revokes the reported accounts' API keys. `--scope all-sessions` signs out
  every account, not only those with a session row, and a repeat signs them out
  again (it is no longer a no-op). `stateless` keeps no session rows, so there
  `--scope reported` finds no account and `all-sessions` is the only eviction.
- **Behavior change: password accounts lose Google sign-in.** A user who
  signed into a PASSWORD account with Google must now use the password. The
  account itself is unchanged. `python -m auth_user_service.scripts.google_link_report`
  lists the affected accounts by id (read-only). The README runbook
  *Google sign-in refused for a password account* covers the follow-up.
- **Behavior change: Google configuration is validated at startup.**
  `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` must be set together (`N23`).
  With them, `GOOGLE_OAUTH_REDIRECT_URI` is required: an absolute URL with a
  host and no fragment, and `https` unless `ENVIRONMENT=local` (`N23`). A
  deployment that relied on the derived callback, set only one credential, or
  used an `http` callback outside `local` no longer starts until it is fixed.
- **Behavior change: `PATCH /profile/update/me/` requires `current_password`
  to change the email of a PASSWORD account, refuses it for a GOOGLE account,
  and signs the caller out when it applies.** A client that changes the email
  must send the password and then sign in again; its session is revoked like
  after an expiry.
- **Behavior change: `PATCH /profile/me/password/` signs the caller out when
  it applies.** The response is still `200` with the same message. The access
  token stops working at once in `stateful`, and on the sensitive routes in
  every mode; on the other routes of `hybrid` and `stateless` it works until
  it expires (see the token mode bullet above). The refresh is refused at once
  in every mode. The client signs in again with the new password, as after an
  expiry. A GOOGLE account now gets `403` instead of `400 Incorrect password`.
- **Behavior change: in `stateful`, a newer login ends the earlier one at the
  issuer.** An account keeps one session row, so a login on another browser or
  device ends the earlier one's session; `jti-status` consumers already
  refused its token, and now the issuer does too. A refresh likewise ends the
  access token it replaces. The earlier browser signs in again.
- **Behavior change: in `stateless`, every session signs in again once after
  the upgrade.** Tokens issued before `2.4.0` carry no `gen`, so the sensitive
  routes and refresh refuse them. In `stateful` and `hybrid` a pre-upgrade
  refresh token is still accepted (its session row decides) until it expires.
- **Behavior change: a caller whose stored account changed is refused on
  privileged writes.** A token whose claims still say superadmin while the
  stored row no longer does now gets `403` (or `401` when the change revoked
  its session) on the admin routes and the audit-log purge.
- **Behavior change: logout.** `POST /login/logout/` answers `200` without a
  `refresh_token` cookie (it answered `401`). When the access token does not
  verify, a valid cookie ends its own family. A cookie of another account or
  another family is left in place, not cleared. Logout no longer needs Redis:
  with Redis down it deletes the session row and leaves the blacklist and
  allowlist effects in the outbox, instead of answering `503`;
  `SESSION_WRITE_FAILURE_MODE` now applies to a database failure. In
  `stateless` logout only clears the caller's own cookie: the refresh token
  lives until it expires, as before.
- **Behavior change: `429` on re-authentication.** Both routes above answer
  `429` once the account or the client IP is over its re-authentication
  window, before any password check.
- **Behavior change: `400 email_password_change_combined`** on
  `PATCH /users/update/{user_id}/`, see Security. The published admin panels
  echo the unchanged email, so editing one field still works; an
  administrator who edits both at once gets the error.
- **Behavior change: `TRUSTED_PROXY_IPS` is an application setting.** The
  start script used to pass it to uvicorn's `--forwarded-allow-ips`. The app
  now reads and validates it at startup, with the same default
  (`172.16.0.0/12`; an empty value still means the default). `*` and anything
  that is not an IP address or CIDR are refused, so a deployment that set
  `TRUSTED_PROXY_IPS=*` no longer starts until it lists its proxies. An image
  started with a custom command must pass `--no-proxy-headers` to uvicorn.
- **Behavior change: a refused Google callback redirects** (`N21`). The
  callback is a top-level navigation from Google, so a refusal or an exchange
  failure ended on a raw JSON page on the API origin. When the OAuth session
  names a target (it passed the redirect policy when stored), the callback now
  answers `303` to `<redirect_target>#auth_error=google_signin_failed`, one
  generic code for every failure. Without a trusted target it stays the
  generic JSON error. A client treats the missing `auth_code` as a failed
  sign-in; rendering the code is up to the client.
- Every Google refusal carries the same detail
  (`Google sign-in could not be completed for this account.`). The reason
  goes to a `WARNING` log line
  (`event=google_login.refused reason=… user_id=…`, never the email or `sub`)
  and to `oauth_attempts_total{provider="google", result="refused_<reason>"}`.
  The reasons are `email_unverified`, `subject_missing`, `email_in_use`,
  `subject_mismatch`, `inactive`, `blocked`, `provisioning_conflict`, and
  `account_changed`.
- A new Google account's email is normalized before the collision lookup and
  stored normalized. Its `email_verified` is always `true`, because only a
  verified Google email gets this far.
- **Compose stacks pinned to `tepochtli/fa-auth-m8:2.4.0`**: `hardened_m8`
  (base + `production`) and `vault_dev_m8`, with `README.md`, `DOCKERHUB.md`
  and the stack READMEs. Their `auth.env` templates set `TRUSTED_PROXY_IPS`,
  which a `2.3.0` image refuses at startup.

### Fixed

- **Errors on the Google callback keep their own status.** The app's error
  handler redirected every HTTP error under `oauth-callback` to a
  `google_auth_login` route that does not exist, so each one came back as a
  `500`, and it also wrote the error text into the session cookie. The
  callback now returns JSON errors like every other route, or the `303` above.
- **Two concurrent first logins for the same new Google `sub` no longer
  `500`** (`N22`). The loser of the unique-constraint race rolls back and
  resolves once more by `sub`, entering the winner's account; any other
  conflict is a refusal.
- `PATCH /profile/update/me/` with `"email": null` leaves the email unchanged
  instead of failing on the non-nullable column.
- `vault_dev_m8/auth.env.example`: the commented `GOOGLE_OAUTH_REDIRECT_URI`
  was an `http` URL, which the stack's `ENVIRONMENT=staging` refuses at
  startup. It is now the stack's `https` callback, with the rule beside it.
- The other local `auth.env.example` files gave the Google callback as
  `/api/v1/google-auth/oauth-callback/`, but those stacks mount the service
  under `API_PREFIX=/user`, and Traefik routes `/api` to its own dashboard. The
  example is now `http://localhost:8000/user/google-auth/oauth-callback/`.
- Env templates: `LOGIN_IP_RATE_LIMIT_REQUESTS` and
  `API_KEY_INTROSPECTION_ANTIABUSE_PER_MINUTE` are documented in every
  `auth.env` template and the README. The production templates gain the rate
  limits, the Redis TLS keys, and the Google block (with the mandatory
  `https` callback), and
  `vault_dev_m8/auth.env.prod_example` gains the hardened production posture
  it lacked: `STRICT_PRODUCTION_MODE`, `ALLOWED_HOSTS`, `SESSION_COOKIE_SECURE`,
  the fail-closed degradation policy, proxy trust, and the event stream.

### Added

- `auth_user_service.scripts.google_link_report`: a read-only operator report
  of the non-GOOGLE accounts whose session shows a Google sign-in, with
  superadmins listed separately. It exits `1` when any account is affected.
  The list is a lower bound: an account keeps one session row, and a later
  password login clears the Google evidence from it.
- `auth_user_service.scripts.google_link_remediation`: the audited eviction
  command above. `--scope reported` (default, `--confirm
  REVOKE-GOOGLE-LINKED-SESSIONS`) revokes the report's accounts, which are a
  **lower bound** (see the report below); `--scope all-sessions`
  (`--confirm REVOKE-ALL-SESSIONS`) revokes every account and is the only
  **full-fleet guarantee**. It keeps API keys unless `--include-api-keys` is
  given, with its own token `--confirm REVOKE-ALL-SESSIONS-AND-API-KEYS`. It
  logs `last_user_id` per batch and resumes with `--after-user-id`. Both scopes
  take `--actor` and `--reason` and log ids and counts only; `reported` is
  idempotent. What an issued token still does afterwards depends on
  `TOKEN_MODE` (Security, above). The README adds the runbook to follow after a
  database restore.
- `auth_user_service.scripts.google_identity_unblock`: lifts the Google
  identity block of an admin-deleted account, by that account's id
  (`--user-id`, `--actor`, `--reason`). Idempotent.
- Table `auth_identity_block` (`identity_digest` primary key, `user_id`
  without a foreign key, `created_at`), with an additive revision in the
  `postgres_m8`, `rs256_m8`, `quickstart_m8`, and `metrics_m8` chains. A stack
  that generates its own migrations needs one new revision for it.
- Token claims `gen` (the owner's `auth_generation`) and `sid` (the session
  family; not issued in `stateless`) in access and refresh tokens. The
  published SDK's validators ignore extra claims, so consumers parse these
  tokens unchanged.
- Column `auth_client_session.session_family` (nullable `VARCHAR(64)`), with
  an additive revision in the `postgres_m8`, `rs256_m8`, `quickstart_m8`, and
  `metrics_m8` chains. A row written before the upgrade has none; its logout
  falls back to the JTI match until it expires. A stack that generates its own
  migrations needs one new revision for it.
- `PATCH /profile/update/me/` request field `current_password` (optional,
  8–128 characters, never stored).
- Setting `TRUSTED_PROXY_IPS` (comma-separated CIDRs or IPs, default
  `172.16.0.0/12`), set to the pinned Traefik address (`172.16.0.2/32`) in
  every maintained stack's `auth.env` template.
- Test layer `redis_integration` (a real Redis container with the stacks' own
  ACL; `pytest -m redis_integration tests/integration/redis`), excluded from
  the default run like Layer B: limiter TTLs, fault injection, and concurrent
  re-authentication.

---

## [2.3.0] - 2026-12-06

Minor release: cascades `auth-sdk-m8` 3.3.0 and `fastapi-m8` 4.7.0, and lets a
`PRIVATE_API_CONSUMERS` entry hold two secrets so a consumer's secret is
rotated in place with no `401`/`503` window.

### Added

- **Two-secret rotation overlap per consumer.** A `PRIVATE_API_CONSUMERS`
  entry's `secret` may be one value or a list of two (the current secret and
  the next one), each plaintext or hashed `sha256$<salt>$<digest>` and
  detected independently. Either secret authenticates the same consumer id,
  so an API-key introspection consumer keeps its audience bindings and no
  longer has a `503` window during a rotation. An empty list, a third value or
  a repeated value is refused at startup (`ConsumerCredentialConfig`). The
  pair is loaded as one auth-sdk-m8 3.3.0 credential holding two digests,
  whose every check runs the same constant-time comparisons for a known,
  overlapping or unknown id.
- Startup warns while any entry still holds two secrets, naming the consumer
  ids and never a secret (`warn_rotation_overlaps`).

### Changed

- **`auth-sdk-m8` floor `>=3.2.3` → `>=3.3.0`** in
  `auth_user_service/requirements_base.txt`; the lock moves narrowly to
  `3.3.0`.
- **Examples on `fastapi-m8` `4.7.0`**: the floor `>=4.6.2` → `>=4.7.0` in
  `examples/fastapi_full/requirements_base.txt`,
  `examples/fastapi_minimal/requirements.txt` and the inline install in
  `.github/workflows/database-integration.yaml`;
  `examples/fastapi_full/requirements_prod.lock` moves narrowly to
  `fastapi-m8` 4.7.0 and `auth-sdk-m8` 3.3.0.
- **Compose stacks pinned to `tepochtli/fa-auth-m8:2.3.0`**: `hardened_m8`
  (base + `production`) and `vault_dev_m8`, with `README.md`, `DOCKERHUB.md`
  and the stack READMEs.

### Documentation

- README *Rotating a consumer secret* is now the in-place overlap procedure;
  the parallel `<consumer-id>-new` recipe and the introspection consumer's
  `503` window are retired. A leaked secret is still replaced outright.
- Every stack's `auth.env*` template documents the two-secret form beside
  `PRIVATE_API_CONSUMERS`; `examples/docker_compose/SECURITY.md` updates the
  rotation table and playbook.
- Env templates checked against the settings classes of `auth-sdk-m8` 3.3.0
  and `fastapi-m8` 4.7.0: no stale key and no missing required key in any
  stack (`vault_dev_m8` takes `DB_PASSWORD` from Vault by design).

---

## [2.2.5] - 2026-12-06

Dependency release: cascades `auth-sdk-m8` 3.2.3 and `fastapi-m8` 4.6.2 and
moves `redis` to 8. No API or behaviour change.

### Changed

- **`auth-sdk-m8` floor `>=3.2.2` → `>=3.2.3`** in
  `auth_user_service/requirements_base.txt`; the lock moves narrowly to
  `3.2.3` (licence metadata and release-SBOM fix only).
- **`redis` `>=5.3.1,<6.0.0` → `>=8.1.0,<9.0.0`** (Dependabot #134); the
  shipped lock moves `redis` 5.3.1 → 8.2.0. `PyJWT` is no longer pulled in
  through `redis`, only through the direct requirement.
- **Examples on `fastapi-m8` `4.6.2`**: the floor `>=4.6.1` → `>=4.6.2` in
  `examples/fastapi_full/requirements_base.txt`,
  `examples/fastapi_minimal/requirements.txt` and the inline install in
  `.github/workflows/database-integration.yaml`;
  `examples/fastapi_full/requirements_prod.lock` moves to `fastapi-m8` 4.6.2
  and `auth-sdk-m8` 3.2.3.
- **Compose stacks pinned to `tepochtli/fa-auth-m8:2.2.5`**: `hardened_m8`
  (base + `production`) and `vault_dev_m8`, with `README.md`, `DOCKERHUB.md`
  and the stack READMEs.
- The database-integration job's note no longer cites the example's `redis`
  line contradicting the issuer's `redis<6.0.0` pin; both are now on 8.

---

## [2.2.4] - 2026-12-01

Security release. The shipped `requirements_prod.lock` pinned versions of
PyJWT and urllib3 with advisories published after the last green image scan
(2026-09-27); every PR's `trivy-image` job has failed on them since. No route,
request or response shape moves. `SERVICE_VERSION` moves to `2.2.4`.

### Security

- **PyJWT `2.13.0` → `2.15.1`** in `auth_user_service/requirements_prod.lock`.
  Fixes one critical and several high advisories in token verification,
  including CVE-2026-102268, CVE-2026-102266 (empty HMAC key accepted),
  CVE-2026-102267 (JWKS key substitution via redirects), CVE-2026-102271 and
  CVE-2026-102273 (public keys accepted as HMAC secrets) and CVE-2026-102272
  (BOM handling), plus PYSEC-2026-4141 and PYSEC-2026-4183, which are fixed
  only in `2.15.0`.
- **urllib3 `2.7.0` → `2.8.0`** in the same lock: CVE-2026-97687 (HTTPS proxy
  TLS override) and CVE-2026-97689 (chunk-parser memory exhaustion).
- **`PyJWT` floor raised to `>=2.15.0`** (was `>=2.13.0`) in
  `auth_user_service/requirements_base.txt`, so a fresh resolve can no longer
  pick a vulnerable release.

The lock was edited surgically, not regenerated: both packages have identical
dependency metadata across the move, and `redis` (the other PyJWT dependant)
accepts `PyJWT>=2.9.0`. That makes this the complete diff a narrow
`pip-compile --upgrade-package` would produce. The new hashes come from PyPI's
JSON API. `examples/fastapi_full/requirements_prod.lock` already pins PyJWT
`2.15.0` and does not ship urllib3, so it is unchanged.
- **certifi `2026.7.22` → `2026.10.18`** (GHSA-6q48-6c7w-9gw2, critical:
  bundled emSign roots with compromised intermediate keys), **dnspython
  `2.8.0` → `2.9.2`** (CVE-2026-114605 and CVE-2026-128089, DoS) and **pyasn1 `0.6.4` → `0.6.5`**
  (CVE-2026-119194, DoS) in both `auth_user_service/requirements_prod.lock`
  and `examples/fastapi_full/requirements_prod.lock` — the image scan's
  remaining findings on the shipped set.

### Changed

- **`auth-sdk-m8` floor `>=3.2.0` → `>=3.2.2`** in
  `auth_user_service/requirements_base.txt`; the lock moves to `3.2.2` with
  the pins it was released against (`python-dotenv` 1.2.4, `psycopg2-binary`
  2.9.13, `greenlet` 3.5.6).
- **Lock aligned with the raised floors** in `requirements_base.txt`
  (`pydantic>=2.14.1`, `pymysql>=1.2.3`, `uvicorn>=0.54.0`): the shipped lock
  still pinned `pydantic` 2.13.5, `pymysql` 1.2.0 and `uvicorn` 0.52.1. It now
  pins `pydantic` 2.14.1 (with `pydantic-core` 2.50.1 and `typing-inspection`
  0.4.5, which it requires), `pymysql` 1.2.3 and `uvicorn` 0.54.0.
- **Examples on `fastapi-m8` `4.6.1`**: the floor `>=4.5.1` → `>=4.6.1` in
  `examples/fastapi_full/requirements_base.txt`,
  `examples/fastapi_minimal/requirements.txt` and the inline install in
  `.github/workflows/database-integration.yaml`;
  `examples/fastapi_full/requirements_prod.lock` moves to `fastapi-m8` 4.6.1,
  `auth-sdk-m8` 3.2.2, `pyjwt` 2.15.1 and `python-dotenv` 1.2.4.
- **Compose stacks pinned to `tepochtli/fa-auth-m8:2.2.4`**: `hardened_m8`
  (base and `production` overlay) and `vault_dev_m8`, with the image tag
  stated in `README.md`, `DOCKERHUB.md` and both stack READMEs.
- All locks above were moved with `pip-compile --upgrade-package` for exactly
  the named packages, under Python 3.14 as their headers record.
- Dev and CI: `ruff` 0.16.0 → 0.17.1 (`requirements_dev.txt`);
  `docker/setup-buildx-action` 4.4.1, `docker/build-push-action` 7.4.0,
  `docker/setup-qemu-action` 4.4.0, `codecov/codecov-action` 7.1.1.

### Fixed

- `tests/core/client_test.py`: the non-December branch of
  `RedisRateLimiter._reset_at(Period.MONTH)` was only reached through the real
  clock, so in December the 100% coverage gate failed. A pinned mid-year
  test now covers it in every month.

---

## [2.2.3] - 2026-09-22

Dev-set drift repair — `B27-dev-set-drift-repair` of the workspace's
consumer-alignment closure plan, finding `G20`. CI installs
`auth_user_service/requirements_dev.txt`, whose entries are `>=` floors, so
`test`, `typecheck` and the three-engine `Database integration` matrix resolve
a fresh dependency graph on every run; the generation that resolved on
2026-09-22 — sqlmodel `0.0.46` / SQLAlchemy `2.0.54` / pydantic `2.13.5` —
stopped hiding defects that were already on `main`. This repository carried
63 of the 72 failures across the four affected services.

None of this is a contract change: no route, request or response shape moves.
`SERVICE_VERSION` moves to `2.2.3`. The shipped `requirements_prod.lock` is
untouched *by that repair* — it moves in this same release for a different
reason (`B29`, below), and that move is what finally puts the tested
generation and the shipped one on the same graph.

> The `Database integration` job was red on **all three** engines (postgresql,
> mariadb, mysql), and red at 08:04 on `77f302c` — `main` *before* `2.2.2`
> merged — which is the cleanest proof available that `G20` predates the
> patch-layer release rather than being caused by it.

### Fixed

- **API keys expire when they say they do on a PostgreSQL server that does
  not run in UTC** (`B30-pre-publish-hardening` leg 1, finding `G23`,
  operator decision (a)+(b)). The sqlmodel `0.0.46` this release ships maps a
  `datetime` field to `UTCDateTime`, which binds an *aware* UTC value, while
  every deployed database holds `timestamp without time zone` columns
  generated under the previous mapping. PostgreSQL casts that value into the
  column **in the session `TimeZone`**. Under `Europe/Madrid`, a key issued to
  expire at `19:29:18Z` was stored and read back as `21:29:18Z`, and because
  `ApiKeyService.get_active_key` compares `expires_at` in Python, the key kept
  validating for two hours after its expiry. MySQL and MariaDB were never
  affected.
  - **(a) UTC sessions.** `core/utc_session.py` runs `SET TIME ZONE 'UTC'` on
    every connection the service engine (`core/engine_sync.py`), both Alembic
    environments and the `fastapi_full` example's engine open, so the cast is
    a no-op on every server. Other dialects are left alone.
  - **(b) `timestamptz`.** The four tracked PostgreSQL chains
    (`postgres_m8` and `metrics_m8`, `auth_user` and `m8_app`) gain a
    `timestamptz_columns` revision: 16 issuer columns and 3 example columns,
    exactly the set Alembic's own comparison reports against each chain's
    previous head. Every ALTER reads the stored value as UTC explicitly
    (`USING <column> AT TIME ZONE 'UTC'`), so it is exact even without the pin.
    An implicit cast would use the session zone and move every existing row by
    its offset (measured: `12:00Z` → `11:00Z` under `Europe/Madrid`). The
    downgrade converts back the same way. New deployments generate
    `timestamptz` at first boot. An existing deployment that owns its own
    migrations stays correct under the pin, and can move to `timestamptz` with
    an ordinary `alembic revision --autogenerate`, which now runs pinned.
  - **The regression is live, not inferred.** The `Database integration`
    workflow gains a `postgresql-europe-madrid` leg, the certified
    `postgres:18.4-alpine` initialised in `Europe/Madrid`, which asserts that
    the server really runs that zone. `tests/integration/database/test_session_clock.py`
    issues one key a second past its expiry and one five minutes before it,
    at head and, on PostgreSQL, at the naive revision before `timestamptz`.
    Both expiries must read back exactly, the first refused and the second
    accepted. A row written before the revision must also read the same
    instant after it. Observed **failing on `main`** against that server (the
    two-hour read above). The suite's own engines are now pinned exactly as
    the service's are.
- **`hardened_m8` generates its schema from the image it runs again**
  (leg 6, finding `G28`, operator decision (a)). Two "initial" migrations,
  stamped 2026-09-13 and swept into `39d1987`, had stopped
  `docker_start.sh` from autogenerating at first boot and applied a naive
  snapshot to the `2.2.3` models. Both are removed, and the stack's
  `.gitignore` now keeps generated revisions out of the repository.
- **Expiry and activity timestamps are timezone-aware UTC end to end.**
  `ClientSession.jwt_expires_at` / `refresh_expires_at` and the audit and
  tombstone timestamps are aware UTC columns — their own field descriptions
  say `(UTC)` — but `ClientSessionController.purge_expired_sessions` compared
  them against a `datetime.now(timezone.utc).replace(tzinfo=None)` bound, and
  the dashboard's activity range was built from a bare `datetime.now()`.
  SQLAlchemy `2.0.54` rejects a naive value at the column boundary
  (*"Datetime values must have timezone information"*), which is the whole of
  this repository's share of `G20`. Both now use aware UTC. Deliberately
  **not** fixed with a `NaiveDatetime` annotation, which would have recorded
  the bug and kept storing ambiguous local times.
- **`id` and `attempts` carry model-level defaults, not only column
  defaults.** `PrivilegedActionAudit.id`, `User.id`, `ApiKey.id`,
  `RevocationOutbox.id` and `RevocationOutbox.attempts` declared their default
  **only** inside `sa_column`, which SQLAlchemy applies at `INSERT` time — so
  the models' own constructors still required them and sqlmodel `0.0.46`
  reports every construction site as missing a named argument. Each now
  declares the matching `default_factory` / `default`, so a row is complete by
  its own schema the moment it is built. Same values, same column defaults.
- **`ApiKeyService.set_key_audiences_in_tx` always flushes the parent.** The
  flush used to be guarded by `if api_key.id is None`, a branch that existed
  only because the primary key arrived at `INSERT` time; with `ApiKey.id`
  defaulted at construction that branch became unreachable. The flush itself
  is still required — it puts the key row in front of the `api_key_id`
  foreign keys and the deletes in front of the inserts that replace them — so
  it is now unconditional.
- **`GET /users/`, `GET /sessions/` and the privileged-action audit list
  serialize through their declared public models.** Each passed raw ORM rows
  into a field declared `list[UserPublic]` / `list[ClientSessionPublic]` /
  `list[PrivilegedActionAuditPublic]`. The table model and the public model
  are siblings, so the declaration was never true; pydantic coerced row by row
  at runtime and mypy `2.3.1` now reports it. The routes convert explicitly
  via `model_validate`. Responses are byte-identical.

### Changed

- **Test factories store aware UTC.** The integration factory `naive_utc()` —
  whose docstring described naive values as *"the shape every DateTime column
  stores"* — is now `aware_utc()`, and the 23 ad-hoc
  `.replace(tzinfo=None)` strips across the suite are gone. The two
  `test_naive_now_is_normalised_to_aware_utc` tests keep their naive value:
  it is what they pass as the `now=` **argument**, which is the behaviour they
  exist to pin, while the rows they build are now aware.
- **`_as_aware_utc` is covered directly** in `services/generation.py` and
  `services/outbox.py`. Every caller inside this repository now hands it an
  already-aware value, so its naive branch is reachable only from outside —
  which is exactly the case the helper exists for, and now has an
  admit-and-deny pair of its own.
- **The shipped locks move onto the library generation CI already tests
  against** (`B29-align-shipped-library-generation`, finding `G22`). This is
  the other half of the entry above: `B27` found nine defects here because the
  *tested* generation moved, in a release whose *shipped* generation still
  could not see them. Three declared pins move in
  `auth_user_service/requirements_prod.lock`, plus `pydantic-core`,
  `pydantic`'s hard `==` peer. Regenerated with
  `pip-compile --generate-hashes --no-emit-index-url --no-strip-extras --upgrade-package sqlalchemy==2.0.54 --upgrade-package sqlmodel==0.0.46 --upgrade-package pydantic==2.13.5`,
  never a blanket `--upgrade`. Read out of the images themselves:

  | Package | Published `2.2.2` image | This release |
  | --- | --- | --- |
  | `sqlalchemy` | `2.0.51` | **`2.0.54`** |
  | `sqlmodel` | `0.0.42` | **`0.0.46`** |
  | `pydantic` | `2.13.4` | **`2.13.5`** |
  | `pydantic-core` | `2.46.4` | **`2.46.5`** |
  | `colorama` | `0.4.6` | **not installed** (see below) |

  sqlmodel `0.0.42` was the newest of three *different* generations the five
  service images shipped; all five now agree on one.
- **Every stack and doc pins the image this release publishes**
  (`B32-pre-publish-pin-alignment`). `hardened_m8` (`docker-compose.yml`,
  `docker-compose.production.yml`, `README.md`), `vault_dev_m8`
  (`docker-compose.yml`, `README.md`), `README.md` and `DOCKERHUB.md` move
  `tepochtli/fa-auth-m8:2.2.1` → `2.2.3`, so the `v2.2.3` tree carries its
  own tag instead of needing a re-pin commit after the publish. The
  `hardened_m8/README.md` production note had still cited `0.9.9`. Until
  `2.2.3` is on Docker Hub these stacks cannot pull it; `example-smoke.yaml`
  already builds an unpublished pinned tag locally, so CI is unaffected.

### Added

- **`examples/fastapi_full/requirements_prod.lock`, and a `--require-hashes`
  release install to go with it** (`B29`, leg 1b). The maintained example was
  a **second unpinned image** in this repository, not a documentation folder:
  its Dockerfile installed `-r requirements_prod.txt` — floors throughout —
  and `example-smoke.yaml` builds and runs it **six times per run**, against
  whatever pip resolved that day. That is precisely the mechanism `G20` rode
  into the fleet. It now installs from a hash-locked, fully pinned set at the
  same generation as the service beside it, exactly as
  `auth_user_service/Dockerfile` does; development builds keep the unpinned
  floors, which is what a development build is for. It is never published to
  a registry, so it takes no release of its own and adds no publish row — it
  rides this one. It is also the file a consumer copies when they build a
  service against `fastapi-m8`, so it now demonstrates the practice the fleet
  asks for instead of describing it.

  Read out of the example image, built before and after the change:

  | Package | Unpinned build (same day) | Hash-locked build |
  | --- | --- | --- |
  | `sqlalchemy` | `2.0.54` | `2.0.54` |
  | `sqlmodel` | **`0.0.47`** | **`0.0.46`** |
  | `pydantic` | `2.13.5` | `2.13.5` |
  | `pydantic-core` | `2.46.5` | `2.46.5` |
  | `fastapi-m8` | `4.5.1` | `4.5.1` |
  | `gunicorn` | `26.2.0` | `26.2.0` |

  The one row that differs is the whole argument: sqlmodel `0.0.47` published
  **the same day** this branch was cut, and the unpinned build took it with
  no commit, no review and no record — while the five service images, this
  one included, are pinned to `0.0.46`, the generation the fleet converged on
  in this step. The lock is what makes that a decision rather than a
  coincidence of timing.
- **`test-shipped-lock` — a CI job that actually runs the shipped set** (`B29`,
  leg 2). `pip-audit` and Trivy *scan* a lock; neither *executes* it, so until
  now nothing here ever ran a test against the graph the release image
  installs. The job installs `auth_user_service/requirements_prod.lock` with
  `--require-hashes` exactly as the Dockerfile does, derives a constraints
  file from it (`scripts/shipped_lock_env.py --emit-constraints`), adds the
  test tooling on top without dragging any shipped package forward,
  re-asserts that every lock pin is still at its locked version (`--verify`),
  and runs the full suite at the 100 % coverage gate. Copied from
  `prompt-engine-m8`, the one repository in the fleet that already had it.
- **`scripts/shipped_lock_env.py`** — the lock-parsing helper that job needs.

### Removed

- **`colorama` is no longer installed in the release image** (`B29`). It is a
  Windows-only ANSI shim, pulled in transitively by `click` (under `uvicorn`),
  and it entered the lock because that lock had been regenerated on a Windows
  host: `pip-compile` resolves for the platform it runs on, and the entry it
  wrote carried **no environment marker**, so every Linux release image
  installed it unconditionally. Confirmed present in the published `2.2.2`
  image and absent from this one. Both locks are now resolved inside
  `python:3.14-slim` — the images' own platform, and the only place this
  repository's release graphs are ever installed.
- **`auth_user_service/core/engine_async.py`** (leg 4, finding `G30`). It
  built `create_async_engine(..., echo=True)` at import, which logs every
  statement with its bound parameters (password hashes, token JTIs, API-key
  material). Nothing outside `tests/` imported it, so no published image ever
  ran it, and `mysql+pymysql` would not have worked as an async driver
  anyway. `tests/security/test_secret_non_exposure.py` now fails on any
  engine factory in the service or the example called with `echo`/`echo_pool`
  other than a literal `False`. It failed on this module before the removal.

### Security

- **The `fastapi_full` example image drops pip, and CI scans it.** Leg 3,
  finding `G27`. The example brought in the hash lock with `B29` but not the
  runtime-stage pip removal the service image carries, so it read **2 HIGH**
  under Trivy: GHSA-6v7p-g79w-8964 and CVE-2025-47273, both from pip
  `26.2.1`'s vendored SBOM. The block is copied from
  `auth_user_service/Dockerfile`, reason included, since this is the file a
  consumer copies. `trivy-image` now scans the example at the same settings
  as the service image.
- **A lock that only resolves where it was made is now refused** (leg 2,
  finding `G24`). `scripts/shipped_lock_env.py --check-portable` runs first
  in `test-shipped-lock`, over both this repository's locks, and fails on a
  package-source option, a filesystem path, or a commented deny-list of
  platform-only distributions (`colorama`, `pywin32`, `pywin32-ctypes`,
  `pywinpty`). A Windows regeneration can no longer put `colorama` back
  silently. The same check is in all five service repositories.
- **The arm64 image is scanned before it is pushed** (leg 8, finding
  `G31`(a)). A second single-platform build is Trivy-gated at the same
  settings before the multi-arch push. `tests/test_publish_scans_every_platform.py`
  fails if any pushed platform lacks its own blocking scan, and
  `tests/security/test_publish_provenance.py` now picks the push step by its
  platform list rather than by naming arm64.

## [2.2.2] - 2026-09-20

Debian patch-layer convergence — `B23-converge-patch-layer` (Wave 6) of the
workspace's consumer-alignment closure plan, finding `G18`; the form is
recorded once, in the workspace's `.workspace/context/debian-patch-layer.md`,
and the five service images now carry it byte-for-byte. Image-only patch
release: no service behaviour, API, or dependency floor change —
`auth-sdk-m8>=3.2.0,<4.0.0` and the example consumers' `fastapi-m8>=4.5.1,<5.0.0`
floors are exactly as `2.2.1` declared them, so nothing in `fastapi-m8`'s
`COMPAT_MATRIX` moves. The example packages' `__version__` follow the service
to `2.2.2` as `REPOSITORY_CONTEXT.md` requires.

### Security

- **The runtime image's Debian layer is now the fleet's one form:**
  `apt-get update && apt-get upgrade -y`, nothing exact-pinned, nothing
  installed that the base does not already ship. `curl` is no longer
  installed: its exact `=8.14.1-2+deb13u5` pin was the one package
  `apt-get upgrade -y` could not raise, it had already been hand-raised once
  (`deb13u4` → `deb13u5`, `83e5b1d`) for an advisory on a package nothing in
  this image uses — no `HEALTHCHECK`, the Compose healthchecks probe with
  `python -c "import urllib.request…"`, and the only `curl` calls in this
  repository run outside the image.
  `auth_user_service/Dockerfile.local` and `examples/fastapi_full/Dockerfile`
  carry the same block — `83e5b1d` had raised all three at once — and the
  example image gains the `apt-get upgrade -y` it never had.
- **Base image raised to the current `python:3.14-slim` digest
  `caaf356f40667c496d405780745b9ac25771c189a51dfcc42430d531ea09f8a2`**
  (Debian 13.7, Python 3.14.7, created 2026-09-19), from `c845af…` (Debian 13.5).
  All five service images now pin this same digest, and from here on base
  digests move together — on advisory or on cadence, never one repository
  alone. Measured inside the new base: every package this fleet had ever
  pinned ships at or above its pinned version (`openssl` `3.5.7-1~deb13u2`,
  `gzip` `1.13-1+deb13u1`, `libpcre2-8-0` `10.46-1~deb13u2`, `libsqlite3-0`
  `3.46.1-7+deb13u2`, `perl-base` `5.40.1-6+deb13u1`), so `upgrade -y` is a
  no-op today and self-heals from the next advisory on.
- **pip is dropped from the runtime image**, as the other four service
  images already do. Nothing installs anything at run time. From pip
  `26.2.1` — the pip the new base ships — pip carries an SBOM of its
  vendored tree (`pip/_vendor/bom.cdx.json`) that Trivy reads as installed
  packages, surfacing GHSA-6v7p-g79w-8964 (`msgpack` 1.1.2) and
  CVE-2025-47273 (`setuptools` 70.3.0): both pip's vendored copies, neither
  in `requirements_prod.lock` nor in `pip list`. Removing pip deletes the
  code instead of ignoring the report. `Dockerfile.local` (the dev image)
  keeps pip.
- **`anyio` `4.14.1` → `4.14.2` in `auth_user_service/requirements_prod.lock`** — CVE-2026-63374
  (CRITICAL, TLS certificate spoofing via IDNA 2003 host-name encoding in
  `TLSStream`) and CVE-2026-63349 (HIGH, `run_process`/`open_process`
  retaining the parent's supplementary groups), both published 2026-09-18,
  after this repository's last green `trivy-image` run on `main`. Transitive
  (under `httpx` and `starlette`), so the hash-locked release set is the only place it
  appears; regenerated with `pip-compile --upgrade-package anyio==4.14.2`,
  so exactly one version line moves. Found by this release's own pre-PR
  Trivy read — the gate's freshness limit, not a property of the diff.
- Verified before the change was proposed: `docker build --no-cache` green
  on the new Dockerfile; Trivy at the `trivy-image` gate's own settings
  (`severity: CRITICAL,HIGH`, `ignore-unfixed: true`) reports **0**
  findings; inside the built container `openssl version` reads
  `OpenSSL 3.5.7` and `dpkg-query -W curl` reports it not installed.

## [2.2.1] - 2026-09-13

Example-tooling fix on the `J1` line. No service behaviour, API, or dependency
floor changes: `auth-sdk-m8>=3.2.0,<4.0.0` and the example consumers'
`fastapi-m8>=4.5.1,<5.0.0` floors are exactly as `2.2.0` declared them, so
nothing in `fastapi-m8`'s `COMPAT_MATRIX` moves for this release.

### Fixed

- **`init-keys.sh` verifies the `kid` binding on a keys-exist rerun instead
  of skipping it** (`W3.1`). The keys-exist branch of
  `examples/docker_compose/shared/scripts/init-keys.sh` exited on
  `keys exist, skipping` without ever reading `ACCESS_KEY_ID` — exactly the
  branch that let the `J1` unbound-`kid` state (measured on `hardened_media_m8`)
  survive repeat `bash init.sh` runs undetected, while the service it
  provisions has refused to boot in that state since `2.1.0`. The script now
  re-derives the `kid` from the mounted `keys/public.pem` on every rerun: an
  absent `ACCESS_KEY_ID` is written, a matching one is confirmed, and a stale
  one is re-bound with a `NOTE:` naming both the configured and the expected
  value. This is a correction, not a rotation — the `_OLD` pair, if any, is
  left untouched, and `--rotate-keys` remains the only path that generates a
  new keypair. A missing or unreadable `public.pem` still skips, saying why.
  Both branches are covered by new cases in
  `tests/security/test_kid_derivation.py`; the `hardened_m8` and `rs256_m8`
  example READMEs document the rerun behaviour.

### Changed

- Example compose stacks repinned to `tepochtli/fa-auth-m8:2.2.1`
  (`hardened_m8`, `vault_dev_m8`) together with the prose references beside
  them (`DOCKERHUB.md`, `README.md`, both stack READMEs);
  `examples/fastapi_minimal` and `examples/fastapi_full` moved to `2.2.1` per
  this repository's example version-alignment convention.

---

## [2.2.0] - 2026-09-12

Dependency realignment onto the published `J3` consumer half. No service
behaviour changes: `2.1.0` shipped the issuer half of the JWKS `kid` fix
(`J1`–`J4`) while `auth-sdk-m8 3.2.0` and `fastapi-m8 4.5.0` were still
unreleased, so the floors it declared could not name them. Both are now on
PyPI and this release moves onto them.

### Changed

- **`auth-sdk-m8` floor raised to `>=3.2.0,<4.0.0`** (was `>=3.1.3`) in
  `auth_user_service/requirements_base.txt`. `auth-sdk-m8 3.2.0` is the
  consumer half of `J3`: its `JwksKeyResolver` detects key material changing
  under an unchanged `kid` and recovers within one throttled refresh instead of
  one full JWKS cache TTL, and it pins down that a multi-key JWKS — exactly the
  key set `2.1.0`'s overlap window publishes — populates one cache entry per
  `kid`. `2.1.0` shipped the issuer half against an SDK floor that predated the
  matching consumer fix; this closes that gap. `requirements_prod.lock`
  regenerated with `pip-compile --generate-hashes`, moving `auth-sdk-m8` from
  `3.1.3` to `3.2.0`.
- **Example consumers raised to `fastapi-m8>=4.5.1,<5.0.0`** (was `>=4.4.0`) in
  `examples/fastapi_full/requirements_base.txt` and
  `examples/fastapi_minimal/requirements.txt`. The `4.5` line is the only
  route by which `auth-sdk-m8 3.2.0` reaches a consumer service — a consumer
  may not declare the SDK directly — and its `COMPAT_MATRIX` `"4.5"` row makes
  the SDK floor a **boot-time** requirement rather than an optional resolution.
  The examples are reference integrations, so they carry the floor the fleet is
  expected to adopt. The floor names `4.5.1` rather than `4.5.0` per the
  workspace's explicit-pin policy (a floor moves to the newest *published*
  version): `4.5.1` published 2026-09-12 and is the release in which
  `fastapi-m8`'s own compiled `constraints.txt` / `constraints-all.txt` stop
  pinning `auth-sdk-m8==3.1.3` — `4.5.0` declared the `>=3.2.0` floor while its
  lockfiles still contradicted it. Nothing a consumer executes differs between
  the two.
- **The Layer B database-integration matrix installs the same floor.**
  `.github/workflows/database-integration.yaml` installed
  `fastapi-m8[db,mysql,postgres]>=4.2.0,<5.0.0`, three minors behind the
  examples it exercises, so the matrix could certify the example chain against
  a framework release predating both halves of `J3`. Raised to `>=4.5.1,<5.0.0`
  to match `examples/fastapi_full/requirements_base.txt`.
- **`DOCKERHUB.md` corrected — it was the staler half of the published
  documentation.** The image-tag section advertised `tepochtli/fa-auth-m8:2.0.0`
  in both the `docker pull` example and the compose snippet (now `2.2.0`), and
  the FastAPI integration section told readers to
  `pip install "fastapi-m8>=3.3.0,<4.0.0"` — an entire major behind the `4.x`
  line every example in this repository has carried since `2.0.3`. This is the
  Docker Hub overview page, so it is the first thing a new consumer reads.
- **Four more stale image references corrected**, found by sweeping for the
  same defect after `DOCKERHUB.md`: `examples/docker_compose/hardened_m8/README.md`
  (intro line and service table) and `examples/docker_compose/vault_dev_m8/README.md`
  (service table) advertised `2.0.2`, and `README.md`'s compose-override snippet
  advertised `2.0.0` — while the compose files in those very stacks have carried
  `2.2.0` since this release's own repin. Every prose reference to the image
  now agrees with the YAML beside it.
- Example compose stacks repinned to `tepochtli/fa-auth-m8:2.2.0`;
  `examples/fastapi_minimal` and `examples/fastapi_full` moved to `2.2.0` per
  this repository's example version-alignment convention.
- `README.md`'s example-integration paragraph corrected: it advertised a
  `fastapi-m8 >=4.2.0,<5.0.0` floor the example requirement files had already
  left behind.

### Fixed

- **`requirements_prod.lock` had drifted below its own declared floors.**
  Dependabot raised `sqlmodel` to `>=0.0.42` and `alembic` to `>=1.19.1` in
  `requirements_base.txt` after the lock was last generated, so the hash-locked
  release set still pinned `sqlmodel==0.0.39` and `alembic==1.18.5` — the
  release image installed versions its own requirements forbade. The `3.2.0`
  regeneration closes both (`0.0.42`, `1.19.2`). Found while regenerating for
  the SDK floor, not introduced by it.
- **`curl` apt pin raised to `8.14.1-2+deb13u5`** (was `+deb13u4`) in
  `auth_user_service/Dockerfile`, `auth_user_service/Dockerfile.local` and
  `examples/fastapi_full/Dockerfile`. Debian trixie superseded `+deb13u4` and
  dropped it from the archive, so the exact pin no longer resolved and the
  first `v2.2.0` Docker publish failed at `apt-get install` before any image
  was pushed. The release was re-cut at this commit; no image carried the
  stale pin.

---

## [2.1.0] - 2026-09-09

JWKS `kid` / key-material binding. Closes findings `J1`–`J4` of the
2026-09-08 audit, which was opened by a report that one fa-auth instance
served two different RSA public keys under a single `kid`. That framing did
not reproduce — the endpoint is byte-for-byte deterministic under concurrent
load — but the mechanism that produces the same symptom *across time* was
real, and this release closes it.

### BREAKING

- **An asymmetric deployment whose `ACCESS_KEY_ID` is not the DER fingerprint
  of the public key it serves now refuses to boot** (`J1`). Previously the
  value was free text used verbatim as both the JWT `kid` header and the JWK
  `kid`, with nothing checking it against the loaded key — no validator, no
  warning, no health assertion. Under that configuration, regenerating the
  keypair serves a *different* public key under an *unchanged* `kid`, and
  consumers keep verifying against the stale one until their JWKS cache
  expires. A stack measured during the audit was in exactly that state.

  The startup error names the expected `kid` and points at `init-keys.sh`.
  Re-provision with `bash init.sh --rotate-keys`, or set `ACCESS_KEY_ID` to the
  value the error reports. Deployments that leave `ACCESS_KEY_ID` unset, run
  HS256, or hold no local public key (consumers resolving over `JWKS_URI`) are
  unaffected.

  **Emergency opt-out:** `ACCESS_KEY_ID_ALLOW_UNBOUND=true` downgrades the
  failure to a warning, re-logged at `CRITICAL` on every startup for as long as
  the gap holds. It exists so an already-unbound deployment can be brought up
  while it is re-provisioned. **It is removed in `3.0.0`.**

- **The `kid` derived when `ACCESS_KEY_ID` is unset changed value** (`J2`).
  Tokens and JWKS from an upgraded deployment that relies on the fallback carry
  a different `kid` than before. Consumers recover on their next JWKS refresh
  (the `kid` is new, which is precisely the case `JwksKeyResolver`'s
  unknown-`kid` recovery handles); to avoid even that window, open a rotation
  overlap window or restart consumers after the upgrade.

### Added

- **Dual-key JWKS overlap window** (`J3`, issuer half) —
  `ACCESS_PUBLIC_KEY_OLD_FILE` + `ACCESS_KEY_ID_OLD` publish the previous public
  key alongside the current one, each under its own `kid`, so a keypair
  rotation completes with **no consumer restart and no verification gap**. The
  current key is always published first. The old key is **verification-only**:
  signing always uses `ACCESS_PRIVATE_KEY`, and there is deliberately no
  `ACCESS_PRIVATE_KEY_OLD` — the retired private key has no remaining job and
  must not stay mounted. Same dual-key idiom as `REFRESH_SECRET_KEY_OLD` and
  `TOKENS_ENCRYPTION_KEY_OLD`.
- **`Cache-Control` and a strong `ETag` on the JWKS response** (`J4`), with
  `If-None-Match` answered by `304`. `max-age` follows
  `JWKS_CACHE_TTL_SECONDS`; the `ETag` moves exactly when the key set does,
  including when an overlap window opens or closes. Comparison is weak per
  RFC 9110 §13.1.2. Previously the response carried no freshness metadata at
  all, leaving every intermediary to invent its own policy.
- `auth_user_service/core/key_ids.py` — the single `kid` derivation for the
  product, with `tests/security/test_kid_derivation.py` executing the real
  `init-keys.sh` (RS256 and ES256) and asserting it agrees.

### Changed

- **`init-keys.sh --rotate` now opens the overlap window**: it retains the
  outgoing *public* key as `keys/public_old.pem` and writes `ACCESS_KEY_ID_OLD`
  and `ACCESS_PUBLIC_KEY_OLD_FILE` alongside the new `ACCESS_KEY_ID`, so a
  rotation stays one command and no `kid` can drift from its key. The old-key
  mount path follows the stack's own `ACCESS_PUBLIC_KEY_FILE` rather than
  assuming `/opt/keys`. It also appends `ACCESS_KEY_ID` when the line is absent
  instead of warning and moving on.
- `examples/docker_compose/SECURITY.md` — the claim that fa-auth "does not
  serve two keys simultaneously, so there is no JWKS overlap window" is
  replaced by the real four-step rotation procedure; the rotation matrix row
  for the RS256/ES256 keypair moves from *Partial (≤ JWKS cache TTL)* to
  dual-key with no forced re-auth.
- Every `auth.env*.example` — the line advertising the `kid` as
  "auto-derived from key fingerprint if unset" was false after `J2` (the
  fallback and `init-keys.sh` produced different values); it now documents the
  DER fingerprint as the binding requirement, with the `_OLD` pair and the
  break-glass flag alongside it.
- Example compose stacks repinned to `tepochtli/fa-auth-m8:2.1.0`;
  `examples/fastapi_minimal` and `examples/fastapi_full` moved to `2.1.0` per
  this repository's example version-alignment convention.

### Fixed

- **`_resolve_kid` digested the PEM *text*; `init-keys.sh` digested the SPKI
  *DER* bytes** (`J2`) — the same key produced two different `kid`s depending
  on which path wrote it, and the operator-facing documentation advertised them
  as equivalent. Both now route through `derive_kid`, which is the DER form:
  stable across PEM line endings and whitespace, and already the operator
  contract.

---

## [2.0.3] - 2026-08-15

### Added

- `test_changelog_version_parity.py` — asserts the current
  `auth_user_service.__version__` has a matching `## [x.y.z]` heading in
  `CHANGELOG.md`, so a release can no longer ship without a changelog entry
  the way `2.0.1` and `2.0.2` did.
- **`ruff.toml` now enforces the consumer import boundary (`TID251`)** on the
  bundled examples, mirroring the rule already shipped in `media-service-m8`,
  `prompt-engine-m8` and `reparto-docente-m8`. This repository sits on **both**
  sides of that boundary, so the ban is declared globally and ignored where it
  does not apply: `auth_user_service/**` and the issuer's own `tests/**` are
  exempt — the issuer *is* the SDK's consumer of record and reuses it directly
  by design — while `examples/**` must reach the SDK only through
  `fastapi-m8`'s re-exports. Without this, the template was the one repository
  in the fleet where the rule it defines was not enforced.

### Fixed

- **`examples/fastapi_full/main.py` imported `make_scrape_credential_guard`
  straight from `auth_sdk_m8.security.guards`**, violating the operator ruling
  the example itself is meant to demonstrate. It entered in `2.0.2`, when
  `/metrics` was first wrapped with the guard, and went unnoticed because this
  repo carried no `TID251` rule. Now imported from `fastapi_m8`, which has
  re-exported it since `4.3.0` — the fix only became available once the example
  moved to a `>=4.4.0` floor. `fastapi_minimal` was already clean.

### Changed

- CI test matrix floor raised to Python 3.12 (dropped 3.11); no
  `pyproject.toml` in this repo, so only the workflow matrix moved.
- **Bundled examples' `fastapi-m8` floor raised to `>=4.4.0,<5.0.0`** now that
  `4.4.0` is published — `fastapi_full` from `>=4.2.2`, `fastapi_minimal` from
  `>=4.2.0`. Neither example declares `auth-sdk-m8`; both resolve it
  transitively (`3.1.3`) through `fastapi-m8`, which is the shape a consumer
  service is supposed to copy.
- `auth-sdk-m8` floor raised to `>=3.1.3,<4.0.0` (was `>=3.1.2`) in
  `requirements_base.txt`, pinned to `3.1.3` (updated hashes) in
  `requirements_prod.lock`. No source change — `3.1.3` regenerates the SDK's
  fixture-matrix checksum and raises its own Python floor; no new SDK API is
  consumed. `examples/fastapi_minimal` and `examples/fastapi_full` stay at
  `2.0.3`, unchanged, per this repository's example version-alignment
  convention. Folded into this still-unreleased `2.0.3` (this branch is ahead
  of `origin/main`, which is still at `2.0.2`) rather than a separate bump —
  same one-bump-per-unpublished-release rule `fastapi-m8` applies.

### Documentation

- Backfilled the `2.0.1` and `2.0.2` changelog entries below, reconstructed
  from Git history (`A32-changelog-version-parity`).

---

## [2.0.2] - 2026-08-08

### Fixed

- **`examples/fastapi_full`'s SSE handler stopped delegating to
  `AuthDeps.handle_auth_event`** and re-derived `session.revoked` /
  `user.deleted` eviction locally, losing the v2 generation watermark, the
  `event_id` dedup, and the hyphen/dot `event_type` normalization that
  `fastapi_m8._deps` / `_revocation` already provide. The example now passes
  `on_event=auth.handle_auth_event` directly and wraps the sync
  `auth.flush_cache` in an async `on_gap` to satisfy the callback contract.
- **`examples/fastapi_full` reported the wrong OpenAPI version and left
  `/metrics` unguarded.** `create_app` was called with a hardcoded
  `service_version="1.0.0"` instead of falling through to
  `settings.SERVICE_VERSION`, so `info.version` never matched the running
  release; `/metrics` is now wrapped with `make_scrape_credential_guard`
  (matching the `media-service-m8` pattern) so a request without the
  `METRICS_SCRAPE_CREDENTIAL` bearer, when one is configured, gets `401`
  instead of an open scrape endpoint.
- `uvicorn` bumped to `0.52.1` and `google-auth` to `2.56.3` in
  `requirements_base.txt` and the example's own requirements; Python version
  and transitive pins refreshed in `requirements_prod.lock`.

### Documentation

- `.example_env` now documents `ACCESS_REVOCATION_FAILURE_MODE=fail_closed`
  (with the SDK-default rationale) and the `SELECTED_DB` dialect options
  (`Mysql`, `Mariadb`, `Postgres`), closing two example-env documentation gaps.

---

## [2.0.1] - 2026-08-03

### Dependencies

- `auth-sdk-m8` updated to `3.1.2`; `fastapi` updated to `0.141.1`;
  `fastapi-m8` pinned at `4.2.2` in `requirements_base.txt`.
- Dependabot-driven bumps: `anyio` to `4.14.2`, `uvicorn` to `0.51.0`,
  `sqlmodel` to `0.0.39`, `prometheus-client` to `0.26.0`.

---

## [2.0.0] - 2026-07-29

### Security

- **The documented rolling secret rotation silently breaks API-key
  introspection (§3.12).** The `Bootstrap and rotation runbook` told operators
  to rotate a consumer secret by adding a parallel `<consumer-id>-new` registry
  entry. For a consumer holding `api-key-introspection` that recipe is unsafe:
  the consumer id **is** the evaluated audience and a key's audience set is
  immutable after issuance, so the moment the consumer starts presenting the
  new id, every key bound to the old one is answered `active: false` and the
  consumer returns a generic `401 Invalid or expired API key`. Nothing fails
  loudly — the credential is valid, the service is healthy, and its JTI-status
  path keeps working — so it presents as a fleet of revoked keys.
  The rolling recipe is now explicitly scoped to consumers **without** that
  grant, and introspection consumers are documented to rotate in place (same
  client id, new secret) with the short `503` fail-closed window that implies.
  Proven end-to-end against a live Compose stack by the 4.4 step 7
  scope-provisioning run.

- **API-key introspection was inoperable on every maintained deployment
  (§3.12).** The private `POST /private/v1/api-keys/introspect` endpoint writes
  a per-consumer anti-abuse counter under the `introspect:antiabuse:` Redis key
  prefix, but no maintained Compose example granted that prefix in the scoped
  ACL for the `auth` Redis user, so every authenticated call raised
  `NoPermissionError` out of the pipeline and escaped as an unhandled **500** —
  leaking a server error from the endpoint and, for a consumer configured
  fail-closed, denying every remote API-key request. Two coupled fixes: the
  `auth` ACL in all six maintained examples now grants `~introspect:*`, and a
  Redis command failure inside the anti-abuse consumption now takes the same
  documented unavailable posture as an absent client (strict/production →
  `503`; non-strict → proceed, logged with a bounded reason label) instead of
  propagating. The `_RUNTIME_KEY_PREFIXES` audit in
  `tests/security/test_redis_acl_policy.py` — the drift lock that exists to
  catch exactly this — gained the missing prefix, so the gap cannot reopen.
  Found by the 4.1 write-quiescent cutover rehearsal against a real
  PostgreSQL stack.

- **Breaking configuration migration — `SELECTED_DB` dialect declaration (§4.6).**
  `SELECTED_DB` is now verified fail-closed at startup against the database
  server the issuer actually connects to: the SQLAlchemy dialect name plus the
  server version string (the only way to tell a MariaDB server from a MySQL
  server on the shared `mysql+pymysql` wire protocol). Any mismatch —
  `Postgres` declared against a MySQL-family server, `Mysql` declared against
  MariaDB, or `Mariadb` declared against real MySQL — fails startup cleanly
  with a `DialectMismatchError` instead of running half-configured.

  **Existing MariaDB deployments that declare `SELECTED_DB=Mysql` must change
  it to `SELECTED_DB=Mariadb` before upgrading.** The value is never rewritten
  automatically — a deployment that skips this step now fails startup with a
  clear dialect-mismatch error rather than running against the wrong declared
  engine. See [README § Choosing a Database](README.md#choosing-a-database) and
  the database-migration prerequisites in the runbook.

  `core/db_utils.py`'s `get_table_args()` now treats `SELECTED_DB=Mariadb`
  identically to `Mysql` (both are the same driver family at the ORM layer);
  `core/engine_async.py` already generalized correctly and needed no
  behavioral change.

- **Every revocation path is database-authoritative (`REV-PATH-01`, 3.5.4;
  audit finding 8).** `SessionController.revoke_session_jti` was Redis-only — a
  blacklist write plus a best-effort event, with no authoritative DB write — so
  the revocation was silently lost whenever Redis was down, and any future
  caller inherited the defect. It now takes a mandatory `session` and deletes
  the authoritative `ClientSession` row **before** touching Redis, committing
  the authoritative state first; the blacklist entry and the `session-revoked`
  event are accelerators only. The logout path passes its request session
  through (`routes/login.py::_revoke_access_jti`) and keeps its fail-closed
  `SESSION_WRITE_FAILURE_MODE` posture. The administrative revocation routes
  (`DELETE /sessions/delete/{session_id}/`, `DELETE
  /sessions/delete-by-user/{user_id}/`) were the mirror-image gap — DB-
  authoritative but with **no** accelerator, so a consumer's positive cache
  entry outlived the database decision until its TTL; they now route through
  `SessionController.revoke_session_record` /
  `revoke_all_user_sessions`, which blacklist the captured JTIs, drop the
  matching refresh-allowlist entries, and emit a per-JTI (single) or user-wide
  (bulk) event. `apply_post_commit_revocation` gained the `user_wide` switch
  that narrows eviction to the captured targets for the single-session case.
  All ten paths enumerated in 3.5.4 are audited and documented in the new
  README section _Database-authoritative revocation_.
- **Per-path revocation-persistence tests** (`tests/services/test_revocation_paths.py`,
  23 tests). Every enumerated path — logout, individual revocation,
  administrative single/bulk revocation, refresh rotation, refresh-reuse
  response, role change, deactivation/reactivation, deletion, security repair,
  and the global legacy-session revocation — asserts both that the
  authoritative session state is persisted in the same transaction/operation
  and that a fresh subject-bound **v2** `/private/v1/jti-status` request
  **with Redis down** still denies from database state alone. Includes an
  active baseline (so denial is caused by revocation, not by setup), a proof
  that the authoritative delete survives a failing blacklist write, and a
  signature regression lock asserting no revocation entry point can be called
  without an authoritative DB session.

### Fixed

- **Coverage gate now measures the authorization-bearing route code (3A-2).**
  `.coveragerc` no longer blanket-omits `auth_user_service/routes/*` and
  `auth_user_service/scripts/*`; `pytest --cov-fail-under=100` previously
  asserted nothing about them. Added the route-level error-mapping tests for
  `routes/users.py::update_current_user`/`delete_user` — the operator-visible
  `403` (`SelfPromotionError`), `409 last_superuser_required`
  (`LastSuperuserError`), `404`, email-`409`, and generic-500 branches — plus
  coverage for the pre-existing `read_users`/`create_new_user_with_password`/
  `register_user`/`read_user_by_id` routes and two edge cases in the
  `check_no_direct_superuser_auth` AST guard
  (`tests/security/test_no_direct_superuser_auth.py`). `routes/login.py`,
  `routes/sessions.py`, and `routes/api_keys.py` stay in the omit list as
  pre-existing surfaces exercised only by `tests/live` (ignored by the CI unit
  gate); a handful of other pre-existing, live-tested-only code paths
  (`routes/private.py::event_stream`, the two `routes/dashboard.py` handlers,
  and one defensive branch in `routes/oauth_login.py::_is_safe_http_redirect`)
  are marked `# pragma: no cover` in place with a recorded justification
  rather than reintroducing a blanket omit. Full suite: 1296 passed, 100%
  statement/branch coverage under the narrowed scope; ruff format/check, mypy,
  bandit, `check_no_direct_superuser_auth`, and pip-audit all clean.

### Added

- **`API_KEY_INTROSPECTION` scope-provisioning runbook (§3.12, 4.4 step 7).**
  New README section _Provisioning the `API_KEY_INTROSPECTION` scope_: the
  operator sequence an approved consumer goes through before it may enable
  remote API-key authorization — generate and hash the per-consumer secret,
  grant the dedicated scope to approved consumers only, configure the consumer,
  bind key audiences, and run the canary that proves the grant took effect —
  plus the expected-result matrix (`403` for an `introspection`-only consumer,
  indistinguishable `401` for an unknown id or a wrong secret, generic
  `active: false` for an unbound or foreign-audience key, `503` for an unknown
  schema version) and a fail-closed matrix naming exactly which
  misconfigurations are caught at consumer **startup** versus at the first
  request. The scope grant itself lives in the issuer's registry, so it cannot
  be validated at consumer startup and surfaces as a `503` — never a fallback
  to bare key validity — which is why the canary is a required deployment step.
  Also documents the revocation latency: removing a consumer entry refuses its
  bootstrap credential immediately, but any short-TTL service token it already
  minted stays valid until `SERVICE_TOKEN_TTL_SECONDS` elapses. The
  `PRIVATE_API_CONSUMERS` reference row and `ConsumerCredentialConfig`'s
  docstring, which both omitted `api-key-introspection` from the scope list,
  now list it.
- **Bundled examples raised to `fastapi-m8 >=4.0.0,<5.0.0`.** `examples/fastapi_minimal/requirements.txt`
  now floors on the 4.x line (`fastapi_full` already did); `fastapi_minimal/routes.py` demonstrates
  all four JWT dependency levels (`get_current_user`/`get_current_active_writer`/
  `get_current_active_admin`/`get_current_active_superuser`) and `fastapi_full` gains one
  API-key-gated writer route (`POST /category/api-key/add/`,
  `app/routes/api_key_category.py`) wired through the remote API-key principal
  dependency (`get_current_api_key_writer`, §3.12) — present only when
  `API_KEY_INTROSPECTION_ENABLED=true` is set. Neither example re-implements a
  role or `is_superuser` check; every guard is the shared dependency built by
  the single `build_auth_deps` call.
- **Read-only mismatch/last-superuser preflight (§4.1).** New
  `auth_user_service/services/security_preflight.py`
  (`SecurityPreflightController.run`) scans for existing
  `is_superuser`/`role` mismatches ahead of the Expand → repair → Enforce
  migration sequence: counts and ids where `is_superuser=true` with a
  non-SUPERADMIN role, counts and ids where `role=SUPERADMIN` with
  `is_superuser=false`, the active canonical-superuser count, and which
  mismatched ids hold an active session — never email, token, JTI, or session
  payloads. Every query selects individual scalar columns only (never
  `select(User)` or `User.model_validate`), so a row the preflight exists to
  find can never itself raise while being found. A new read-only CLI,
  `python -m auth_user_service.scripts.security_preflight`, exits `1` when any
  mismatch is found (per 4.4 step 1, run before the coordinated release) and
  `0` otherwise; it writes nothing and never auto-promotes/demotes.
  `SecurityRepairController.repair_user` is the explicit audited repair
  command that resolves a reported mismatch: the operator supplies the
  intended role explicitly (never inferred), and on a real change it
  propagates exactly like the runtime role-change transaction — bumps
  `auth_generation`, revokes the owner's sessions, and enqueues the same
  durable outbox effects (blacklist + user-wide v2 event) — with no separate
  API-key revocation step, since key authorization is evaluated live against
  the owner's current row (§3.11). It reads and writes raw columns only
  (never a `User` write), takes only the target row's own lock (a row
  eligible for repair is never counted as an active canonical superuser
  today, so repair can only add to that set, never remove from it — the
  last-superuser invariant cannot be violated here), is idempotent (repeating
  the same repair is a no-op), and rejects (`NotMismatchedError`) a retarget
  of an already-consistent row to a different role — that is a plain role
  change and goes through `services.role_admin` instead. The CLI is
  `python -m auth_user_service.scripts.security_repair --user-id <uuid>
  --intended-role <role> --actor <who> --reason <why>`.
- **Global legacy-session revocation (§4.1 step 5, §4.2).** New
  `auth_user_service/services/legacy_session_revocation.py`
  (`GlobalLegacySessionRevocationController.revoke_legacy_sessions`) deletes
  every `ClientSession` row that still carries no `auth_generation` — every
  access and refresh session that predates the Expand migration — and never
  backfills a generation onto them (backfilling could bless an old canonical
  token carrying a stale role). This is what allows
  `ClientSession.auth_generation` to become `NOT NULL` in Enforce. It runs
  once, inside the write-quiescent maintenance window, after Expand and the
  preflight/repair pass and before Enforce; deletion alone is authoritative
  for the stateful validation path, and it is idempotent (a repeat run finds
  zero remaining legacy rows). The audited CLI is
  `python -m auth_user_service.scripts.legacy_session_revocation --confirm
  REVOKE-ALL-LEGACY-SESSIONS --actor <who> --reason <why>`; it requires the
  literal confirmation token because this is a one-time, all-users forced
  global logout — every user must sign in again after cutover — for stateful
  deployments and for refresh flows in every mode. Hybrid/stateless access
  tokens that are still wire-valid keep working only until their own natural
  expiry (the documented bounded window, §3.6), because no server-side
  session backs them.
- **API-key `access_mode` and normalized audience bindings (§3.11–§3.12,
  Expand).** `ApiKey` gains an immutable `access_mode` column (`read_only` /
  `read_write`, `NOT NULL`, server default `READ_ONLY` so every existing key
  migrates to the most restrictive cap — `APIKEY-MODE-01`; it is an
  operation-category cap, never a role). Audiences persist in a new normalized
  `api_key_audiences` relation (composite PK, `ON DELETE CASCADE`) rather than a
  nullable plural column or native array, because the supported engines include
  MySQL/MariaDB (`APIKEY-AUD-01`). `POST /profile/api-keys/` accepts the two
  additive, explicit-only creation fields `access_mode` and `audiences` (both
  fixed at issuance); an audience must be an enabled consumer explicitly granted
  the `api-key-introspection` scope and is capped by the new
  `API_KEY_MAX_AUDIENCES` setting (`409` on an invalid/ineligible audience). A
  key with **no** audience rows is issuer-local only — remote introspection
  answers `active: false`, the fail-closed cutover that stops any legacy key
  silently becoming a cross-service credential. Legacy keys are migrated by a new
  audited operator command,
  `python -m auth_user_service.scripts.bind_api_key_audiences` (audiences only,
  idempotent, refuses to change an already-bound immutable set), and the private
  `/private/v1/api-keys/introspect` endpoint now evaluates the real relation for
  the owner-role ∩ `access_mode` ∩ audience narrowing rule.
- **Per-user authorization generation (`auth_generation`).** A monotonic,
  issuer-owned `BIGINT` revocation watermark now lands on `User` (`NOT NULL`,
  default `1`) and `ClientSession` (nullable during Expand; a `NULL`/absent stamp
  is treated as revoked). Sessions are stamped with the owner's current generation
  at issuance, a real role change increments it transactionally, and a hard delete
  first writes a durable `auth_tombstone` row (no FK cascade, idempotent
  max-generation upsert) so introspection can treat every token minted for the
  deleted subject as revoked. New `auth_user_service/services/generation.py` owns
  the framework-neutral primitives (`GENERATION_START`, `GENERATION_MAX`,
  fail-closed no-wraparound `next_generation`, the `is_session_generation_stale`
  predicate, the retention horizon) and the DB-facing `GenerationController`
  (generation bump, tombstone upsert/lookup, the stale-generation check used by
  the introspection path, and horizon-guarded tombstone cleanup). The route-owned
  role-change transaction/lock, the transactional outbox, and the v2
  `/private/v1/jti-status` decision endpoint compose these primitives in later
  changes; the token wire shape is unchanged (3.5.1).
- **Subject-bound v2 `/private/v1/jti-status` introspection.** The private
  endpoint now answers a subject-bound v2 request
  (`{jti, expected_user_id, schema_version: "2"}`) with the database-authoritative
  decision (`GenerationController.decide_jti_status`, 3.5.2): in `stateful` mode it
  evaluates, in order, the deletion tombstone, a missing/revoked session, a subject
  mismatch, a missing/inactive/claim-inconsistent owner, a stale session
  generation, and finally the Redis blacklist. Only a current session owned by the
  asserted subject behind a canonical, active, current-generation owner is
  `{active: true, user_id, auth_generation, schema_version}`; **every** inactive
  cause returns one generic `{active: false, schema_version}` (no account-state or
  JTI-validity enumeration oracle). An unreachable authoritative database returns
  `503` — the generation decision never falls open, so
  `ACCESS_REVOCATION_FAILURE_MODE=fail_open` is not honoured for it; a Redis outage
  falls back to the DB result. Hybrid/stateless keep the expiry-bounded contract
  (3.6). A legacy `{jti}`-only request is unchanged and still receives the bare v1
  `{active}` response, so consumers upgrade at their own pace (`JTI-DECISION-01`).
- **Route-owned superuser-set transaction, portable lock, and centralized
  last-superuser predicate.** New `auth_user_service/services/role_admin.py` owns
  one transaction that serializes every mutation which can add to or remove from
  the active canonical-superuser set — role demotion, deactivation, and hard
  deletion, including the self- variants. It acquires a portable singleton
  policy-row lock (`SELECT ... FOR UPDATE` on the new seeded
  `<prefix>_security_policy` row — the cross-engine replacement for
  `pg_advisory_xact_lock`, since MySQL/MariaDB lack advisory locks), locks the
  target user row in a fixed order (policy → user → session/API-key rows), counts
  active canonical superusers under the lock, enforces the invariant
  (`409 last_superuser_required`), applies the mutation with the server-derived
  flag and the `auth_generation` increment, revokes the user's sessions in the
  same transaction, and bumps the policy revision — committing once (3.5.3
  `REV-LOCK-01`). The centralized predicate
  `is_active_canonical_superuser(user)` (`role == SUPERADMIN and is_superuser and
  is_active`, via the shared SDK dual-evidence check) is the single definition
  every guard routes through. `UserController` and `SessionController` gain
  transaction-neutral internals (`apply_user_update`,
  `capture_and_delete_user_sessions`, `apply_post_commit_revocation`) so no nested
  helper commits during a role transition; the existing `update_user` /
  `revoke_all_user_sessions` wrappers compose them unchanged. The durable
  transactional outbox that replaces the best-effort post-commit Redis/event push
  is a later change.
- **Admin activation control on `UserUpdate` (`is_active`).** The admin update
  schema gains an optional `is_active` flag. Applied only by the route-owned
  transaction, an activation transition bumps the generation and revokes sessions
  in both directions.
- **Transactional revocation outbox for role changes.** Role-change revocation
  side effects are now recorded as durable outbox rows committed **atomically**
  with the DB revocation instead of the best-effort post-commit Redis/event push
  (3.5.2 `REV-OUTBOX-01`/`REV-EVENT-01`). New `<prefix>_revocation_outbox` table
  (`auth_user_service/db_models/outbox.py`): separate effect rows each with their
  own `status` (`pending`/`leased`/`completed`/`dead`), unique on
  `(user_id, auth_generation, effect_type, target_digest)` so duplicate
  enqueue/drain is harmless — **one `blacklist` row per captured `(jti, expires_at)`
  target** (payload-carried, so no expiry is lost to aggregation) plus **one
  user-wide `publish` row** carrying the durable **v2** `session-revoked` event
  (`version="v2"`, `auth_generation`, deterministic `event_id`). New
  `auth_user_service/services/outbox.py` adds `OutboxController.enqueue_role_change_effects`
  (transaction-neutral enqueue) and `OutboxWorker`, an at-least-once drain worker:
  claims a batch with `FOR UPDATE SKIP LOCKED` + a time-bounded lease
  (an expired lease is the only recovery path for a crashed worker), applies the
  Redis blacklist with a TTL **derived from the captured per-target token expiry**
  and the durable event publication, retries with bounded exponential backoff,
  dead-letters (`status='dead'`) on exhaustion, and reaps completed rows after a
  retention window. A background drain loop is wired into the app lifespan
  (`OUTBOX_WORKER_ENABLED`, `OUTBOX_*` settings). The DB delete remains the
  authoritative revocation (3.5.4), so a disabled/lagging worker only slows
  propagation.
- **Role-change response contract (`200` + `revocation_enqueued`).** The
  `PATCH {API_PREFIX}/users/update/{id}/` response is now `UserAuthorizationUpdate`
  — the public user plus `auth_generation` and `revocation_enqueued` — returned
  once the single transaction commits. It never implies downstream propagation has
  completed and never returns a post-commit `503`/`202` (3.5.2). A pure profile
  update reports `revocation_enqueued: false`.
- **Revocation-propagation metrics.** New `auth_user_service/services/outbox_metrics.py`
  registers `<prefix>_revocation_outbox_{enqueued,completed,retried,dead}_total`
  (labelled by `effect_type`) and the `<prefix>_revocation_outbox_propagation_seconds`
  histogram (commit→delivery latency) on the shared `/metrics` registry. JTIs are
  never used as label values.
- **Private API-key introspection endpoint (`POST /private/v1/api-keys/introspect`,
  §3.12).** The distributed half of the API-key authorization rule: a consumer
  service that does not share the issuer database resolves a **user API key** to
  the same canonical live owner principal `fa-auth-m8` uses locally. The route
  (`include_in_schema=False`) is gated by a dedicated `api-key-introspection`
  `ConsumerScope` — kept distinct from `introspection` so a JTI-status consumer is
  not implicitly granted key introspection. It follows the normative §3.12
  processing order: authenticate the internal consumer → verify the scope →
  consume a per-consumer anti-abuse allowance → resolve the key (hash lookup,
  revocation, expiry) → resolve the owner live → check activity/canonical
  consistency → derive the audience from the **authenticated consumer's registry
  identity** (never the request body) → verify the key carries it → compute the
  constrained principal → consume the key's functional quota → queue the
  `last_used_at` write-behind → return. The raw key travels as a redacted
  `SecretStr` body (a client-generated hash is never accepted; the key never
  appears in the URL, logs, traces, or error messages). Status matrix: `401`
  invalid/missing internal credential, `403` credential lacking the scope, one
  generic `200 {active: false}` for **every** unusable cause (unknown/revoked/
  expired key, missing/inactive/claim-inconsistent owner, or an audience the key
  does not carry — no account-state oracle), `200 {active: true, …}` with the
  minimized principal (owner role/superuser evidence ∩ the key's immutable access
  mode, plus `audience_id` and `key_expires_at`; never `is_active`, key hash/id,
  or email), `429`+`Retry-After` on functional-quota exhaustion with local-auth
  parity, and `503` on DB-unavailable, an unknown requested schema version, or
  strict-Redis quota unavailability (never fail-open). Because the normalized
  `api_key_audiences` relation lands in a later Expand change, **no key yet
  carries an audience**, so remote introspection currently answers `active: false`
  for every consumer — the documented fail-closed cutover in which no existing key
  silently becomes a cross-service credential. Supporting refactor:
  `authenticate_private_consumer` now returns the authenticated consumer id (the
  audience source; `require_private_scope` is a thin wrapper over it), and
  `resolve_api_key_owner_principal` is the shared non-raising owner-principal
  resolver used by both the local dependency (which maps the miss to the generic
  `401`) and this endpoint (which maps it to `active: false`), so the two paths
  cannot drift. New setting `API_KEY_INTROSPECTION_ANTIABUSE_PER_MINUTE`
  (default `600`) bounds the per-consumer anti-abuse ceiling, observed with the
  registry-bounded consumer id label only.

### Added — Live stateful downgrade gate as a repeatable suite (Phase 5 / Phase 7)

- New `tests/live/test_role_downgrade_gate.py` (Layer C, marks `live` /
  `live_stateful` / `require_token_mode("stateful")` / `require_redis`) turns the
  plan's writer→reader downgrade gate into a re-runnable module instead of a
  one-off manual attestation. It drives the bundled `fastapi_full` consumer end to
  end through the WRITER-gated category route Phase 7 introduced: a WRITER write
  succeeds; a superadmin `PATCH /users/update/{user_id}/` returns `200` with the
  advanced `auth_generation` and `revocation_enqueued: true`; the **already
  issued** token is then denied; and a freshly minted READER token reads
  categories but is refused a write with the canonical `403`.
- The discriminating assertion is the _read_ denial on the old token, not the
  write denial. A READER is entitled to read, so only the session revocation the
  downgrade triggered can refuse it — which separates "the session was revoked"
  from "the role check now fails". Confirmed discriminating by running the module
  against the same stack with the consumer switched to `TOKEN_MODE=hybrid`: the
  two revocation assertions fail there and the other four still pass.
- The module requires the consumer to be stateful and fail-closed and is skipped
  otherwise, so a hybrid/stateless stack reports a skip rather than a false
  failure. It provisions its own throwaway writer account and tears down every
  account and category it created. Documented in the README live-suite table.

### Security — Deletion-tombstone lifecycle completed (`REV-GEN-01`, 3.5.1)

- **The tombstone retention horizon now covers every artefact that can replay a
  deleted subject.** `tombstone_retention_seconds()` previously returned only
  `max(access-token TTL, refresh-session lifetime)`, with the remaining
  components deferred to "when the transactional outbox lands". It now returns
  the maximum of the access-token TTL, the refresh-session lifetime, the
  completed-outbox retention (`OUTBOX_COMPLETED_RETENTION_SECONDS`), and the new
  operator-declared consumer horizon.
- **New setting `TOMBSTONE_CONSUMER_HORIZON_SECONDS`** (default `3600`, range
  `0`–`2592000`) declares the one part of that horizon the issuer cannot observe
  from its own state: how long a _consumer_ may still hold a positive cache
  entry for the subject or replay a session-revoked event about it. Set it to
  the longest revocation-cache TTL / event-replay window across your consumers.
  It is a floor, never a ceiling — the effective retention is the maximum of all
  four values, so raising it is always safe. Documented in
  `auth_user_service/.example_env` and every maintained compose example's
  `auth.env.example`.
- **`cleanup_expired_tombstones` gained the normative outbox-reference guard.** A
  tombstone is now deleted only when the retention horizon has passed **and** no
  undelivered outbox effect still names its subject. `pending`, `leased`, and
  `dead` rows all block: a leased row is a pending row a worker currently holds,
  and a dead-lettered row awaits operator replay, so each can still act on the
  subject. The two guards are independent — a row dead-lettered indefinitely
  pins its subject's tombstone indefinitely, however long the horizon is — so the
  tombstone keeps denying every token minted for that subject. `completed` rows
  never block; their idempotency window is already folded into the horizon.
- No schema, migration, token, event, or introspection shape change: the guard is
  a read of the existing `revocation_outbox` table, and the widened horizon only
  retains tombstones longer.

### Security — Three hardening fixes (G8-9, G8-10, G8-11)

- **The admin user-create request now rejects a client-submitted
  `is_superuser` instead of silently overriding it (§3.1, G8-9).** New
  `UserAdminCreate` schema (the `POST /users/new_user/` request body) fails
  with `422` on any submitted `is_superuser`, `true` or `false`. Trusted
  internal callers (bootstrap seeding, OAuth provisioning) still construct the
  unguarded `UserCreate` directly and may set the server-derived flag
  explicitly. `UserRegister` (`POST /users/signup/`) gained the same guard,
  catching the key even though it declares no `is_superuser` field at all.
- **The audit and API-key retention purges can no longer loop forever
  (G8-10).** `purge_expired_audit_rows` and `purge_dead_api_keys` now raise
  `AuditPurgeStalledError`/`ApiKeyPurgeStalledError` if a claimed batch is
  re-selected unchanged after a commit — the symptom of a delete being
  silently suppressed (the exact PostgreSQL `BEFORE DELETE ... RETURN NULL`
  defect this plan already found and fixed once in the Layer B matrix).
  Previously the loop's only exit conditions were an empty or short batch,
  which a suppressed delete never produces.
- **The degraded API-key admission log line is now correctly formatted
  (G8-11).** `core/deps.py::_handle_api_key_redis_degraded` passed a 2-tuple
  as `_logger.warning`'s sole argument, so the fail-closed/fail-open admission
  decision rendered as a raw tuple repr instead of the intended logfmt line.
  Fixed to pass the format string and the key-id reference as separate
  arguments on both branches.

### Added — 4.6 dialect-declaration contract (testing and deployment updates)

- **Maintained-example dialect reassignment (one example per certified engine, §4.6):**
  `examples/docker_compose/rs256_m8` moves from `mariadb:12.3.2-ubi` to the pinned
  `mysql:8.4.10`, with `SELECTED_DB=Mysql` — it is now the maintained example that
  certifies real MySQL. `examples/docker_compose/quickstart_m8` keeps `mariadb:12.3.2-ubi`
  and now declares `SELECTED_DB=Mariadb` (previously `Mysql`, which is exactly the breaking
  migration above). `hardened_m8`, `metrics_m8`, `postgres_m8`, and `vault_dev_m8` are
  unchanged (PostgreSQL). The shared `examples/docker_compose/shared/db_init/init-db.sh`
  provisioning script gained real-MySQL client detection (`mysql` alongside `mariadb`/`psql`)
  so the reassigned `rs256_m8` stack can actually provision its databases.
- New automated maintained-example smoke flow (`.github/workflows/example-smoke.yaml`)
  exercises every maintained compose example on main/nightly/release CI: database startup
  → `alembic upgrade head` → application startup → health check → a minimal
  authentication/database smoke test.
- New `tests/integration/database/test_dialect_declaration.py` (Layer B) and
  `tests/core/db_utils_test.py` unit coverage prove every valid and invalid declared/actual
  engine combination across the three certified dialects.

### Added — Layer B database integration matrix and CI policy (`TEST-DB-01`, `TEST-LAYER-01`, §4.6)

- New `tests/integration/database/` suite: white-box validation of ORM mappings,
  transactions, Alembic migrations, constraints, locking, and concurrency against
  **ephemeral real database containers** on all three certified dialects at their pinned
  versions — PostgreSQL `postgres:18.4-alpine`, MySQL `mysql:8.4.10`, MariaDB
  `mariadb:12.3.2-ubi`. MySQL and MariaDB are separate certified dialects; one never
  certifies the other. Select with `pytest -m database_integration tests/integration/database
  --database=postgresql|mysql|mariadb`; the fixtures start a disposable container, or
  consume a service container with `FA_AUTH_IT_MODE=external`.
- Coverage: `upgrade head` from empty and from **every** supported prior revision; ORM-metadata
  versus migrated-schema consistency; Enforce failing and rolling back over un-repaired rows;
  the Expand → global legacy-session-revocation → Enforce cutover proving legacy sessions are
  revoked and never backfilled (previously proven only at service level); the role/flag
  equivalence `CHECK` in both directions separated from `NOT NULL`; native enum representation;
  `BIGINT auth_generation`; tombstone persistence without a foreign key; `api_key_audiences`/
  `RateLimit` `ON DELETE CASCADE`; `ApiKey.access_mode` default backfill; outbox uniqueness
  and indexes; `security_policy` `SELECT ... FOR UPDATE` contention; outbox `FOR UPDATE SKIP
  LOCKED` claiming; both horizon-bounded purges batching under real contention; the **two-connection
  last-superuser race** and the **concurrent-login-during-downgrade generation race** (neither
  expressible on the SQLite surrogate); rollback after partial failure; and every 3.5.4 revocation
  path re-proven with Redis unavailable through the real v2 JTI-status route.
- New `.github/workflows/database-integration.yaml`. The matrix runs on every database-sensitive
  pull request (path-filtered) and in full on main, nightly, and release. **`Database integration
  matrix` is the single stable required check** — it also reports success when path filtering
  determined no database-sensitive file changed. `tests/test_ci_policy.py` locks the pinned
  images, the dialect coverage, the aggregate check's name and pass-on-skip behaviour, and the
  Docker-free unit gate against silent drift.
- The default `pytest` run is unchanged and still Docker-free: `pytest.ini` deselects the new
  `database_integration` marker, so the 100% unit-coverage gate measures exactly what it measured
  before.

### Added — Declared coverage gate for the bundled example (P9-15, G9-12)

- The `example-tests` CI job ran the bundled example's suite with **no
  `--cov-fail-under` at all**, so the example's coverage could regress silently
  while the issuer's held at 100%. The example now carries its own
  `examples/fastapi_full/.coveragerc` and declares an enforced floor in
  `examples/fastapi_full/pytest.ini` (`--cov`, `--cov-config`, branch coverage,
  `--cov-fail-under=95`; measured 95.68% when introduced). The number is not
  100 and is not meant to be — the point is that it is declared, justified, and
  enforced rather than absent.
- Every omission is named and reasoned in `.coveragerc` the way the issuer's
  own `.coveragerc` names its live-tested-only surfaces: the ASGI entrypoint,
  the settings bootstrap, the SSE bridge consumer (`core/events.py`, a live
  surface by construction), the API-key-gated router that only exists when
  `API_KEY_INTROSPECTION_ENABLED=true`, and the Alembic chain that Layer B
  gates on real engines. What remains under the floor is listed in the config
  too, so the gap is visible rather than absorbed — none of it is an
  authorization or audit surface.
- `app/routes/category.py`'s three not-found branches are now covered
  (`examples/fastapi_full/tests/test_routes_category_missing.py`), including the
  asymmetry they document: `read_item` answers `200` with `success=False` for a
  missing row while `update_item` and `delete_item` answer `404`. Asserted as it
  ships; no item owns changing the example's response contract.
- Bundled-example suite: **213 passed** (was 208).

### Added — Layer B gate for the bundled example's audit triggers (`TEST-DB-01`, §4.6)

- New `tests/integration/database/test_example_audit_triggers.py`. The consumer example's
  `app_privileged_action_audit` mirrors the issuer's write-once / no-targeted-delete contract
  and its Expand migration installs the matching guard trigger, but that half of the mirror had
  no gate anywhere: the example's own suite runs on SQLite, where the migration never runs and
  by the example's own `_PURGE_GUARDED_DIALECTS` design no trigger exists, and
  `example-smoke.yaml` proves a migration _applies_, never that an `UPDATE` or a targeted
  `DELETE` is _rejected_. The guarantee was attested rather than gated.
- The module now asserts on every certified engine exactly what `test_audit_and_purge.py`
  asserts for the issuer's table: an `UPDATE` is rejected, a targeted `DELETE` without the
  purge-authorization flag is rejected — both matched against the guard's own message text, so
  "the trigger rejected this" is distinguishable from any other statement failure — the
  authorized purge clears the guard and **the rows are actually gone**, and an audit row
  survives the deletion of what it describes, with no foreign key declared on the real engine.
- The chain is applied through the **example's own** `alembic/env.py` — the config the deployed
  consumer runs — against its own private version table, and the purge exercised is
  `fastapi_full.app.audit.purge_expired_audit_rows` itself rather than a re-implementation, so
  the `_PURGE_GUARDED_DIALECTS` toggle is what performs the authorization dance. `EngineSpec`
  gained `app_version_locations` beside `version_locations`: every certifying compose stack
  ships the `m8_app` chain next to the `auth_user` chain, so one dialect selector covers both.
- `database-integration.yaml` installs the example's audit import chain (`fastapi-m8`,
  `python-slugify`) on top of the issuer's dev requirements — deliberately not
  `examples/fastapi_full/requirements_base.txt` as a whole, whose `redis>=8.0.1` line
  contradicts the issuer's `redis<6.0.0` pin — and its database-sensitivity path filter now
  covers `examples/fastapi_full/{alembic,app,db_models,core}/`.

### Fixed — PostgreSQL privileged-action audit guard suppressed the retention purge

- The PostgreSQL guard trigger installed by the audit-table Expand migration returned `NULL`.
  In a `BEFORE ... FOR EACH ROW` trigger that **silently suppresses** the row operation, so the
  authorized retention purge deleted nothing and `purge_expired_audit_rows` looped forever against
  PostgreSQL. The function now returns `OLD` on the authorized delete path (the `UPDATE` branch
  raises unconditionally and never reaches it). MySQL/MariaDB were unaffected — their triggers only
  `SIGNAL` and have no return-value semantics. Fixed in the issuer chain (`postgres_m8`) and in
  the bundled example's `m8_app` chains (`postgres_m8`, `metrics_m8`); no deployment has applied
  these unreleased revisions, so they are corrected in place rather than chained. Found by the new
  Layer B suite: the pre-existing live test asserted only that the authorized delete raised no
  exception, which it did not.

### Added — Dead-key retention purge + live-key cap correction (Phase 7, `APIKEY-LIFECYCLE-01`)

- New `purge_dead_api_keys()` (`services/api_keys.py`), modelled directly on
  `purge_expired_audit_rows`: a superadmin-gated, horizon-bounded bulk delete of dead `ApiKey`
  rows — revoked (dated by `updated_at`) or expired (dated by `expires_at`, with `expires_at IS
  NULL` never eligible on the expiry basis) — checked against a **dedicated**
  `API_KEY_PURGE_MIN_RETENTION_SECONDS` floor (default ≥ 90 days, independent of
  `AUDIT_PURGE_MIN_RETENTION_SECONDS`) and batched under `FOR UPDATE SKIP LOCKED`. Deleting the
  parent row lets the existing `ON DELETE CASCADE` clear its `api_key_audiences` and `RateLimit`
  children in one operation — no audience-only delete path exists. The purge accepts no
  key-id/owner-id/row-scoping parameter (signature-shape locked) and writes one `delete`
  privileged-action audit row (actor, window, rows removed) timestamped after the horizon so it
  survives its own purge (G7-8).
- Exposed as `POST /security/api-keys/purge` — `get_current_active_superuser`-gated,
  `include_in_schema=False`, rate limited by the new `ApiKeyPurgeRateLimiter`
  (`security:api_key_purge:` prefix, already covered by every maintained compose example's
  `~security:*` ACL pattern), floor rejection → `400`.
- The per-user creation cap (`routes/api_keys.py::create_api_key`) now excludes expired-but-unrevoked
  keys in addition to revoked ones, so the live-key maximum bounds _usable_ credentials — an expired
  row no longer forces a manual revoke before a replacement can be issued. The purge, not the cap,
  is what bounds total rows.

### Added — API-key audience readback on owner and superadmin key views (Phase 7, `APIKEY-AUD-02`)

- `ApiKeyPublic` (`GET /profile/api-keys/`, `GET /profile/api-keys/{key_id}`, `GET /profile/api-keys/verify`)
  and `ApiKeyAdminPublic` (`GET /api-keys/by-user/{user_id}/`) now return the key's persisted audience ids
  as a plain `audiences: list[str]`, read back from the normalized `api_key_audiences` relation — a
  previously set-once, invisible binding is now auditable by the owner and by a superadmin (G7-7).
- Implemented as an explicit projection (`ApiKeyPublic.from_key`/`ApiKeyAdminPublic.from_key` in
  `db_models/api_keys.py`), never a bare `list[str]` field validated straight off the ORM row —
  `ApiKey.audiences` is a list of `ApiKeyAudience` rows, and a direct `from_attributes` validation
  against `list[str]` would fail. The owner and superadmin list queries add `selectinload(ApiKey.audiences)`
  so a listing stays single-query.

### Added — Consumer-side privileged-action audit trail in `examples/fastapi_full` (Phase 7, G7-6)

- New `app_privileged_action_audit` table (`examples/fastapi_full/db_models/privileged_action_audit.py`)
  mirroring the issuer's contract for the data the example owns: append-only, no foreign key to the actor
  or the target row (so it outlives both), `row_pk` and `target_owner_id` stored as text, `actor_role`
  stored as a text snapshot.
- New `examples/fastapi_full/app/audit.py` owns the rules: `record_privileged_action()` writes exactly
  one row **in the caller's transaction** (flush, never commit), so a category mutation can never commit
  without its audit row; `record_cross_owner_category_action()` is the single place deciding that only a
  mutation of _non-owned_ data is privileged; and `read_audit_page()` owns the superadmin-all / admin-own
  read scope.
- The category routes now record every superadmin cross-owner `add`/`edit`/`delete`. A delete captures the
  primary key and the owner **before** the row is removed. Mutations of one's own data and refused mutations
  write nothing. The API-key-gated create can never reach a cross-owner mutation (§3.11), so it writes no
  audit row.
- New `GET /security/audit-log` (ADMIN-gated, `include_in_schema=False`, read-only) and
  `POST /security/audit-log/purge` (superadmin-only) in `examples/fastapi_full/app/routes/audit.py`.
  The purge is the table's only removal path: horizon-bounded, batched (`FOR UPDATE SKIP LOCKED`),
  floor-enforced (new example settings `AUDIT_PURGE_MIN_RETENTION_SECONDS`, default >= 90 days, and
  `AUDIT_PURGE_BATCH_SIZE`, default 500 — a shorter window is rejected with `400`), and it writes its own
  maintenance row timestamped after the horizon. Neither the request body nor the purge signature accepts a
  row identifier, so a targeted delete is not expressible.
- Additive **Expand** Alembic migration creating the table on every maintained compose example's `m8_app`
  chain (`postgres_m8`, `metrics_m8`, `quickstart_m8`, `rs256_m8`), installing the `BEFORE UPDATE`/
  `BEFORE DELETE` guard triggers that make the write-once/no-targeted-delete contract schema-level on
  Postgres, MySQL, and MariaDB alike.
- `examples/fastapi_full/core/deps.py` and `app/deps.py` now also surface `get_current_active_admin`
  (from `fastapi-m8` 4.2.0).

### Fixed — Owner comparison in `examples/fastapi_full` category authorization

- `Category.owner_id` is a raw `CHAR(36)`, so a row loaded from the database carries its owner as **text**
  while the authenticated principal's id is a `uuid.UUID`. The direct `item.owner_id != current_user.id`
  comparison was therefore true for every owner, denying a non-superadmin WRITER `403` on the row it owns.
  New `app.ownership.as_owner_id()`/`is_owned_by()` normalise both sides; the category read/edit/delete
  authorization and the audit cross-owner classification now both use them.

### Security — Ownership preservation in `examples/fastapi_full` (Phase 7, G7-5)

- Owner is now resolved by the server, never set by a request body. `CategoryCreate`/`CategoryUpdate`
  (`examples/fastapi_full/db_models/categories.py`) set `extra="forbid"`, so a body carrying `owner_id`
  is rejected with `422` instead of being silently dropped — previously ownership survived an edit only
  because `CategoryUpdate` happened to omit the field.
- New `examples/fastapi_full/app/ownership.py` owns the rules: `resolve_create_owner_id()` returns the
  actor's id only when the actor is the intended owner, `category_update_values()` strips every ownership
  key before an edit reaches the row, and `is_canonical_superuser()` centralises the dual-evidence predicate.
  New `db_models.categories.build_category()` copies only content fields onto the row, so no payload can
  reach the ownership column.
- A cross-owner create is superadmin-only and requires an explicit `target_owner_id` that must resolve to
  an existing user. It never defaults to the actor: a non-superadmin actor gets `403`, an unknown target
  `404`, and an unreachable or unconfigured issuer `503` — no path substitutes the actor's id for a target
  that was refused, unknown, or unverifiable. The API-key-gated create always refuses a cross-owner target
  (§3.11 caps key decisions at WRITER).
- New `examples/fastapi_full/core/user_directory.py` resolves the target owner over the issuer's owned HTTP
  contract (`GET {AUTH_PREFIX}/users/get/{user_id}/`, derived from `INTROSPECTION_URL`) with the caller's
  own bearer token — the consumer never reads the auth service's user table. Fail-closed on every
  non-definitive outcome; errors carry a bounded reason code only, never the token or the response body.
- New bundled-example unit suite (`examples/fastapi_full/tests/`) with its own `pytest.ini`, gated by the
  new `example-tests` CI job and locked by `tests/test_ci_policy.py`.

### Added — Superadmin audit retention-purge maintenance action (Phase 7, 3.5.1)

- `POST /security/audit-log/purge` (`auth_user_service/routes/security.py`): the append-only
  `privileged_action_audit` table's sole removal path — a `get_current_active_superuser`-gated bulk delete
  of rows older than a chosen retention window (`1w`/`1m`/`3m`/`6m`/`1y`), enforcing a minimum-retention
  floor (new settings `AUDIT_PURGE_MIN_RETENTION_SECONDS`, default >= 90 days, and `AUDIT_PURGE_BATCH_SIZE`,
  default 500). A window shorter than the floor is rejected with `400`; lowering the floor is an explicit
  operator config change, never a per-call parameter.
- `auth_user_service/services/audit.py::purge_expired_audit_rows`: the batched (`FOR UPDATE SKIP LOCKED`)
  delete implementation, mirroring the outbox worker's batching so a large purge never holds one long-lived
  lock. There is deliberately no row-id parameter — the horizon is the only selector, so this can never
  become a targeted single-row delete. The purge always writes its own `delete` maintenance audit row
  (actor, window, rows removed) via the existing `record_privileged_action`, timestamped after the horizon
  it was computed from, so it always survives the purge that wrote it (mirrors the tombstone
  retention-horizon + guarded-cleanup pattern, 3.5.1).
- New `AuditPurgeRateLimiter` (`auth_user_service/core/client.py`), keyed by caller user id under the
  existing `security:` ACL prefix (no ACL change needed); route excluded from the OpenAPI schema like its
  `audit-log` sibling.
- `auth_user_service/route_inventory.json` gains the new route entry (`admin` exposure); `README.md`
  documents the audit trail and purge contract in a new _Privileged-action audit trail and retention purge_
  subsection.

### Added — Consume the SDK canonical fixture matrix (Phase 5, FIXTURE-01)

- Raise the `auth-sdk-m8` floor in `auth_user_service/requirements_base.txt` to `>=3.1.0,<4.0.0` to consume
  the expanded, checksummed `authorization_matrix.json` (schema version `"2"`) from
  `auth_sdk_m8.testing.load_authorization_fixture_matrix()`.
- `tests/routes/test_private_fixture_matrix_contract.py` drives the issuer's own `JtiStatusRequest`/
  `ApiKeyIntrospectionRequest` schemas and the `check_jti_status`/`introspect_api_key` route handlers
  directly from the canonical fixture data (JTI-status v1/v2, API-key introspection shapes, local/remote
  principal equivalence, and the audience/capability-policy matrix) instead of locally invented expectations,
  so an SDK-side contract drift fails this suite too.
- Raise the bundled `examples/fastapi_minimal/requirements.txt` and
  `examples/fastapi_full/requirements_base.txt` `fastapi-m8` floor to `>=4.1.0,<5.0.0`, matching the
  coordinated `auth-sdk-m8 3.1.0` / `fastapi-m8 4.1.0` fixture-consumption bump so both maintained examples
  install the SDK/fastapi-m8 pair that ships the expanded fixture matrix.

### Changed

- **Issuer SDK floor raised to `auth-sdk-m8 >=3.0.0,<4.0.0`** (was
  `>=2.1.1,<3.0.0`) in `auth_user_service/requirements_base.txt`, with the matching
  `requirements_prod.lock` pin (`auth-sdk-m8==3.0.0`). The `3.0.0` major ships the
  canonical role/`is_superuser` invariant and the shared, framework-neutral
  authorization policy (`has_superuser_privileges`, `validate_privilege_claims`).
- **CT-1 CONTRACT_VERSION 0.9→1.0.** `auth_user_service/core/service_meta.py` and the
  two example consumers (`fastapi_full`, `fastapi_minimal`) now declare
  `CONTRACT_VERSION = "1.0"`. The CONTRACT_RANGE (`>=1.0.0 <2.0.0`) and the service
  version are unchanged. Aligns the declared contract to the 1.x stable line that
  retired the legacy single-`PRIVATE_API_SECRET` private-API gate.
- **Live-test harness aligned to security-tests-m8 0.3.0.** All per-stack
  `test.env(.example)` files and `shared_live_tests` now carry `LIVE_TEST_INTERNAL_AUTH_BASE`
  (F06 fix — targets the internal service-to-service entrypoint for per-consumer
  legacy-shape probes on hardened stacks that block `/private` at the public edge) and
  document `LIVE_TEST_HEALTH_DETAIL_CREDENTIAL` (9.3 / Design-B opt-in for deep
  `/health` detail; ungated body is always the constant liveness response).
- **Canonical `superuser` test fixture.** `tests/conftest.py`'s `superuser`
  fixture now carries `role=SUPERADMIN` (was `role=USER`) so it satisfies the new
  role/flag invariant.

### Security (continued)

- **Canonical superuser authorization — no flag-only privilege checks.**
  `get_current_active_superuser` and every direct privileged-flag check
  (`routes/users.py`, `routes/profile.py`, `services/dashboard.py`) now authorize
  through the shared SDK `has_superuser_privileges(role, is_superuser)`
  dual-evidence predicate instead of the bare `is_superuser` flag. An
  `is_superuser=true` flag paired with a non-`SUPERADMIN` role (or the inverse) can
  no longer grant superuser access.
- **Persisted privilege claims validated before token signing.**
  `AuthController.create_auth_tokens` — the single login/refresh signing chokepoint —
  validates the persisted `role`/`is_superuser` pair via the SDK before issuing a
  token. An inconsistent row fails closed (HTTP 500) and emits a bounded,
  secret-free security event
  (`event=token.sign.blocked reason=inconsistent_privilege_claims`); an inconsistent
  access token is never signed.
- **`is_superuser <=> role == SUPERADMIN` enforced at the model, service, and
  database layers.** `auth_user_service/db_models/users.py` adds the named DB check
  constraint `ck_user_superuser_role_consistency`
  (`is_superuser = (role = 'SUPERADMIN')`, compared against the verified persisted
  enum member label `'SUPERADMIN'`, NULL-safe via the existing `NOT NULL` columns)
  plus a model invariant that fires on `User.model_validate`. `is_superuser` is now
  **derived evidence** of the authorized role, never a client-submitted switch:
  `UserController.create_user`/`update_user` derive the flag server-side from the
  role (`SUPERADMIN → true`, all others → `false`) in one place, ignoring any
  client-supplied value, so a caller can never submit an inconsistent or
  self-elevating pair. The DB constraint stays authoritative for direct SQL and
  race paths.
- **CI AST guard bans direct `is_superuser` authorization checks.**
  `auth_user_service/scripts/check_no_direct_superuser_auth.py` (wired into the CI
  `lint` job) fails the build on any boolean authorization decision that reads
  `<user>.is_superuser` directly; the only sanctioned path is the SDK dual-evidence
  predicate `has_superuser_privileges(role, is_superuser)`. Serialization and ORM
  column use are unaffected.
- **Last-superuser protection on demotion, deactivation, and deletion.** A role
  change, deactivation, or deletion that would remove the last active canonical
  superuser is now rejected with `409 last_superuser_required`, evaluated under
  the portable superuser-set lock so a concurrent set mutation cannot slip past
  the check (3.5.3).
- **No self-promotion.** An actor may never raise their own role via the admin
  update route; the attempt returns `403` (role-administration matrix, 3.10).
  Self-demotion and self-deletion remain allowed, subject only to the
  last-superuser rule — the previous blanket `403` "super users may not delete
  themselves" guard on `DELETE /users/delete/{id}/` is **replaced** by that rule.
- **Deactivation revokes the owner's API keys.** Setting `is_active=false` now
  marks every one of the user's API keys `revoked=true` in the same transaction,
  and reactivation never clears `revoked` — an incident-response deactivation can
  no longer silently re-arm possibly compromised credentials when the account is
  re-enabled (3.11). Every activation transition (both directions) also bumps the
  authorization generation and revokes the user's sessions.

---

## [1.1.0] — 2026-07-02 · Security-remediation hardening + toolchain/env alignment

> **Consolidates the never-tagged `1.0.1` fix.** The `1.0.1` `db_data/` reset fix
> (below, under _Fixed_) was drafted but never published as a git tag; it ships as
> part of `1.1.0`. The package `__version__` and the `fastapi_full` /
> `fastapi_minimal` example consumers are aligned to `1.1.0`; the issuer `/meta`
> `CONTRACT_RANGE` stays `>=1.0.0 <2.0.0` (no contract break).
>
> **Toolchain floors raised.** The example consumers move to
> `fastapi-m8 >= 3.3.0` (was `>= 3.2.0`) and the issuer to `auth-sdk-m8 >= 2.1.1`
> (was `>= 2.1.0`) in `auth_user_service/requirements_base.txt`. `fastapi-m8 3.3.0`
> itself requires `auth-sdk-m8 >= 2.1.1`, so the whole chain converges on one SDK
> version in a shared virtualenv. The pinned `requirements_prod.lock` already
> resolves `auth-sdk-m8==2.1.1`, so the floor bump needs no lock regeneration.

### Security

- **API-key rate limiting now fails closed in production/strict (11.3).** When
  Redis is unavailable, valid API keys were previously admitted with no
  rate-limit ceiling unless `API_KEY_STRICT_RATE_LIMIT=true` was set separately.
  Strict behaviour is now **inherited** from any production/strict posture
  (`ENVIRONMENT=production`, `STRICT_PRODUCTION_MODE=true`, or
  `AUTH_STRICT_MODE=true`) via the new
  `Settings.effective_api_key_strict_rate_limit` — such deployments return `503`
  instead. Non-production, non-strict development still fails open but now logs
  the admission as unsafe. Both paths emit a `degraded_decision_total`
  (`control="api_key_rate_limit"`) metric sample; logs carry only the opaque key
  id, never the raw key. Hardened production env example sets
  `API_KEY_STRICT_RATE_LIMIT=true` explicitly for auditability.
- **Release images now install a hash-locked dependency set (11.8).** Non-development
  Docker builds no longer resolve the loose lower-bound ranges in
  `requirements_base.txt` / `requirements_prod.txt` at build time. They install
  from the new fully pinned, `sha256`-hashed `auth_user_service/requirements_prod.lock`
  via `pip install --require-hashes`, so rebuilding the same source cannot silently
  pull a different dependency graph and the published SBOM matches what shipped. All
  packages (including the internal `auth-sdk-m8`) resolve from public PyPI only. The
  development build path is unchanged. Regeneration and audit steps are documented in
  the README; the lock, the Dockerfile `--require-hashes` install, and the
  SBOM-reflects-locked-env invariant are enforced by
  `tests/security/test_dependency_lock.py`.

### Changed

- **Example-consumer dependency floors raised** to `fastapi-m8 >= 3.3.0,<4.0.0`
  in `examples/fastapi_full/requirements_base.txt` and
  `examples/fastapi_minimal/requirements.txt`, with the issuer moved to
  `auth-sdk-m8 >= 2.1.1,<3.0.0`. The DOCKERHUB integration snippet is bumped to
  match.
- **Env examples aligned and documented across the service, `fastapi_full`, and
  every `examples/docker_compose/*` stack.** `examples/fastapi_full/.example_env`
  now documents the keys its runnable `.env` already used (`SECRET_KEY`,
  `GFORM_PREFIX`, `PROMPTS_PREFIX`, `TOKEN_STRICT_VALIDATION`,
  `EVENT_SIGNING_ENABLED`/`EVENT_SIGNING_KEY`, `REVOCATION_CACHE_TTL_SECONDS`);
  the issuer `.example_env` documents the opt-in `HEALTH_DETAIL_CREDENTIAL` gate;
  and every stack's live-test config gained an explicit `LIVE_TEST_AUTH_HEALTH_URL`.

### Fixed

- **Route-inventory test is robust to FastAPI ≥ 0.137 lazy router inclusion.**
  `include_router` no longer flattens sub-routes into `app.routes` (it inserts an
  opaque `_IncludedRouter`), which made `tests/security/test_route_inventory.py`
  report every inventory entry as stale under a freshly resolved FastAPI. The
  test now descends through both the flattened (≤ 0.136) and nested (≥ 0.137)
  shapes to reconstruct the full route surface. The two `api_key.rate_limit_*`
  degraded-mode log lines carry an explicit `# nosec B106` (the `ref` field is
  the opaque key id, not a secret), matching the existing logger suppressions.
- **rs256 stack could not run the per-consumer private-API live checks.**
  `rs256_m8/auth.env` was missing `PRIVATE_API_CONSUMERS` (and `api.env` its
  `INTERNAL_CLIENT_ID`), so the `example-api` consumer the security suite
  authenticates as was never registered — every `/private/*` call failed closed.
  Both are now set, matching the other stacks and the stack's own `*.env.example`.
- **Per-stack live-test root variable was a copy-paste of `HARDENED_M8_STACK_ROOT`.**
  The `metrics`/`postgres`/`quickstart`/`rs256`/`vault_dev` `test.env` and
  `test.env.example` files referenced the hardened stack's variable name; each now
  uses its own `<STACK>_M8_STACK_ROOT` (the runner keys off
  `LIVE_TEST_DEPLOYMENT_ROOT`/`LIVE_TEST_REPO_ROOT`, so behaviour is unchanged —
  the fix is documentation correctness).
- **`examples/docker_compose/shared/scripts/init-common.sh` — `--reset-db` now
  removes a container-owned `db_data/`** (originally staged for the never-tagged
  `1.0.1`). PostgreSQL creates `db_data/` as its own container uid (e.g. `70`,
  mode `0700`), so a host-side `rm -rf db_data/` fails with "Permission denied" on
  WSL2/Linux bind mounts, leaving stale data that silently blocks re-init. The
  reset now tries the host `rm` first and falls back to a throwaway root `alpine`
  container (`docker run --rm -v "$(pwd):/work" alpine rm -rf /work/db_data`) to
  delete the container-owned directory, erroring out with a `sudo` hint only if
  both fail. Backported from `media-service-m8`'s stack tooling; the two repos'
  `init-common.sh` are now byte-identical.

---

## [1.0.0] — 2026-06-25 · First stable line — per-consumer private-API auth (legacy `PRIVATE_API_SECRET` gate retired), short-TTL service tokens, dual-key token encryption

> **First `1.x` release.** `1.0.0` is the first stable line of `fa-auth-m8`,
> reclaiming the version after the security-remediation `0.9.x` baseline. It
> supersedes the abandoned early `1.x`/`2.x` tags, which were never real
> `fa-auth-m8` releases. The package `__version__`, the issuer `/meta`
> `CONTRACT_RANGE` (now `>=1.0.0 <2.0.0`), and the `fastapi_full` / `fastapi_minimal`
> example consumers are all aligned to `1.0.0`.
>
> **Requires `auth-sdk-m8 >= 2.1.0` (and `< 3.0.0`)** — pin bumped in
> `auth_user_service/requirements_base.txt`. This consumes the SDK's 9.1
> verification primitives (`ConsumerCredentialRegistry`, `make_consumer_authorizer`)
> and keeps the issuer on the **same SDK version the example consumers resolve**:
> their `fastapi-m8 >= 3.2.0` floor requires `auth-sdk-m8 >= 2.1.0`, so a shared
> virtualenv installs one consistent SDK across issuer and consumers. The `2.1.0`
> floor also carries the `pydantic-settings >= 2.14.2` security patch
> (symlink-traversal hardening in the nested-secrets source). 2.0.0 already
> **single-mounts** the liveness `/ping` route (served only at
> `{API_PREFIX}/ping` and advertised in the schema; the root `/ping` is no longer
> mounted) — a breaking change vs the 1.5.0 dual-mount; the `/ping` test is
> updated accordingly.

### Removed — BREAKING

- **Legacy single-`PRIVATE_API_SECRET` private-API gate retired** (plan item —
  `PRIVATE_API_SECRET` retirement, fa-auth-m8 side). The `/private/*` routes no
  longer accept a single shared `X-Internal-Token` matching `PRIVATE_API_SECRET`.
  Per-consumer credentials (`X-Internal-Client` + `X-Internal-Token`, authorized
  against `PRIVATE_API_CONSUMERS`) or short-TTL service tokens are now the **only**
  way to pass `require_private_scope`. With no `PRIVATE_API_CONSUMERS` configured
  every `/private/*` call fails closed (`401`) and the service-token exchange stays
  disabled (`404`); startup logs the misconfiguration loudly (`main.py`).
  `verify_private_api_secret` is removed from `auth_user_service.core.deps`.
  **Migration:** every internal caller must present a per-consumer credential —
  the retirement gate was cleared by every live consumer adopting them (fastapi-m8
  3.1.0 + media-service-m8). `PRIVATE_API_SECRET` itself stays required: it still
  signs the short-TTL service tokens and backs `/health` detail-gating + `/metrics`
  (1.4). `test_consumer_private_auth.py` now asserts the no-registry-denies-all
  fail-closed posture in place of the retired legacy-fallback test.

### Added

- **Per-consumer scoped private-API credentials** (plan item 9.1, near-term —
  issuer side). New `PRIVATE_API_CONSUMERS` setting maps consumer ids → scoped,
  hashed-at-rest secrets. When configured it **replaces** the single shared
  `PRIVATE_API_SECRET` on the private routes: each consumer presents
  `X-Internal-Client` + `X-Internal-Token` and is authorized only for its granted
  scopes (`introspection` / `event-stream` / `user-create`; **deny-by-default**),
  bounding the blast radius to one consumer. `auth_user_service/core/consumer_registry.py`
  builds an `auth_sdk_m8` `ConsumerCredentialRegistry` from config, auto-detecting
  plaintext vs the portable `sha256$<salt>$<digest>` hashed form. The `/private`
  routes are gated per-route by scope via the new
  `auth_user_service.core.deps.require_private_scope`.

- **Short-TTL scoped service tokens** (plan item 9.1, medium-term). New
  `{API_PREFIX}/private/v1/service-token` exchange: a consumer authenticates with
  its bootstrap credential and receives an OAuth-client-credentials-style JWT
  carrying a (narrowable) subset of its granted scopes, presented as
  `Authorization: Bearer <token>` on subsequent private calls. Tokens are signed
  with `PRIVATE_API_SECRET` (HS256), isolated from user tokens by a dedicated
  audience + `type=service` claim, and expire after `SERVICE_TOKEN_TTL_SECONDS`
  (default 300). Rotation comes from the short TTL; the per-consumer bootstrap
  secret rotates rarely. `/metrics` keeps its static scrape credential (no token
  model). `auth_user_service/services/service_token.py`.

- Tests (`tests/security/test_consumer_private_auth.py`) cover the plan's
  required matrix — wrong consumer secret rejected, consumer A cannot use
  consumer B's secret, expired service token rejected, scope violation denied —
  plus the **no-registry fail-closed** posture (every credential shape denied
  `401` once the legacy fallback is retired), the encoded/plaintext loader paths,
  and the exchange route (mint / narrow / escalation-denied / disabled-without-registry).

- **No-downtime `TOKENS_ENCRYPTION_KEY` rotation** (plan item 6.2-pre — the code
  prerequisite that unblocks the 6.2 rotation playbooks). New optional
  `TOKENS_ENCRYPTION_KEY_OLD` setting: when present, `SecurityHelper` builds a
  `MultiFernet([new, old])` so external OAuth token payloads encrypted under the
  previous key stay decryptable (new→old fallback) while new writes use the
  current key — a Fernet key rotation no longer invalidates persisted tokens. The
  key is strength-validated (`secret_keys`) and redacted from debug output
  (`secret_fields`) only when set; unset (the default) keeps single-key behaviour.
  Wired through both persistence call sites (`services/auth.py`,
  `routes/sessions.py`). **`SESSION_SECRET` rotation decision:** accept the
  bounded re-auth window — Starlette's `SessionMiddleware` has no native key-list,
  and the cookie `max_age=3600` already caps a rotation's blast radius to ≤1h of
  re-auth, so no fallback-capable signer is shipped (documented in
  `core/config.py` and `examples/docker_compose/SECURITY.md`). New tests in
  `tests/core/security_test.py` (cross-key decrypt, primary-key-on-write,
  no-fallback failure, single-key `MultiFernet`) and
  `tests/security/test_settings_validators.py` (optional default, strength
  enforcement, `changethis` rejection, debug-output redaction). README env table,
  `.example_env`, every compose `auth.env*` example, and the SECURITY.md secret
  inventory + leaked-key playbook document the dual-key path.

### Changed

- **Example stacks migrated to the per-consumer `1.0.0` issuer image + live-test
  harness alignment (security-tests-m8 ≥ 0.2.0).**
  - `hardened_m8` (base + production overlay) and `vault_dev_m8` now pin the issuer
    image `tepochtli/fa-auth-m8:1.0.0` (was `0.9.9`), so every example stack runs a
    per-consumer issuer (the source-built stacks already did). `1.0.0` ignores the
    legacy single `X-Internal-Token` gate — `PRIVATE_API_CONSUMERS` + per-consumer
    `X-Internal-Client` (or short-TTL service tokens) is the only private-API path.
  - `rs256_m8`: activated the per-consumer config it previously shipped commented —
    `PRIVATE_API_CONSUMERS={"example-api":…}` in `auth.env.example` and
    `INTERNAL_CLIENT_ID=example-api` in `api.env.example`.
  - All stack `test.env` / `test.env.example` and `shared_live_tests/env.example`
    gain `LIVE_TEST_PRIVATE_API_CLIENT_ID=example-api` (sent as `X-Internal-Client`;
    enables the harness F06 legacy-detection check) and a documented, opt-in
    `LIVE_TEST_HEALTH_DETAIL_CREDENTIAL` (unlocks the deep `/health` detail via the
    dedicated credential decoupled from `PRIVATE_API_SECRET`). `shared_live_tests`
    README env table aligned.
- **Dependency floors raised for the `auth-sdk-m8 2.1.0` / `fastapi-m8 3.x`
  alignment.** `auth_user_service/requirements_base.txt` now pins
  `auth-sdk-m8>=2.1.0,<3.0.0` (was `>=2.0.0`) and `pydantic_settings>=2.14.2`
  (was `>=2.14.1`). The example consumers move to `fastapi-m8>=3.1.0,<4.0.0`
  (was `>=2.1.0,<3.0.0`; see the per-consumer floor note below) in
  `examples/fastapi_full/requirements_base.txt` (also `pydantic_settings>=2.14.2`)
  and `examples/fastapi_minimal/requirements.txt`.
  `fastapi-m8 3.x` requires `auth-sdk-m8>=2.0.1,<3.0.0` (the consumer floor of
  `3.2.0` raises it to `>=2.1.0`), so the whole stack pins to the single-mount
  `/ping` SDK and the `pydantic-settings 2.14.2` security patch on a single
  shared SDK version. No consumer code changes: the public `fastapi_m8` API surface
  used by the examples is unchanged across the major. Docs aligned to the SDK
  2.0.x single-mount `/ping` (root `README.md` route table + service-triad note,
  and `examples/docker_compose/SECURITY.md` public-route table + bring-up check
  now reference `{API_PREFIX}/ping`). The removed `TOKEN_ALGORITHM` knob was
  already migrated to `ACCESS_TOKEN_ALGORITHM` across every compose stack.
- **Per-consumer credentials are now mandatory for the private API.** The 9.1
  issuer side originally landed additively (legacy single-`PRIVATE_API_SECRET`
  gate kept as an opt-out default); `1.0.0` **retires that fallback** (see
  _Removed — BREAKING_). `PRIVATE_API_CONSUMERS` must be configured for any
  `/private/*` traffic; `PRIVATE_API_SECRET` remains required for service-token
  signing and `/health` + `/metrics` gating.
- **Version bumped to `1.0.0`** across `auth_user_service` (`__version__`), the
  issuer `/meta` `CONTRACT_RANGE` (`>=1.0.0 <2.0.0`, was `>=0.9.9 <0.10.0`), and
  the `fastapi_full` / `fastapi_minimal` example consumers (`__version__` +
  `CONTRACT_RANGE`). `tests/core/test_service_meta.py` asserts the new range.
- **Env examples rewired to the per-consumer model.** Every stateful compose
  stack now ships an **active** issuer `PRIVATE_API_CONSUMERS` entry (`auth.env*`)
  matched by a consumer `INTERNAL_CLIENT_ID` + bootstrap secret (`api.env*`);
  `rs256_m8` (hybrid, revocation off) documents it commented. The `.example_env`,
  the hardened production overlay (`auth.env.production.example` /
  `api.env.production.example`, file-mounted), and the vault prod example are
  aligned. The stale "homelab default / single-secret gate" guidance is removed.
- **Example consumer floor raised to `fastapi-m8>=3.2.0,<4.0.0`** (was `>=3.0.0`)
  in `examples/fastapi_full/requirements_base.txt` and
  `examples/fastapi_minimal/requirements.txt`. The `3.1.0` surface added
  `INTERNAL_CLIENT_ID` + the per-consumer internal-auth path; `3.2.0` adds the
  item-9.4 Design B constant-ungated-`/health` consumer hardening, which the
  example stacks need because `fastapi-public-router` routes `/fastapi/health`
  publicly (no Traefik exclusion) — without the `3.2.0` floor that public body
  would still leak `degraded`. `3.2.0` requires `auth-sdk-m8>=2.1.0,<3.0.0`,
  matched by the issuer's own `>=2.1.0,<3.0.0` pin (one shared SDK version).
- **Docs aligned** (`README.md` route table + env table + Private-API + revocation
  sections; `examples/docker_compose/SECURITY.md` rotation, threat-model, and
  leaked-secret playbook) to the retired gate and the per-consumer model.
- **Public-HTTPS `/health` hardening — constant ungated liveness body** (plan item
  9.4, Design B). The ungated `/health` response is now a constant,
  dependency-independent `{"status":"ok"}` — identical whether Redis/DB are healthy
  or `degraded` (`routes/health.py`). Previously the ungated branch echoed
  `detail["status"]`, which reflected `degraded` and acted as a public timing/state
  oracle for fail-open degradation. Readiness/degradation detection is now
  **credential-only** via the 9.3 `HEALTH_DETAIL_CREDENTIAL` detail gate (unchanged,
  still fail-closed). With the body safe to expose, the Traefik **SECURITY CONTRACT**
  drops `/user/health` from the `auth-public-router` exclusion in all six stacks
  (`dynamic_conf.yml` + `production_dynamic_conf.yml`) so the shallow status is
  publicly reachable; `/user/metrics` + `/user/private` stay internal-only. README +
  `SECURITY.md` route tables, threat model, and bring-up checklist aligned. The
  `fastapi_full` / `fastapi_minimal` example consumers are floored to
  `fastapi-m8>=3.2.0` (the consumer-side Design B release) so their publicly-routed
  `/fastapi/health` is the same constant body — see the dependency-floor note below.
- **User deletion now cascades to owned rows.** `cascade_delete=True` on
  `User → api_keys / rate_limits / sessions` (and `ApiKey → rate_limits`) means
  deleting a user — self-service (`DELETE /profile/delete/me/`) or admin
  (`DELETE /users/delete/{user_id}/`) — removes its owned child rows in the same
  operation instead of leaving orphans or tripping a foreign-key violation
  (`db_models/users.py`, `db_models/api_keys.py`; the FKs already declared
  `ondelete="CASCADE"`). Covered by new cases in `tests/routes/test_profile.py`
  (self-delete) and `tests/routes/test_users.py` (admin delete); the live-test
  suite documents its automatic teardown of throwaway `redteam_*` users.
- **`examples/addon` Chrome-extension template removed.** The browser-extension
  auth example is superseded by the dedicated Vite plugin shipped from the
  `vite-auth-m8` repo; the stale Preact/Vite tree is dropped from this repository.

### Tests

- **Degradation-policy regression suite** (plan item 5.5). New
  `tests/security/test_degradation_policy.py` (7 tests) locks the auth service's
  fail-open/fail-closed contract. Existing resilience suites only verify each
  enforcement point honours a **mocked** `effective_failure_mode`; this suite
  exercises the **real** `AUTH_STRICT_MODE` override on a genuine `Settings`
  instance and proves it drives fail-closed end to end: strict forces every
  per-control mode (`refresh_validation`, `session_write`, `rate_limit`,
  `access_revocation`) to `fail_closed` over explicit `fail_open` settings; with
  Redis down `_check_jti_revocation` returns 503 under strict even when
  `ACCESS_REVOCATION_FAILURE_MODE=fail_open`; a non-strict `fail_open` opt-out
  proceeds but is recorded via `degraded_decision_total` labelled with the real
  effective mode; and the `/health` body's `degradation_modes` reflect the real
  posture (all `fail_closed` under strict). No production code changed.
- **Public-`/health` Design B coverage** (plan item 9.4). `tests/routes/health_test.py`
  adds cases proving the ungated body stays the constant `{"status":"ok"}` even when
  Redis is down (never `degraded`, no detail keys), while the credential-gated detail
  still surfaces `degraded`. `tests/security/test_compose_policy.py` asserts
  `/user/health` is NOT route-excluded (publicly reachable) while `/user/metrics` +
  `/user/private` stay excluded; `tests/security/test_production_overlay.py` updated to
  match. The live `TestF_HealthAPI` (f3) flips from "blocked by Traefik (404)" to
  "public shallow-constant, no detail leak".

## [0.9.9] — 2026-06-22 · Security remediation: hardened compose, app-layer guards, Redis ACLs

> **Requires `auth-sdk-m8 >= 1.5.0` (and `< 2.0.0`)** — pin bumped in
> `auth_user_service/requirements_base.txt`. 1.5.0 dual-mounts the liveness
> `/ping` route (a root `/ping` for direct container/sidecar probes plus a hidden
> `{prefix}/ping` copy that stays reachable behind a prefix-routing proxy); the
> 2.0.0 line is a breaking single-mount change and is intentionally excluded.

### Added

- **Live exposure-matrix tests** (plan item 5.2) — `tests/live/test_compose_exposure_matrix.py`,
  a topology-parameterized live suite that asserts the public/internal route-exposure
  contract against a running compose stack. Table-driven allow/deny lists selected by
  `EXPOSURE_TOPOLOGY={case_a|case_b}` (default `case_b`, matching the shipped `hardened_m8`
  example that routes both `/user` and `/fastapi` publicly). Case A (UI-only/closed)
  additionally asserts no backend microservice route (`/fastapi/*`) is public on its own.
  Asserted in **both** topologies: `/user/private/*`, `/user/metrics` + `/fastapi/metrics`
  (no Prometheus body), the _detailed_ `/health/` body (shallow `{"status"}` may answer
  publicly; infra detail is token-gated per 1.4), and infra surfaces (Traefik dashboard/API).
  Internal positive/negative controls verify `/user/private/v1/jti-status` is reachable on
  the loopback services entryPoint only with a valid `X-Internal-Token`. The module
  auto-skips when the stack is unreachable and is excluded from the coverage gate
  (`--ignore=tests/live`); 21 tests, ruff + mypy + bandit green; 754 unit/security tests,
  100% cov.

- **Compose hardening-policy tests** (plan item 5.1) — static assertions that lock
  in the `hardened_m8` container security contract:
  (1) app services (`auth_user_service`, `fastapi_full`) carry the required
  hardening flags (`cap_drop: ALL`, `no-new-privileges:true`, `read_only: true`,
  `tmpfs: [/tmp, /run]`) in the dev base;
  (2) data/observability services (`m8_db`, `redis_cache`, `prometheus`, `grafana`)
  bind only to `127.0.0.1` in the dev compose (no all-interface exposure);
  (3) both the dev (`dynamic_conf.yml`) and production (`production_dynamic_conf.yml`)
  Traefik configs explicitly exclude `/user/private` and `/user/metrics` from the
  public `auth-public-router` rule. Docker-socket absence, image-pin policy, and
  production-overlay data-port-reset are not duplicated (covered by
  `test_socketless_traefik.py`, `test_image_pins.py`, and `test_production_overlay.py`).
  Covered by `tests/security/test_compose_policy.py` (16 tests). 754 tests, 100% cov,
  ruff + mypy + bandit green.

- **Image-pin policy enforced in hardened/production compose** (plan item 4.1) — bare
  `alpine` image (no version tag) replaced with `alpine:3.22` across all six compose
  example stacks (`hardened_m8`, `metrics_m8`, `postgres_m8`, `quickstart_m8`, `rs256_m8`,
  `vault_dev_m8`). Static policy tests added in
  `tests/security/test_image_pins.py` (4 tests) assert that every image in the
  `hardened_m8` base and production overlay declares an explicit version tag (no bare
  images) and does not use the mutable `:latest` tag. Services using `build:` are
  excluded. All previously pinned third-party images (`traefik:v3.7.5`,
  `postgres:18.4-alpine`, `redis:8.8.0-alpine`, `ubuntu/prometheus:3.11-26.04_stable`,
  `grafana/grafana:13.1.0-25530058790`, `tepochtli/fa-auth-m8:0.9.9`) continue to pass
  the new assertions. 717 tests, 100% cov, ruff + mypy + bandit green.

- **Vault example renamed and constrained** (plan item 2.3) — `vault_m8` renamed to
  `vault_dev_m8` to make the ephemeral, dev-mode-only nature explicit in the directory
  name. Preflight now hard-fails when either `VAULT_DEV_TOKEN` is present in an env
  file **or** a compose service uses the Vault `-dev` flag, both under
  `ENVIRONMENT=production`. A new non-runnable `vault_prod_template/` directory provides
  annotated templates for connecting the auth service to a production-grade Vault:
  `vault/config/vault.hcl` (Raft storage, TLS enabled), `vault/policies/app-policy.hcl`
  (read-only scoped policy), and `docker-compose.app.yml.template` (app token via Docker
  secret file, no `VAULT_DEV_TOKEN`). All README files updated with the rename and
  cross-references. Covered by `tests/security/test_vault_dev_constrained.py` (16 tests).

- **Production overlay for `hardened_m8`** (plan item 2.1) — a thin
  `docker-compose.production.yml` applied on top of the dev base
  (`docker compose -f docker-compose.yml -f docker-compose.production.yml up`,
  Compose v2.24+ for the `!reset`/`!override` tags). One stack, two postures: the
  dev/home-lab default is unchanged and nothing dangerous is default-on; the
  overlay flips on production hardening — `ENVIRONMENT=production` +
  `STRICT_PRODUCTION_MODE=true` via new `auth.env.production.example` /
  `api.env.production.example` / `.env.production.example` (all secrets stay the
  fail-closed `changethis` placeholder), docs off, `SESSION_COOKIE_SECURE=true`,
  FQDN host rules (`traefik/production_dynamic_conf.yml`) backed by app-layer
  `ALLOWED_HOSTS`, `cert-init` downgraded from a self-signed generator to a
  fail-closed cert **presence check**, only `:80` (HTTP→HTTPS redirect) and
  `:443` published (no host-published dashboard/internal `:9000`/DB/Redis/
  Prometheus/Grafana ports, via `!reset []`), and pinned images. **Migration
  decision:** auto-`alembic upgrade head` on `up` is kept for the single-node
  overlay (idempotent + pinned images); a one-shot pre-start command is
  documented for multi-replica/zero-downtime rollouts. Documented in the README
  production section and locked by `tests/security/test_production_overlay.py`.
- **Deployment security preflight** (`examples/docker_compose/shared/scripts/preflight-security.sh`)
  — a fail-closed gate run from `init-common.sh` before the crypto lifecycle. It
  scans a stack's env and compose files and blocks startup on leftover
  `changethis` placeholders, empty passwords, reused high-value secrets, default
  Vault/Grafana credentials, public `API_BIND_IP` in production, docs flags
  enabled in production, and `:latest` image tags in hardened/production stacks.
  Risky security flags (`EVENT_SIGNING_ENABLED`, `TOKEN_STRICT_VALIDATION`,
  `ACCESS_REVOCATION_FAILURE_MODE`) warn outside strict mode and hard-fail under
  `STRICT_PRODUCTION_MODE`. Fully covered by adversarial unit tests
  (`tests/security/test_preflight_security.py`).
- Per-stack `test.env.example` describing the `security-tests-m8` live
  configuration, a shared `shared_live_tests` harness (pytest config, conftest,
  full-security suite, README), and the shared Alembic migration set used to
  bring a hardened stack up for live runs.
- `grafana.env.example` placeholder per stack.
- `METRICS_SCRAPE_CREDENTIAL` setting (optional `SecretStr`, default unset) on the
  service `Settings`, registered as a masked `secret_fields` entry and documented
  (commented) in the metrics-enabled `auth.env.example` stacks (`hardened_m8`,
  `metrics_m8`). Drives the optional `/metrics` scrape guard (plan item 1.4).

### Changed

- Raised the `/meta` compatibility contract range lower bound to
  `>=0.9.9 <0.10.0` (was `>=0.9.8 <0.10.0`) in
  `auth_user_service/core/service_meta.py` so consumers pin to the hardened
  security baseline. `CONTRACT_VERSION` stays `0.9`; `/meta` + `/ping` are
  unchanged on the wire.
- Bumped the `auth-sdk-m8` dependency to `>=1.5.0,<2.0.0` (was `>=1.4.0`) in
  `auth_user_service/requirements_base.txt`, aligning the issuer with the rest
  of the fleet (`fastapi-m8` pins the same range) and capping below the breaking
  `2.0.0` single-mount `/ping` change.
- Pinned the example consumers to `fastapi-m8>=2.1.0,<3.0.0` (was `>=2.0.0`) in
  `examples/fastapi_full/requirements_base.txt` and
  `examples/fastapi_minimal/requirements.txt`. `fastapi-m8` 2.0.0 depends on
  `auth-sdk-m8>=1.4.0`, which lets a shared-env install downgrade the SDK below
  1.5.0 and lose the dual-mounted `/ping`; 2.1.0 depends on
  `auth-sdk-m8>=1.5.0,<2.0.0`, keeping the SDK aligned.
- Grafana admin credentials moved out of the committed
  `grafana/config.monitoring` into a gitignored `grafana.env` loaded via
  `env_file`. Pinned the `fa-auth-m8` image to `0.9.9` (was `:latest`) in the
  hardened and vault example stacks.
- Lowered the `redis` requirement floor to `>=5.3.1` to match the tested
  runtime; no security advisory requires the 8.x line.

### Fixed

- Typed the redis sync client responses (`get`/`getdel`/`incr`) in
  `auth_user_service/core/client.py` so `mypy auth_user_service` is clean.

### Security

- **OAuth redirect-prefix pinning required in production** (plan item 8.2). When
  `ENVIRONMENT` is `production`/`staging` or `STRICT_PRODUCTION_MODE=true`, the
  OAuth login flow now rejects `chrome-extension://` redirect targets at request
  time (`400`) unless `OAUTH_ALLOWED_REDIRECT_PREFIXES` pins the trusted callback
  origins. Without pinning, any installed extension could receive issued OAuth
  tokens (open public-client risk); the gate makes pinning mandatory in
  prod/strict and advisory in local/dev. `_validate_redirect_target` gained a
  hardened prod/strict detection guard. `hardened_m8/auth.env.production.example`
  documents the requirement with `OAUTH_ALLOWED_REDIRECT_SCHEMES` /
  `OAUTH_ALLOWED_REDIRECT_PREFIXES` placeholders. Covered by
  `tests/security/test_oauth_redirect_policy.py` (7 tests).
- **App-layer Host-header validation** (plan item 5.3). `auth_user_service/main.py`
  now wires Starlette's `TrustedHostMiddleware` whenever `ALLOWED_HOSTS` is set
  (mirroring the fastapi-m8 consumer pattern), so a host allowlist is enforced at
  the app layer and survives a reverse-proxy swap or misconfiguration. Non-prod
  envs auto-inject `testserver` for test clients; production and
  `STRICT_PRODUCTION_MODE` require every FQDN to be listed explicitly. Covered by
  `tests/security/test_host_header_routing.py` (12 tests).
- **`API_BIND_IP=0.0.0.0` production gate codified** (plan item 5.4). Static
  compose-policy tests assert every dev-base stack binds port 9000 via
  `${API_BIND_IP:-127.0.0.1}` (never a hardcoded `0.0.0.0`), the production
  overlay drops port 9000 from published ports entirely, and no `*.env.example`
  sets `API_BIND_IP=0.0.0.0`. A preflight test pins the break-glass path
  (`ALLOW_PUBLIC_API_BIND=true` permits a public bind in production; rejection
  without it was already covered). `tests/security/test_api_bind_ip.py` (plus a
  preflight case in `tests/security/test_preflight_security.py`).
- **Per-service Redis ACLs (least privilege)** (plan item 6.x.1). Every compose
  example's `redis_cache` bootstrap replaces the open `appuser ~* +@all` with a
  scoped `auth` user — restricted to exactly the key prefixes the service writes
  (`oauth_session:*`, `auth_code:*`, `login:*`, `refresh:*`, `exchange:*`, `rt:*`,
  `jwt:blacklist:*`, `rate:*`, `api_key:*`) and only the command categories it
  uses (`+@read +@write +@transaction +@connection +eval -@dangerous`; the
  refresh-rotation Lua `EVAL` is the sole scripting grant). The always-present
  `default` user is stripped to `resetkeys -@all +@connection -@dangerous`, so it
  keeps the healthcheck `PING` but can no longer read, write, or flush any data.
  `REDIS_USER` in the auth env examples moves from `appuser` to `auth`. A leaked
  auth Redis credential is now confined to the auth service's own keyspace.
  Locked by `tests/security/test_redis_acl_policy.py` (37 static assertions across
  all six example stacks: no open ACL, scoped key patterns, category allow/deny,
  default-user lockdown, env wiring, and a source-linked guard that fails if a new
  Redis key prefix is added without extending the ACL).
- **Runtime secrets can be sourced from mounted files** (plan item 6.1). The
  service `Settings` inherits the Docker/K8s `<FIELD>_FILE` convention from
  `auth_sdk_m8.core.config.CommonSettings` — no service-side code is added. For
  any field `FOO` (service-declared like `PRIVATE_API_SECRET`, `SESSION_SECRET`,
  `TOKENS_ENCRYPTION_KEY`, `METRICS_SCRAPE_CREDENTIAL`, or inherited like
  `DB_PASSWORD`/`EVENT_SIGNING_KEY`), setting `FOO_FILE` to a readable path makes
  the file's stripped contents the value of `FOO`, outranking a plaintext
  `.env`/env value (init kwargs still win) and failing closed if the path is
  missing. This is the mechanism the production overlay (item 2.1) uses to mount
  secrets under `/run/secrets/*` instead of inlining them. The inheritance is
  locked in at the service layer by `tests/security/test_config_file_secrets.py`
  (8 tests across both MRO origins; precedence, fail-closed, and `SecretStr`
  masking asserted). Full secret-manager migration + rotation playbooks (6.2)
  remain P3.
- **Proxy-independent app-layer protection for `/health` and `/metrics`** (plan
  item 1.4). The deep `{API_PREFIX}/health/` route now answers a shallow
  `{"status": ...}` to every caller and reveals the full infrastructure detail
  (token mode, Redis/DB reachability, circuit breaker, degradation modes) **only**
  to internal callers presenting the `X-Internal-Token` shared secret
  (`PRIVATE_API_SECRET`). `{API_PREFIX}/metrics` gains an optional static scoped
  scrape credential (`METRICS_SCRAPE_CREDENTIAL`): unset keeps metrics
  internal-only (the network boundary is the control); when set, scrapers must
  send `Authorization: Bearer <credential>` (constant-time match) or get `401`.
  Both guards reuse the shared `auth_sdk_m8.security.guards` primitives
  (`make_internal_token_authorizer`, `make_scrape_credential_guard`), so the
  guarantee lives at the app layer and survives a reverse-proxy swap; proxy
  route-hiding stays defense-in-depth. `{API_PREFIX}/ping` remains the
  dependency-free public liveness route. Covered by
  `tests/routes/health_test.py` (detail gating) and
  `tests/security/test_metrics_scrape_guard.py`.
- Removed a hardcoded Grafana admin password from version control.
- **Removed the Docker socket from the hardened example** (plan item 0.3). The
  `hardened_m8` Traefik service no longer mounts `/var/run/docker.sock`, and the
  Docker provider is dropped from `traefik/traefik.yml` in favour of the file
  provider only. Mounting the socket — even read-only — exposes the Docker API,
  which is equivalent to host root. Routing was already declared statically in
  `traefik/dynamic_conf.yml` (backends resolved by container-name DNS over
  `app_net`), so the vestigial `traefik.enable` labels on `auth_user_service` and
  `fastapi_full` were removed too. Public routes are unchanged. Dev examples keep
  the Docker provider.
- **Socketless Traefik production path locked in** (plan item 2.2). The production
  path (the dev base merged with `docker-compose.production.yml`, or
  `production_dynamic_conf.yml` copied over `dynamic_conf.yml`) routes through the
  Traefik **file provider only** and never mounts `/var/run/docker.sock` — backends
  resolve over Docker DNS by container name, so no socket and no per-container
  `traefik.*` discovery labels are required. The structural guarantee established by
  item 0.3 is now codified by `tests/security/test_socketless_traefik.py` (no socket
  mount on the production path, file-provider-only static config, no discovery
  labels, and every file-provider router resolving to a defined container-DNS
  backend) so a future edit cannot silently re-introduce the Docker provider. The
  hardened-stack README production section documents the contract. The shared
  compose-parsing helpers were factored into `tests/security/_compose.py`.

---

## [0.9.8] — 2026-06-16 · Standard `/meta` + `/ping` routes (issuer)

> **Requires `auth-sdk-m8 >= 1.4.0`** — uses `mount_service_meta` + `ServiceMeta`.

### Added

- **`GET {API_PREFIX}/meta`** (e.g. `/user/meta`) — static, cacheable service
  identity (`service`/`version`/`api_version`/`contract`) read by clients pre-auth
  to assert compatibility; satisfies `@fa-m8/astro-auth-m8`'s
  `assertFaAuthM8Compatibility`. The issuer mounts the shared auth-sdk-m8 routes
  directly (it builds its own app, not via `fastapi_m8.create_app`).
- **`GET /ping`** — prefix-independent, dependency-free liveness (`{"status": "ok"}`).
- `auth_user_service/core/service_meta.py` — `build_service_meta()` plus the
  contract constants (`fa-auth-m8`, contract `0.9`, range `>=0.9.8 <0.10.0` — the
  lower bound is the first release that exposes the discovery routes), kept in
  sync with the astro plugin. Service version tracks `__version__`.

Both routes are kept **separate from the dependency-aware `/health`** (readiness).

---

## [0.9.7] — 2026-06-13 · `tenant_id` token claim

### Added

- **`tenant_id` claim plumbed through token issuance** — new nullable, indexed
  `tenant_id` (UUID) column on the `User` model (`auth_user_service/db_models/users.py`).
  No `Tenant` table, FK, or registration/schema change: new users default to `None` and the
  tenant is set out-of-band (DB/admin). `AuthController.create_auth_tokens` now stamps
  `tenant_id=str(user.tenant_id) if user.tenant_id else None` into `TokenAccessData`, so the
  claim flows through both login and refresh into every issued access token (`None` when unset).
  Schema migration is autogenerated on deploy (docker-compose), not hand-written.
- **`auth-sdk-m8 ≥ 1.3.0`** bump in `requirements_base.txt` — required for the SDK's new
  `tenant_id` field on `UserPayloadData`/`UserModel` that carries and coerces the claim.

---

## [0.9.6] — 2026-06-12 · Auth-event SSE bridge (SB)

### Added

- **Auth-event SSE bridge (SB)** — `GET /private/v1/events/stream` on the private
  router (same `X-Internal-Token` / `PRIVATE_API_SECRET` gate as `jti-status`,
  `include_in_schema=False`). In-process asyncio event hub (`auth_user_service/events/hub.py`)
  with a bounded ring buffer (`EVENT_STREAM_BUFFER_SIZE`, default 256), monotonic
  `<boot-epoch>-<seq>` event ids, `Last-Event-ID` resume (gap → `event: gap` frame),
  per-connection backpressure disconnect, and heartbeat comment frames every
  `EVENT_STREAM_HEARTBEAT_SECONDS` (default 15 s). Hub started/stopped in `lifespan`.
- **Event emission at four sites** (best-effort, never fails the operation):
  `revoke_session_jti`, `revoke_all_user_sessions`, `delete_session_by_jti`, `delete_user`.
  Payloads signed with the existing `EVENT_SIGNING_KEY` via `_signing.serialize`.
- **Three new Prometheus metrics**: `auth_events_published_total{event_type}`,
  `auth_event_stream_connections`, `auth_event_stream_disconnects_total{reason}`.
- **`EVENT_STREAM_*` config knobs**: `EVENT_STREAM_ENABLED` (default `true`),
  `EVENT_STREAM_BUFFER_SIZE`, `EVENT_STREAM_HEARTBEAT_SECONDS`, `EVENT_STREAM_MAX_QUEUE`.
  Added to `auth_user_service/.env` and all six `auth.env.example` files.
- **`auth-sdk-m8 ≥ 1.2.0`** bump in `requirements_base.txt` (SA shipped
  `AuthEventStreamClient`, `SessionRevokedEvent`, and the forbidden-placeholder guard).

### Security

- **Key separation via `SESSION_SECRET`** — the `SessionMiddleware` cookie is now
  signed with a dedicated `SESSION_SECRET`, distinct from `TOKENS_ENCRYPTION_KEY`.
  Rotating the session key no longer invalidates Fernet-encrypted tokens at rest.
  Required at boot.
- **Application-level response hardening wired in (N2), tiered model** —
  `auth_sdk_m8.security.headers.add_security_headers_middleware` (auth-sdk-m8 ≥ 1.2.1,
  pin bumped in `requirements_base.txt`) is attached in `main.py` and now applies headers
  in three tiers on every response (including errors raised before the route handler):
  (1) always-on `X-Content-Type-Options: nosniff` + `X-Frame-Options: DENY`; (2) production
  gate (`ENVIRONMENT=production` or `STRICT_PRODUCTION_MODE`) adds `Referrer-Policy` +
  `Permissions-Policy`; (3) **express opt-in** `Strict-Transport-Security` (HSTS) and
  `Content-Security-Policy` (CSP) via `HSTS_ENABLED` / `CONTENT_SECURITY_POLICY_ENABLED`
  (both default `false`) — decoupled from the production gate and **never** emitted on a
  `local` stack even when opted in. No-op overall in local/dev so Swagger/ReDoc keep working.
  Tunable via `SECURITY_HEADERS_ENABLED`, `HSTS_ENABLED`, `HSTS_MAX_AGE`,
  `HSTS_INCLUDE_SUBDOMAINS`, `CONTENT_SECURITY_POLICY_ENABLED`, `CONTENT_SECURITY_POLICY`,
  `REFERRER_POLICY`, `PERMISSIONS_POLICY`.
  **Behaviour change:** HSTS and CSP were previously emitted automatically under the
  production gate; they are now off until explicitly enabled. The opt-in knobs are
  documented (commented, default-off) in the `auth.env.example` / `api.env.example` and
  `fastapi_full` example env templates.

### CI

- **`pip-audit` dependency vulnerability scan** added to the CI workflow.

---

## [0.9.5] — 2026-06-09 · Secure-by-default signing & validation (F1 / F2 / F3)

Adopts the `auth-sdk-m8 ≥ 1.0.0` secure-by-default profile (shipped across 0.9.4–0.9.5).
HS256 and permissive validation remain available as documented opt-outs. See the README
**"Migrating an existing HS256 deployment"** note for the rollout path.

### Security

- **Strict `iss`/`aud` by default (F1)** — `TOKEN_STRICT_VALIDATION=true`. The service
  fails closed at boot unless `TOKEN_ISSUER`/`TOKEN_AUDIENCE` are set, embeds them in
  issued tokens, and requires an exact match on validation. `create_access_token` now
  sets `iat`/`nbf` so self-issued tokens satisfy the strict required-claims set
  (covered end-to-end by `tests/security/test_iss_aud_validation.py`). Opt out with
  `TOKEN_STRICT_VALIDATION=false`.
- **RS256 + JWKS by default (F2)** — `ACCESS_TOKEN_ALGORITHM` defaults to `RS256`; the
  service signs with the mounted private key, embeds a `kid`, and publishes
  `/.well-known/jwks.json` for zero-downtime rotation. RSA keys must be ≥ 2048-bit
  (enforced at boot). `HS256` is opt-in.
- **Secure-by-default event signing (F3)** — fails closed at boot when
  `EVENT_SIGNING_ENABLED=true` (default) and no `EVENT_SIGNING_KEY` is configured. A
  clearly-labelled dev placeholder ships in the example env files and must be replaced
  with a secrets-managed value before staging/production.

### Changed

- `auth-sdk-m8` repointed to `>=1.0.0` (now `>=1.1.0`); `fastapi-m8` repointed to
  `>=1.2.0` in all example requirement files. Every stack's `auth.env.example` and
  `api.env.example` now sets matching `TOKEN_ISSUER`/`TOKEN_AUDIENCE` so each stack —
  auth service and consumer — boots under the strict default.

---

## [0.9.3] — 2026-06-05 · Shell-script permissions + private-route hardening

### Fixed

- All `.sh` scripts stored as `100755` in git (via `git update-index --chmod=+x`,
  independent of host `core.filemode`) — fixes `Permission denied` from bind-mounted
  volumes on WSL2 / Windows / CI runners.
- `verify_private_api_secret` returns **401** for a missing `X-Internal-Token`
  (was 422, leaking endpoint structure); both missing and wrong tokens now return 401.
- Private router excluded from OpenAPI (`include_in_schema=False`); all 6 stacks' Traefik
  `auth-public-router` now excludes `/user/private/`, so private routes return 404 from
  the public internet before reaching the app. A SECURITY CONTRACT comment documents the
  excluded paths.

### Added

- `TestF_MetricsAPI` live tests mirroring `TestF_PrivateAPI` (Traefik 404 + absent from
  OpenAPI for `/user/metrics`); diagnostic `[TRAEFIK MISCONFIGURATION]` messages on the
  F01–F03 private-API failures.

---

## [0.9.2] — 2026-06-05 · Mass-assignment hardening + JTI failure-mode

### Security

- **Explicit field allowlists replace `model_fields` reflection (F4)** — both update
  paths now gate `setattr` on static frozensets: `_SELF_SERVICE_FIELDS =
  {email, full_name, avatar}` (profile) and `_ADMIN_UPDATE_FIELDS =
  {email, full_name, avatar, role, oauth_user_id, hashed_password}` (admin).
  `is_superuser` is absent from both; an injected `is_superuser=True` payload is dropped.
- **Generic OAuth `id_token` error (F7)** — `verify_id_token` returns `"Invalid id_token"`
  instead of leaking the Google-side exception; the original is logged at WARNING.
- **`check_jti_status` honours `ACCESS_REVOCATION_FAILURE_MODE`** (`routes/private.py`) —
  Redis-unavailable returns `active=False` under `fail_closed` (default) and `active=True`
  under `fail_open`, matching `core/deps.py` and `routes/login.py`.

### Removed

- Dead `is_superuser` recheck inside `get_session_by_id` (F9) — the route dependency
  already enforces superuser access, so the body guard could never trigger.

### Changed

- `fastapi-m8` pin bumped to `>=1.1.4`; `SERVE_DOCS_IN_PRODUCTION` documented (commented)
  across all stacks' `auth.env.example`.

---

## [0.9.1] — 2026-06-02 · Supply-chain pinning

- curl pinned to `8.14.1-2+deb13u3` in both Dockerfiles; `trivy-action` pinned to a full
  commit SHA; Trivy scans use `ignore-unfixed: true` to skip OS-level CVEs with no Debian
  fix available yet (all Python packages clean).

---

## [0.9.0] — 2026-06-02 · SecureAndAlign — consumer split, CI hardening, full coverage

### Changed

- **`fastapi_service` example replaced by `fastapi_full` + `fastapi_minimal`** —
  `fastapi_full` (DB session, health checks, auth deps, lifespan teardown) and
  `fastapi_minimal` (three-step bootstrap), both using `fastapi-m8`'s
  `HealthConfig`/`AppLifecycle` API (the old flat-kwargs signature crashed at import).
  All 6 stacks repointed `fastapi_service → fastapi_full` (service name, build context,
  volumes, env mounts, Prometheus targets, Traefik backends). `fastapi-m8` pinned `>=1.1.0`.
- **Auth degradation policy matrix** added to each stack's `api.env`
  (`ACCESS_REVOCATION_FAILURE_MODE` opt-out + `AUTH_STRICT_MODE`) so operators self-select
  their security/availability trade-off.

### Added

- **CI hardening** — Docker base image pinned by digest in both Dockerfiles; `.dockerignore`
  expanded (dev artefacts, tests, VCS excluded); Trivy filesystem scan (PRs) and image scan
  (publish, pre-push); mypy `typecheck` job; **100% branch-coverage gate**
  (`--cov-fail-under=100`). `auth-sdk-m8` bumped to `>=0.6.19`.
- **Route tests** for `profile` (16) and `google_auth` (19) covering all branches,
  including Redis-unavailable, HTTPXError, and callback-URI derivation.

### Security

- **Production Traefik CSP profile** (`production_dynamic_conf.yml`) added to all 6 stacks
  (`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` + HSTS); the dev
  `dynamic_conf.yml` is unchanged so Swagger keeps working.
- **OpenAPI docs gated by `ENVIRONMENT`** — `/docs`, `/redoc`, `/openapi.json` disabled in
  production regardless of `SET_DOCS`; startup `ValueError` if `SET_DOCS=true` +
  `ENVIRONMENT=production`.
- **`TRUSTED_PROXY_COUNT`** setting — `_client_ip()` strips IPv4/IPv6 `:port` suffixes and
  ignores `X-Forwarded-For` entirely when `0`.
- **Email normalisation** (`normalize_email`, auth-sdk-m8 ≥ 0.6.17) on all user-facing
  email fields — prevents mixed-case duplicate accounts.
- **Redis null guard in `is_session_revoked`** — follows `ACCESS_REVOCATION_FAILURE_MODE`
  instead of crashing with `AttributeError` when Redis is unavailable.

### Fixed

- ~80 mypy errors eliminated across the auth service and consumer example; bandit clean
  (0 medium/high); `auth_user_service/.example_env` realigned with the codebase
  (deprecated field names removed, ~15 missing settings added); README Auth & OAuth and
  per-stack OAuth sections completed.

---

## [0.8.4] — 2026-05-28 · Redis isolation — consumer services use HTTP introspection

### Breaking

- **Consumer services no longer connect to auth Redis directly.** `REDIS_*` removed from
  the consumer example and all `api.env` / `api.env.example`; the SDK rejects unknown Redis
  fields for consumer roles (`extra="forbid"`).
- **`INTROSPECTION_URL` + `PRIVATE_API_SECRET` now required** when
  `AUTH_SERVICE_ROLE=consumer` and `TOKEN_MODE=stateful` (`PRIVATE_API_SECRET` must match
  the auth service).

### Added

- **`POST /private/v1/jti-status`** — private inter-service revocation check
  (`{"jti"}` → `{"active"}`), hidden from Swagger, protected by `X-Internal-Token` +
  Docker network isolation, fails-open when Redis is unavailable.
- **`RemoteRevocationClient`** (httpx) in the consumer example; fail-open by default,
  `fail_closed=True` to reject tokens when the auth service is unreachable.

### Changed

- Consumer `get_current_user` is now `async` and calls `RemoteRevocationClient.is_revoked()`
  instead of `AccessTokenBlacklist`; returns 503 in fail-closed mode when introspection is
  unreachable. The consumer no longer depends on Redis to start — only the DB and auth service.

---

## [0.8.3] — 2026-05-23 · Remove avatar upload; clean shared settings; unify secret-key validation

### Breaking

- **`POST /profile/upload_avatar/` removed.** The `avatar` field now accepts only
  `http://` / `https://` URLs (validated at the Pydantic layer). Existing rows holding a
  bare filename must be migrated to a full URL before upgrading.
- **`STATIC_BASE_PATH` / `TEMPLATES_BASE_PATH` removed from `CommonSettings`** and all env
  files — services referencing them must remove the keys.

### Changed

- `SECRET_KEY_REGEX` unified with `PASSWORD_REGEX`: upper + lower + digit + at least one
  non-alphanumeric, no whitespace, min 32 chars. Example generator comments use
  `secrets.token_urlsafe(48)`.

### Removed

- `utils/files.py` (`FilesHelper`), the `ResponseUploadedAvatar` schema, the static mount
  in `main.py`, and the static volumes / empty placeholder dirs across all 6 stacks.

### Fixed

- redis-cli `-a` flag replaced with the `REDISCLI_AUTH` env var across all stacks —
  removes the insecure-password warning on startup and in healthchecks.

---

## [0.8.2] — 2026-05-22 · Stack consolidation (10 → 6), Chrome-extension template, code quality

### Changed

- **Docker Compose examples consolidated 10 → 6**, each serving a distinct audience:
  `quickstart_m8` (HS256 / stateful / MariaDB — start here), `postgres_m8`,
  `rs256_m8` (RS256 / hybrid), `metrics_m8` (Prometheus + Grafana),
  `hardened_m8` (container hardening + Docker Hub image), `vault_dev_m8` (HashiCorp Vault dev mode).
  Each stack ships a self-contained README with "choose this when" guidance and a full
  port/config reference.

### Added

- **`examples/addon` — Chrome-extension auth template** — security-reviewed, reusable;
  supports Google OAuth, email/password, and API-key flows against any backend.
- **`GET /google-api/login-url/`** (pure JSON, replaces the Jinja2 HTML login) and
  **`POST /google-api/exchange/`** (one-time `GETDEL` code exchange, PKCE verified with
  `hmac.compare_digest`, rate-limited 10 req/min/IP via `ExchangeRateLimiter`).
- **`GOOGLE_OAUTH_REDIRECT_URI`**, **`OAUTH_ALLOWED_REDIRECT_SCHEMES` / `_PREFIXES`**, and
  **`CORS_ALLOWED_ORIGIN_SCHEMES`** settings + scheme-level CORS regex for Chrome extensions.

### Fixed

- CRLF → LF on startup scripts (root `.gitattributes` enforces `*.sh text eol=lf`);
  `google_auth_callback` cookie `max_age` bug (`timedelta.seconds` →
  `int(total_seconds())`); cyclomatic-complexity refactors across `google_auth_callback`
  and the addon TSX. 100% branch coverage maintained (488 tests).

---

## [0.8.1] — 2026-05-20 · TLS/mkcert, configurable limits, degradation telemetry

### Security

- **Configurable login/refresh rate limits** via `CommonSettings` —
  `LOGIN_RATE_LIMIT_REQUESTS` / `_WINDOW_MINUTES`, `REFRESH_RATE_LIMIT_REQUESTS` /
  `_WINDOW_MINUTES`; startup warns when the effective rate exceeds per-control thresholds.
- **Configurable per-control degradation policy** — `AUTH_STRICT_MODE`,
  `REFRESH_VALIDATION_FAILURE_MODE` / `SESSION_WRITE_FAILURE_MODE` (default `fail_closed`),
  `RATE_LIMIT_FAILURE_MODE` / `ACCESS_REVOCATION_FAILURE_MODE` (default `fail_open`).
- **Refresh key rotation** (`REFRESH_SECRET_KEY_OLD`) — zero-downtime rotation window;
  expired tokens are never retried; a WARNING is logged on each old-key use.
- **`RefreshRateLimiter`** on `/login/refresh-token/` (10 rotations / 5 min per user) —
  closes the session-integrity-denial path (C2).
- **`SameSite=Strict`** refresh cookie; `REFRESH_TOKEN_ALGORITHM` pinned to HS256 at
  startup; `verify_password` exception narrowed to `ValueError`.
- **Redis TLS/mTLS** (`REDIS_SSL`, `REDIS_SSL_CA` / `_CERT` / `_KEY`); redis-py 7.x
  `ssl=False` compatibility fix.
- **New auth metrics** — `auth_revocation_failure_total`, `auth_degraded_decision_total`,
  `auth_redis_circuit_breaker_open`, `auth_degradation_mode_active`,
  `auth_session_integrity_denial_total`; `/health/` gains `circuit_breaker` and
  `degradation_modes`. Degradation contract documented in the README.

### Changed

- **mkcert-based local TLS** with a `cert-init` one-shot container fallback (no host
  prerequisites — bash/openssl/mkcert not required to get HTTPS working).
- `/user/health` and `/user/metrics` restricted to the internal `api` entryPoint
  (localhost-bound port 9000), blocked on the public `websecure` entryPoint.
- CI: Python 3.11–3.14 matrix; standalone bandit job; Docker Hub namespace fix;
  graceful-shutdown `exec` in startup scripts (uvicorn becomes PID 1).

### Added

- `require_redis` live-test marker (auto-skips Redis tests when `/health/` reports
  `redis=unavailable`); `REFRESH_SECRET_KEY_OLD` rotation unit tests.

---

## [0.7.x] — 2026-05-16 → 05-20 · Modular live-test suite + API key rate limiting

### Added

- **Modular live suite** — the monolithic red-team file was split into
  `test_security_universal.py` (13 attack categories) plus algorithm/mode-gated modules
  (`test_asymmetric`, `test_hs256`, `test_stateful`, `test_hybrid`, `test_stateless`),
  auto-skipped via `require_algorithm` / `require_token_mode`; shared fixtures under
  `tests/live/suites/`.
- **API key rate limiting** — fixed-window MINUTE/HOUR/DAY/MONTH (atomic `INCR + EXPIRE`
  pipeline with per-period bucket formats), priority chain (per-key `RateLimit` →
  per-user → `API_KEY_DEFAULT_LIMIT_*`), `X-RateLimit-*` + `Retry-After` headers,
  `get_current_api_key` dependency, write-behind `last_used_at` flush, five
  `auth_api_key_*` metrics + Prometheus alert rules. `RateLimit` model redesigned
  (`api_key_id` FK, `Period.MONTH`, ownership CHECK); `ApiKey.id` migrated to `Uuid`.

### Fixed

- Idempotent superuser seed (guards on any superuser, not the bootstrap email);
  `users.get_user()` by-ID lookup corrected (was querying by email).

---

## [0.6.0] — 2026-05-14 · Atomic rotation, JWKS, observability foundation

### Security

- Atomic refresh-token rotation (Lua) and PKCE `GETDEL` redemption; real client-IP
  attribution behind Traefik; secure-by-default API binding (`API_BIND_IP=127.0.0.1`);
  opt-in HSTS; opt-in `iss`/`aud` enforcement; **JWKS endpoint + `kid` header**;
  `JwksKeyResolver`, `build_access_validator()`, `AccessTokenBlacklist` (SDK);
  timing-attack-safe login (`_DUMMY_HASH`); Redis key-namespace hardening; live red-team
  suite.

### Added

- `GET /health/`; Prometheus metrics (`METRICS_ENABLED`); `RedisRefreshStore` allowlist;
  global 503 handlers for DB/Redis errors; `stateful_m8` / `RS256_m8` / `dev_postgres_m8`
  stacks; security unit suite (~10 modules).

### Breaking

- Existing refresh sessions invalidated on first deploy (users re-login once).
  Requires `auth-sdk-m8 >=0.5.0`.

---

## [0.3.0] — 2026-05-07

- Refresh-token rotation (old JTI revoked as a compromise signal); first FastAPI consumer
  example; first Compose stack (`local_mysql_m8`). Logout reads expiry from `payload.exp`;
  Traefik/Redis pinned with healthchecks. Fixed double-prefixed `/login/test-token/`.

---

## [0.2.0] — 2026-05-06

- Private inter-service API (`/private/`, `X-Internal-Token`); Google OAuth2 + PKCE;
  profile and session endpoints; per-email login rate limiting; dashboard activity
  (superuser); auto-migrations + superuser seed on container start. Split `SECRET_KEY`
  into `ACCESS_SECRET_KEY` / `REFRESH_SECRET_KEY`; `auth-sdk-m8 >=0.2.0`.

---

## [0.1.0] — 2026-05-01

- Initial release: email/password (bcrypt) login, JWT access + HttpOnly refresh-cookie
  pair, Redis session/JTI revocation, MySQL/PostgreSQL via `SELECTED_DB`, RBAC
  (`user` / `admin` / `superuser`), superuser CRUD, multi-stage Docker build (non-root),
  Traefik labels, VS Code remote debugging.
