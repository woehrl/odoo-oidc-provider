# Odoo OIDC Provider — AI Agent Guide

This file provides a structured overview for AI agents working on this codebase.

## Hard Constraints

- **No features beyond what was asked.** Do not add endpoints, scopes, claims, fields, or "improvements" outside the requested change — even if they seem sensible. Propose them separately instead.
- **No new dependencies** (Python packages or Odoo module `depends`) without asking first.
- **No security-behavior changes as a side effect.** Anything touching token handling, PKCE, client authentication, CORS, redirect URI matching, or rate limiting must be the explicit subject of the task, never incidental.
- **No schema changes without asking** — model fields, access rules, or seed data.
- **Never log, display, or persist raw token values or private keys.** Tokens are SHA-256 hashed at rest; private keys are `base.group_system` only.

## Divergence Protocol

If instructions conflict with this document, the docs in `docs/`, or the observed behavior of the code:

1. **Stop** — do not pick an interpretation silently.
2. Explain the conflict concretely (what was asked vs. what exists).
3. Wait for a decision before continuing.

## Quality Gate

Every change must pass locally before it is considered done (CI runs the same checks on push/PR — see `.github/workflows/ci.yml`):

```
ruff check .                          # style + security lint (config: pyproject.toml)
bandit -r . -c pyproject.toml -ll     # SAST, medium+ severity
pip-audit -r requirements.txt         # known CVEs in dependencies
```

If a finding reveals a convention the tools couldn't know, codify it in `pyproject.toml` (per-file-ignores with a comment) rather than sprinkling inline suppressions.

## Module Overview

Odoo 20.0 module (`odoo_oidc_provider`; this is branch `20.0`, the Odoo 18 line lives on branch `18.0`) implementing a full **OpenID Connect (OIDC) and OAuth2 Identity Provider** for Odoo. Enables Odoo to act as an IdP for external applications — users authenticate with Odoo credentials to access third-party apps.

- **Python dependencies**: `PyJWT >=2.8.0` (`requirements.txt`) and `cryptography` in the version Odoo itself ships (not listed in `requirements.txt`, see below)
- **Odoo dependencies**: `base`, `web`, `auth_signup`
- **License**: LGPL-3

## Repository Layout

The repository root is an **addons directory**, not the module: the module lives in
`odoo_oidc_provider/` (same layout as `odoo-saml-provider`). Add the root to Odoo's
`addons_path`; as a git submodule of an Odoo.sh project the folder is added automatically.

- Repository level: `README.md`, `LICENSE`, `CLAUDE.md`, `docs/`, `pyproject.toml`,
  `requirements.txt`, `.github/`. None of this is shipped inside the module.
- Module: everything under `odoo_oidc_provider/`. The technical module name did not change, so
  an installed database needs no migration when a checkout moves to this layout.
- Module paths mentioned without the prefix elsewhere in this file and in `docs/`
  (`controllers/main.py`, `data/oauth_scopes.xml`, `tests/__init__.py`, ...) are relative to
  `odoo_oidc_provider/`.
- Run the quality gate from the repository root.
- `requirements.txt` in the repository root is **installed by Odoo.sh** with `pip install --user` when the repository is a submodule (it reads the file in every addons directory; while the root was the module itself the file was never read). List only packages Odoo does not ship. A `cryptography>=42` line made Odoo.sh install cryptography 51 next to the system pyOpenSSL: `AttributeError: module 'lib' has no attribute 'GEN_EMAIL'`, `Couldn't load module base`, the whole database down (staging, 2026-12-02).

## Key Files

| File | Purpose |
|------|---------|
| `odoo_oidc_provider/__manifest__.py` | Module metadata and dependencies |
| `pyproject.toml` | Tooling config only (ruff, bandit) — not a package definition |
| `.github/workflows/ci.yml` | Quality gate: ruff, bandit, pip-audit |
| `odoo_oidc_provider/controllers/main.py` | All OIDC/OAuth2 HTTP endpoints (the bulk of the logic) |
| `odoo_oidc_provider/models/oauth_client.py` | `auth_oidc.client` — registered OAuth2 applications |
| `odoo_oidc_provider/models/oauth_token.py` | `auth_oidc.scope`, `auth_oidc.token` — scopes and hashed tokens |
| `odoo_oidc_provider/models/oauth_authorization.py` | `auth_oidc.key`, `auth_oidc.authorization_code`, `auth_oidc.consent`, `auth_oidc.event` |
| `odoo_oidc_provider/models/rate_limit.py` | `auth_oidc.rate_limit` — per-IP/endpoint sliding window buckets |
| `odoo_oidc_provider/models/settings.py` | `res.config.settings` extension — all OIDC system parameters |
| `odoo_oidc_provider/models/dashboard.py` | `auth_oidc.dashboard` — transient admin overview model |
| `odoo_oidc_provider/views/oidc_views.xml` | Admin UI: all forms, lists, menus, actions |
| `odoo_oidc_provider/views/consent_templates.xml` | User-facing consent page (QWeb template) |
| `odoo_oidc_provider/data/oauth_scopes.xml` | Seed data: 8 default scopes (openid, profile, email, ...) |
| `odoo_oidc_provider/data/cron.xml` | Cleanup crons (run every 30 min) |
| `odoo_oidc_provider/security/ir.access.csv` | Access control (Odoo 20 `ir.access` format: `id,name,model_id,group_id/id,operation,domain`) — all OIDC models require `base.group_system` |
| `docs/architecture.md` | Architecture overview and flow diagrams |
| `docs/security.md` | Security best practices |
| `docs/scopes.md` | Scope-to-claim mapping reference |
| `odoo_oidc_provider/tests/test_oidc_flow.py` | Test suite |

## Data Models

### `auth_oidc.client` — OAuth Applications
Key fields: `name`, `client_id` (unique, public), `client_secret` (system only, SHA-256 hashed at rest with `sha256$` prefix, shown once at generation in a dialog whose record is never saved — `auth_oidc.secret_reveal.secret` is `store=False`, do not store a raw secret anywhere; legacy plaintext values are hashed by the 20.0.1.4.0 migration and otherwise on first use via `verify_secret()`), `redirect_uris` (text, one per line, exact match), `post_logout_redirect_uris` (text, one per line, exact match — end_session targets), `allowed_scopes` (m2m → scope), `is_confidential`, `allow_public_spa`, `auto_consent`, `active`, `consent_css`, `access_mode` (internal/all/groups, default internal), `access_group_ids` (m2m → res.groups), `access_token_format` (opaque/jwt, default opaque), `access_token_audience` (the API's identifier, required for jwt; never equal to any client's `client_id`, see `_check_access_token_audience()`; with an audience, a `resource` parameter (RFC 8707) naming anything else is refused with `invalid_target` at authorize and token, `_foreign_resource()`), `keep_tokens_on_logout` (default off; `revoke_for_session()` leaves this client's tokens alone).

`_user_allowed(user)` decides who may sign in (never deactivated or public users). It is checked at authorize, token, refresh, userinfo and introspection.

Constraint: `is_confidential=True` requires `client_secret`; `allow_public_spa=True` forbids `is_confidential=True`; `access_mode=groups` requires at least one group.

### `auth_oidc.scope` — OAuth Scopes
Fields: `name` (unique), `description`, `active`. Seeded: `openid`, `profile`, `email`, `address`, `phone`, `org`, `groups`, `preferences`.

### `auth_oidc.token` — Access/Refresh Tokens
Tokens stored as SHA-256 hashes (`token` field). Raw value available only in-memory via `token_value` computed field (context-injected at creation). Fields: `token_type` (access/refresh), `token` (hash), `client_id`, `user_id`, `expires_at`, `scope_ids`, `auth_code_id` (link for replay revocation), `grant_started_at` (when the sign-in was completed; carried over on rotation), `grant_id` (shared by all tokens of one sign-in), `rotated_at` (refresh token already exchanged; kept until expiry to detect reuse).

`rotate_refresh_token()` revokes the whole sign-in (`_revoke_grant()`) when a rotated refresh token is presented again later than `REFRESH_REUSE_GRACE` (10 s).

With `access_token_format=jwt` the access token value is a signed JWT (`_access_token_jwt()`: RFC 9068, `typ: at+jwt`, `aud` = `access_token_audience`); it is stored hashed like an opaque one. The token endpoint checks `_jwt_access_token_problem()` before a code or refresh token is used up.

No token outlives `grant_started_at` + `odoo_oidc.refresh_token_max_days` (default 90). `revoke_for_users(users, reason)` deletes a user's tokens and unused codes; `res.users.write()` calls it on deactivation, password change and 2FA reset.

### `auth_oidc.authorization_code` — PKCE Auth Codes
One-time use, 10-min TTL, stored as SHA-256 hash (raw via `code_value` computed field, lookup via `find_by_code()`). Replay of a consumed code revokes all tokens issued from it. PKCE verifiers must match RFC 7636 (43–128 chars, unreserved set). Fields: `code` (hash), `client_id`, `user_id`, `redirect_uri`, `redirect_uri_explicit`, `scope`, `nonce`, `code_challenge`, `code_challenge_method` (plain/S256), `expires_at`, `used`.

### `auth_oidc.key` — JWT Signing Keys
Fields: `name`, `kid` (unique, published in JWKS), `alg` (RS256), `kty` (RSA), `use` (sig), `public_jwk` (auto-derived from private key), `private_key_pem` (system group only), `active`, `expires_at`. `get_active_signing_key()` returns an active key that has not expired, or nothing: never sign with a key the JWKS endpoint does not publish. A key within `SIGNING_KEY_MARGIN` (65 minutes, longer than any signed token lives) of its expiry signs only when there is no other; raise the margin if signed tokens ever live longer.

### `auth_oidc.consent` — User Consent Records
Unique per `(user_id, client_id)`. Fields: `user_id`, `client_id`, `scope_ids`, `granted`, `granted_at`. `covers_scopes()` checks if saved consent covers all requested scopes.

### `auth_oidc.event` — Audit Log
Immutable records: `base.group_system` may read them, nothing else (the module writes them with `sudo()`). `_order = "create_date desc"`. Fields: `event_type`, `description`, `client_id`, `user_id`, `ip_address`, `user_agent`.
`_log()` records an event from model code; `_gc_events()` (autovacuum) deletes events older than `odoo_oidc.event_retention_days`.

Event types: `authorization_code`, `access_denied`, `token_issued`, `token_rotated`, `token_revoked`, `token_revoke_failed`, `token_introspected`, `token_introspection_failed`, `consent_denied`, `userinfo`, `userinfo_failed`, `client_revoked`, `session_ended`.

### `auth_oidc.rate_limit` — Rate Limiting
Fields: `key` (endpoint:ip[:client_id] — the client part only for a registered client named by an authorize/token/introspect/revoke request, see `_claimed_client()`), `window_start`, `count`. `register_hit()` returns `(allowed, retry_after_seconds)`; it counts in a transaction of its own (new cursor, READ COMMITTED, advisory lock per key), not in the request's transaction: there the bucket row stayed locked until the request ended and concurrent requests failed with HTTP 500 (found 2026-12-07).

### `res.users` / `res.partner` Extensions (`models/res_users.py`)
- `res.partner.oidc_signup_email` — address the pending invitation/reset link was mailed to (set in `signup_prepare()`, cleared when the contact's e-mail changes).
- `res.users.oidc_verified_email` — set from the above when the link is redeemed (`signup()` with a token).
- `res.users._update_last_login()` / `_check_credentials()` record in the Odoo session when and how it signed in (`SESSION_AUTH_TIME`, `SESSION_AUTH_AMR`): `_check_credentials()` works out the `amr` values with `_oidc_amr(method)` and leaves them in the WSGI environ (`PENDING_AMR`); `_update_last_login()`, which only a real sign-in reaches, writes them to the session. `_check_credentials()` also runs for Odoo's password prompt before security settings, which must not change the session's `amr`. Never compute `amr` later from the user's current two-factor state: a password-only session would report `mfa` once 2FA is set up or made mandatory (audit of 2026-12-07). Codes and tokens carry `auth_time` and `amr`; `auth_oidc.token._authentication_claims()` builds `auth_time`/`amr`/`acr` for the ID token and JWT access tokens.
- `res.users._oidc_group_claims()` — the `groups` claim: sorted external IDs (`module.name`) of the user's groups incl. implied ones, never display names; groups without an external ID are left out.
- `res.users._oidc_email_claims()` — `email` is the **login** (never the self-editable contact e-mail; omitted if the login is no address), `email_verified` is true while `oidc_verified_email` equals the login. Used by the ID token and userinfo.

### `res.config.settings` Extension
System parameters set via `ir.config_parameter`:
- `odoo_oidc.issuer` (stable https issuer URL; falls back to `web.base.url` when empty)
- `odoo_oidc.require_https` (default True)
- `odoo_oidc.pkce_require_s256` (default True)
  - Both are on while the parameter is missing; `set_values()` stores an explicit `False` when switched off, because Odoo deletes the parameter of a Boolean saved as False (`DEFAULT_ON_SETTINGS` in `models/settings.py`)
- `odoo_oidc.allow_all_scopes_when_unset` (default False)
- `odoo_oidc.refresh_token_max_days` (default 90; values below 1 mean 90)
- `odoo_oidc.event_retention_days` (default 180; 0 keeps events for good)
- `odoo_oidc.consent_css` (global consent page CSS)
- `odoo_oidc.rate_limit.<endpoint>.limit` / `.window` (authorize/token/userinfo/introspect/revoke)

## OIDC Endpoints (controllers/main.py)

| Path | Methods | Auth | Description |
|------|---------|------|-------------|
| `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` | GET, OPTIONS | public | RFC 8414 discovery document, the same under both names |
| `/.well-known/jwks.json` | GET, OPTIONS | public | Public signing keys (CORS: `*`) |
| `/oauth/authorize` | GET, POST | Odoo session | Authorization Code + PKCE flow; `prompt=login` and `max_age` force a new sign-in (`_login_required()`, `_force_login()`), after a confirmation page (`reauth_confirm_page`): a link alone must not end the session |
| `/oauth/token` | POST, OPTIONS | client auth | Token exchange and refresh |
| `/oauth/userinfo` | GET, OPTIONS | Bearer token | User claims |
| `/oauth/revoke` | POST, OPTIONS | client auth | RFC 7009 token revocation |
| `/oauth/introspect` | POST, OPTIONS | client auth | RFC 7662 token introspection |
| `/oauth/end_session` | GET, POST | public | RP-initiated logout: redirect only to registered post-logout URIs; confirmation page unless a verified `id_token_hint` for the signed-in user is presented; ending the session deletes the tokens issued from it (`revoke_for_session()`, matched by `auth_time`) |

### CORS Strategy
- Discovery (`/.well-known/*`): `Access-Control-Allow-Origin: *`
- OAuth endpoints (token, userinfo, introspect, revoke): exact origin match (scheme+host+port) against registered client redirect URI origins; no subdomain wildcards, no `Allow-Credentials`

## Development Conventions

- **Changelog**: `CHANGELOG.md` in the repository root. Every version gets an entry on each branch, with its own version number, and anything an existing installation or a connected application can notice goes under *Changed behaviour*.
- **Odoo version**: 20.0 — use modern XML view attributes (`invisible=`, `required=`, `readonly=` with Python expressions) not `modifiers=` JSON
- **Access control**: All OIDC models require `base.group_system`. Sensitive fields use additional `groups="base.group_system"` attribute
- **Token security**: Never log or display raw token values. SHA-256 hashed at rest via `_hash_token()`
- **Scopes**: Default-deny — clients must have explicit `allowed_scopes`, or `odoo_oidc.allow_all_scopes_when_unset` must be True
- **PKCE**: Required for every client, public and confidential: `/oauth/authorize` refuses a request without `code_challenge`, `consume()` never redeems a code without one. `odoo_oidc.pkce_require_s256` only decides whether `plain` is allowed
- **CORS**: No changes to `odoo.conf` needed — handled entirely in the controller
- **Rate limiting**: `_rate_limit(bucket, client=None)` helper in the controller; returns 429 response if exceeded
- **Concurrency**: the endpoints' catch-all `except Exception` (500 `server_error`) must let `RETRIED_BY_ODOO` through (serialization failure, deadlock, lock not available): Odoo rolls back and runs the request again only if the error reaches it. Caught, two requests that changed the same row at the same time ended as HTTP 500 (audit of 2026-12-07; reproduced with 30 parallel requests against a server with 4 workers). Tests cannot show this: `HttpCase` serialises requests.
- **Session-ending actions** (`end_session`, `prompt=login`/`max_age`): never on a GET alone; a confirmation page with a CSRF-protected POST first, since any web page can send a browser to these URLs.
- **Pages with buttons** (consent, sign in again, sign out) are rendered with `_render_page()`, which forbids framing (`X-Frame-Options: DENY`, `frame-ancestors 'none'`). Use it for every new page of that kind.
- **Dashboard**: `auth_oidc.dashboard` opens as a dialog (`target="new"`). A dialog has no control panel, so a `<div name="button_box">` is not rendered there at all; the dashboard buttons are ordinary buttons inside the sheet. The view compiler also drops whitespace (including `&#160;`) between inline elements: spacing comes from classes.
- **Translations** (`i18n/*.po`, written by hand, no `.pot`): Odoo extracts a whole block including its inline tags (`<strong>`, `<em>`, `<code>`, `<i>`, `<span>`) and the indentation of the XML source as **one** term. A `msgid` that holds only a part of it never matches and nothing is reported. After changing a view text, export the terms (`odoo i18n export`, before 19.0 `--i18n-export`) and copy the `msgid` from there. Since 2026-12-30 all terms are translated into ar, de, es, fr, it, nl, pl, pt_BR, tr and zh_CN (315 entries; the files are the same on all three branches, so an entry carries the references of every series). They were not reviewed by native speakers. The descriptions of the scopes, shown on the consent page, are data in a field that is not translatable and stay English.
- **Changed view text on an installed database**: an update keeps the stored value of every other language for a term that is similar to the old one, and the `.po` files do not replace stored values during an update. Ship a `migrations/<version>/post-migrate.py` that resets the record to its `en_US` value (see `20.0.1.0.1`); Odoo loads the `.po` files right after it. Test this with an update of a database that has the language installed, not with a fresh install.

## Common Development Tasks

### Add a new claim to an existing scope
1. Edit `_build_id_token()` in `controllers/main.py` — add the claim under the relevant scope check
2. Edit the userinfo handler in the same file for the `/oauth/userinfo` endpoint
3. Update `docs/scopes.md` to document the new claim

### Add a new scope
1. Add record to `data/oauth_scopes.xml`
2. Handle claims in `_build_id_token()` and userinfo handler in `controllers/main.py`
3. Update `docs/scopes.md`

### Key rotation (zero-downtime)
1. Generate a new key (Configuration → Keys → New → Generate RSA Keypair)
2. Set `expires_at` on the old key, more than 65 minutes ahead. It goes on signing until 65 minutes before that; then the new key takes over, and the last tokens of the old key end before it leaves the JWKS
3. Once the old key has expired, deactivate it

### Testing
```
odoo-bin -c odoo.conf -i odoo_oidc_provider --test-enable --test-tags /odoo_oidc_provider --stop-after-init
```
Test file: `tests/test_oidc_flow.py`. It must be imported in `tests/__init__.py`, otherwise Odoo runs **zero** tests without any error (this was the case until the 20.0 port). Check the log for `odoo_oidc_provider: N tests` — `N` must not be 0.

The Odoo Docker images do not ship `PyJWT`; install it before running the module there.

### Monitor audit events
Query `auth_oidc.event` (Security → Events in admin UI) — all operations are logged with IP and User-Agent.

## Odoo 20 notes (what the port from 18.0 changed)

- `ir.config_parameter`: `get_param`/`set_param` are gone; use `get_str`/`get_int`/`get_bool` and `set_str`/... `_bool_param()` deliberately reads with `get_str()` so an unparsable value keeps evaluating to False.
- `_sql_constraints` → `models.Constraint` attributes. The attribute names are `_<old constraint name>`, so the database constraint names are unchanged (no migration needed).
- QWeb: `t-esc` and `t-raw` are **silently ignored** in 20.0 (the element renders empty). Use `t-out`; raw output needs a `Markup` value from Python (`_trusted_css()` for the consent-page CSS).
- Claims removed because Odoo dropped the fields: `mobile` (`res.partner.mobile`, 19.0) and `company_registry` (20.0, replaced by the JSON field `additional_identifiers`).
- Groups: `user.all_group_ids` (explicit + implied groups, same semantics as `groups_id` up to 18.0; `groups_id` no longer exists) — used by the `groups` claim and by `auth_oidc.client._user_allowed()`. Tests add a user to a group through `group_ids`.
- Sessions: `Session.logout()` is gone; call `odoo.http.session.logout(session, keep_db=...)` (imported as `session_logout` in the controller).
- Search views: `<group>` takes no `expand`/`string` attributes. `ir.actions.act_window.target` has no `inline` value any more.

## Authorization Code + PKCE Flow

1. Client → `GET /oauth/authorize` with `code_challenge` (S256)
2. Odoo shows consent page (or skips if `auto_consent=True` or prior consent exists)
3. User approves → `auth_oidc.authorization_code` created (10-min TTL, one-time)
4. User redirected to `redirect_uri?code=…&state=…`
5. Client → `POST /oauth/token` with `code` + `code_verifier`
6. Server verifies PKCE → issues access token (1h) + refresh token (30d)
7. If `openid` scope granted → ID Token (JWT, RS256) also returned

## Error Handling Pattern

RFC-compliant error codes returned as JSON: `invalid_request`, `invalid_client`, `invalid_grant`, `invalid_scope`, `unsupported_grant_type`, `access_denied` (also when the user cancels the sign-in-again page). Errors after a valid redirect URI is established are returned as redirects per OAuth2 spec (RFC 6749 §4.1.2.1). The issuer (`iss`) always comes from `odoo_oidc.issuer` (fallback `web.base.url`), never the Host header. Discovery and ID-token issuance refuse to run (HTTP 500 `server_error`) if the issuer is not an https URL while `odoo_oidc.require_https` is on — see `issuer_problem()` in `models/settings.py`.
