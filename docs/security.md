# Security & Best Practices

## PKCE

Required for every client, public and confidential (since 18.0.1.7.0; before that only
for public clients). `/oauth/authorize` answers a request without `code_challenge`
with `error=invalid_request`, and `/oauth/token` never redeems a code that has no
challenge: the client secret alone is not enough. An application that signed in
without PKCE until now has to send `code_challenge` and `code_verifier` before the
update; there is no switch to turn the requirement off.

`S256` (SHA-256) is required by default — configurable via system parameter
`odoo_oidc.pkce_require_s256` (default `True`). When enabled, `plain` is rejected at
both the authorization endpoint and is omitted from the discovery document's
`code_challenge_methods_supported`.

## Redirect URIs

Exact-match validation only. No wildcards. Prefer HTTPS URIs.
An error from the authorization endpoint is redirected back to `redirect_uri` (with
`error=` / `error_description=` / `state=` query parameters) whenever the redirect URI
has already been validated — per RFC 6749 §4.1.2.1.

## Client Authentication

Confidential clients must present `client_secret` via HTTP Basic auth
(`Authorization: Basic …`) or as a POST parameter (`client_secret`). Public clients
must not send a secret. Client authentication is validated on token, introspect, and
revoke endpoints.

Client secrets are stored as SHA-256 hashes (prefixed `sha256$`) and compared in
constant time. Secrets can therefore only be read at generation time — the
"Generate Secret" action displays the value once, in a dialog that is never saved:
the raw secret is not written to any table (until 18.0.1.6.0 the dialog's transient
table held it until Odoo's vacuum ran). Plaintext secrets from installs prior to
hashing are hashed by the update to 18.0.1.6.0, and otherwise on their first use.

## Who may sign in

Every client states which Odoo users may sign in to it (*Who May Sign In* on the
client form, field `access_mode`):

- **Internal users** (default, also for clients that existed before this setting) —
  portal users are refused.
- **All users, including portal.**
- **Members of selected groups** — any user in at least one of the listed groups
  (implied groups count).

Deactivated users and the public user are refused in every mode. The check runs when
the sign-in is authorized (`error=access_denied` to the client, audit event
`access_denied`) and again at the token endpoint, on refresh, at userinfo and at
introspection — a user who is deactivated or loses access cannot keep using tokens
issued earlier.

## E-mail claim

`email` is the user's login; the contact's e-mail address is never emitted, because
users can change it themselves and relying parties commonly match accounts by e-mail.
`email_verified` reflects a real proof: Odoo remembers the address an invitation or
password-reset link was mailed to (`res.partner.oidc_signup_email`, cleared whenever the
contact's e-mail changes) and, when the link is redeemed, stores it as
`res.users.oidc_verified_email`. The claim is `true` while that address equals the login.
Relying parties should still key accounts on `sub`, not on `email`.

## Scopes

Limit scopes per client via `allowed_scopes`; the authorization endpoint filters
requested scopes to the allowed set. If no requested scope survives filtering, or
`openid` itself was requested but filtered, the request is rejected with
`error=invalid_scope` (RFC 6749 §4.1.2.1). When a client has no scopes configured,
all requests are denied unless `odoo_oidc.allow_all_scopes_when_unset` is explicitly
enabled (not recommended).

## Consent

Stored in `auth_oidc.consent`; prompt is forced if consent is missing, outdated (scopes
expanded), or `prompt=consent` is passed. The `auto_consent` flag on a client skips the
prompt (useful for first-party clients). Consent POST uses Odoo CSRF protection.

The consent page, the sign-in-again page and the logout confirmation are sent with
`X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`: a page
that embedded them invisibly could otherwise make a user click their buttons.

## Authentication time, prompt=login, max_age

When a browser session signs in, the module records in the Odoo session when that
happened and by which method. Both travel with the authorization code and the tokens:

- `auth_time` — when *this* browser session signed in (not the user's latest sign-in
  anywhere). A refresh does not change it.
- `amr` (RFC 8176) — `["pwd"]` for a password sign-in, `["pwd", "mfa"]` if the user had
  two-factor authentication when signing in: such a user only gets a session after the
  second step (a code, or a device remembered from an earlier code). The value is fixed
  at sign-in; setting up two-factor authentication, or making it mandatory, later does
  not turn an existing password session into `mfa`, and neither does a later password
  prompt of Odoo (security settings) in the same session. Omitted for other sign-in methods
  and for sessions that began before 18.0.1.5.0.
- `acr` — `"2"` when `amr` contains `mfa`, otherwise `"1"`; omitted together with `amr`.
  `acr_values` in a request is not enforced: the claim reports what happened, and the
  relying party decides whether that is enough.

The authorization endpoint honours

- `prompt=login` — the user signs in again before the request continues;
- `max_age=N` — the same if the session signed in `N` seconds ago or more, or if its
  sign-in time is unknown. `max_age=0` always asks.

Signing in again means ending the current Odoo session, so it is never done on the
request alone: any web page can send a browser to the authorization endpoint with
`prompt=login`. A page names the application and asks first. *Sign in again* (a
CSRF-protected POST) ends the session and continues on the login form; *Cancel*
returns `error=access_denied` to the application and leaves the session as it was.

A relying party that asks for either must still check `auth_time` in the ID token: both
are request parameters, and whoever sits at the browser can leave them out.
`prompt=none` is not supported.

## CORS

Discovery endpoints (`/.well-known/openid-configuration`, `/.well-known/jwks.json`)
use `Access-Control-Allow-Origin: *` — they are intentionally public and must be
reachable from any browser. No credentials are involved.

The OAuth endpoints (token, userinfo, introspect, revoke) use origin-based CORS:
the `Origin` header must be an **exact match** (scheme + host + port, default ports
normalized) for the origin of an active client's registered redirect URI. No
subdomain wildcards. `Access-Control-Allow-Credentials` is never sent — these
endpoints authenticate via the Authorization header or body parameters, not cookies.
No changes to `odoo.conf` are needed.

## Keys / JWKS

Manage signing keys in `auth_oidc.key`. Store private keys restricted to
`base.group_system`. Only RS256 with RSA keys (2048-bit generated in the UI) is
supported. Rotate keys regularly; the JWKS endpoint automatically skips inactive or
expired keys, allowing zero-downtime rotation when a new key is added before the old
one is expired. Tokens are signed with an active key that has not expired. When several
are valid, the one that expires first signs until 65 minutes before its expiry; then the
next one takes over, so that every signed token (valid for at most an hour) ends while its
key is still published. Add the new key before that point: without one the old key goes on
signing until it expires, a warning is logged, and the tokens from its last hour can no
longer be verified afterwards. When every
key has expired, no ID token or JWT access token is issued and an error is logged, rather
than signing with a key the JWKS endpoint no longer publishes. The token endpoint then
answers `server_error` for every request that would include an ID token (scope `openid`)
or a JWT access token, **before** the authorization code or refresh token is used up: once
a key is back, the same code (within its ten minutes) or refresh token still works. Only
a problem that shows up while the ID token is being built is still reported as
`id_token_error` next to the tokens.

## Issuer

The issuer (`iss`) in discovery and ID tokens is taken from the `odoo_oidc.issuer`
system parameter (Settings → OIDC Provider → Issuer URL), never from the request's
Host header. When it is empty the module falls back to `web.base.url`.

Prefer the dedicated parameter: OIDC Discovery 1.0 §4.3 requires the published
`issuer` to equal the URL clients used to fetch the discovery document, and every
relying party has it hard-coded. `web.base.url`, by contrast, is rewritten by Odoo
whenever an administrator logs in through a different URL (e.g. plain http or a
staging hostname) unless `web.base.url.freeze` is set — a single such login used to
flip the advertised endpoints to `http://`, which browsers block as mixed content and
which would send authorization codes over plaintext.

Both the discovery endpoint and ID-token issuance now refuse to operate (HTTP 500
`server_error`, plus an error-level log line) if the effective issuer is not an
https URL without query/fragment (Discovery §3, Core §2). Plain http is tolerated
only when `odoo_oidc.require_https` is off. The settings form rejects invalid
values at save time.

## Tokens & Authorization Codes

Access tokens: 1-hour TTL. Refresh tokens: 30-day TTL, rotated on every use. Both
token types and authorization codes are stored as SHA-256 hashes at rest; raw values
are returned only at issuance.

**Refresh token reuse.** An exchanged refresh token is not deleted but kept, marked as
rotated, until it expires. If it is presented again, it has leaked — either the
attacker or the legitimate client is now holding a stale token — so every token of that
sign-in (`grant_id`) is deleted and a `token_revoked` event is written (RFC 9700
§4.14.2). Other sign-ins of the same user are not affected. A repeat within 10 seconds
of the exchange is only refused, so that a client retrying a request whose response
got lost does not end the session.

Rotation does not keep a sign-in alive forever: every token records when the sign-in
it goes back to was completed (`grant_started_at`), and no token is valid for more
than `odoo_oidc.refresh_token_max_days` after that moment (default 90, Settings →
OIDC Provider → Refresh Token Lifetime Limit). Then the user has to sign in again.

Tokens end with the credentials they were obtained with. All access and refresh
tokens and unused authorization codes of a user are deleted, with a `token_revoked`
audit event, when

- the user is deactivated,
- the user's password is changed (by the user, an administrator or a reset link),
- the user's two-factor authentication is reset.

Independently of that, a token of a deactivated user is refused wherever it is presented.

Authorization codes are one-time use with a 10-minute TTL. Replaying a consumed code
revokes all tokens previously issued from it (RFC 6749 §4.1.2). PKCE code verifiers
must satisfy RFC 7636 (43–128 characters, unreserved set) and are compared in
constant time. Consider adding IP/device binding if required by your threat model.

## JWT access tokens

By default access tokens are opaque: an API can only check them by asking Odoo
(userinfo or introspection). A client can instead be given **JWT access tokens**
(client form → Access Tokens → JWT, RFC 9068). They are signed with the same keys as
ID tokens but are a different kind of token:

| | ID token | JWT access token |
|---|---|---|
| Header `typ` | not set | `at+jwt` |
| `aud` | the client ID | the client's *Access Token Audience* — the API's identifier |
| Meant for | the client, to learn who signed in | the API, to authorize a request |

**Never send an ID token to an API as a bearer token.** An API that accepts ID tokens
accepts a token made for somebody else. An API accepting JWT access tokens must check
the signature against the JWKS, `iss`, `exp`, the header `typ: at+jwt` and that `aud`
is its own identifier.

The *Access Token Audience* must not be the client ID of any application, archived
ones included, and no client ID may be another client's audience: a JWT access token
whose `aud` is a client ID would read like an ID token for that client, and a client
that does not check `typ` would take a token meant for an API as a sign-in.

Claims: `iss`, `sub`, `aud`, `client_id`, `iat`, `exp`, `jti`, `scope`, plus `groups`
(external IDs) when the `groups` scope was granted. No profile or e-mail data — fetch
those from userinfo.

The token value is stored hashed like an opaque token, so revocation, introspection
and userinfo behave the same. An API that verifies the JWT on its own does not see a
revocation before the token expires (at most one hour); where that matters, call the
introspection endpoint.

## Tokens for one API only (`resource`)

A client with an *Access Token Audience* gets tokens for that API and no other. If a
request to `/oauth/authorize` or `/oauth/token` carries the `resource` parameter
(RFC 8707), every value must be that audience (a trailing slash is ignored); otherwise
the answer is `invalid_target` and no code or refresh token is used up. A client
without an audience ignores the parameter, as before 18.0.1.11.0. The audience is
compared, not stored per token: an API that takes opaque tokens checks which client a
token belongs to and what audience that client has.

## Logout (end_session)

`post_logout_redirect_uri` is followed only if it exactly matches one of the client's
registered **Post-Logout Redirect URIs**; the client is identified via `client_id`
and/or a signature-verified `id_token_hint`. The session is ended without asking only
if the hint was issued for the user who is signed in (`sub`). Without a hint, or with
a hint issued for somebody else, a CSRF-protected confirmation page is shown first, so
that neither a third-party page nor the holder of some other user's ID token can log
users out silently.

Ending a session here also deletes the tokens and unused authorization codes that
were issued from that session, for every client (since 18.0.1.8.0; before that they stayed
valid until they expired, a refresh token for up to 30 days). They are found by the
sign-in time of the session, which codes and tokens carry as `auth_time`. Tokens the
same user obtained in another browser stay valid. The `session_ended` event records
how many tokens were removed.

A client with **Stay Connected After Sign-Out** (client form → Access Tokens, off by
default) is left out: its tokens survive the logout of the session they came from. It
is meant for applications that work in the background, such as an AI assistant that was
connected from a browser the user later signs out of. Its tokens still end when the
user is deactivated, changes the password or resets two-factor authentication, when
access to the client is withdrawn, when the client is archived or its sessions are
revoked, and with the refresh token lifetime limit.

What this does not cover:

- A request that finds no Odoo session ends nothing and revokes nothing, even with
  a valid `id_token_hint`: an ID token is no credential. An application that wants
  its tokens gone in that case calls `/oauth/revoke` itself.
- Logging out of Odoo itself (`/web/session/logout`) does not pass through this
  endpoint and revokes no tokens.
- A session that signed in before the module recorded the sign-in time has tokens
  without `auth_time`; they are not revoked.
- Applications are not notified (no front- or back-channel logout). They notice at
  the next call to the userinfo, introspection or token endpoint; a JWT access token
  that an API checks on its own stays valid until it expires.

## Rate Limiting

Built-in buckets for authorize, token, userinfo, introspect, revoke and end_session.
A bucket is keyed by endpoint and client address; for authorize, token, introspect and
revoke also by the client the request names, provided such a client is registered — so
applications behind one address do not use up each other's budget, and made-up client
IDs do not create buckets. The limit is applied before the client is authenticated.
A hit is counted in a short transaction of its own (READ COMMITTED), committed before
the request goes on: concurrent requests for one bucket wait for each other for a few
statements instead of failing, and a request Odoo runs again after a serialization
error counts twice. Defaults (configurable via system parameters
`odoo_oidc.rate_limit.<bucket>.limit` / `.window`):

| Bucket | Limit | Window |
|---|---|---|
| authorize | 30 | 60 s |
| token | 60 | 60 s |
| userinfo | 120 | 60 s |
| introspect | 60 | 60 s |
| revoke | 60 | 60 s |
| end_session | 30 | 60 s |

Use a reverse proxy or WAF for additional protection.

## Logging / Audit

`auth_oidc.event` records code issuance, token issuance/rotation, introspection,
revocation, and consent denial — with IP address and User-Agent. Monitor this table
for anomalies. Administrators can read the events; no access right lets anybody create,
change or delete them (the module writes them, the daily vacuum removes old ones).

Events older than `odoo_oidc.event_retention_days` (default 180, Settings → OIDC
Provider → Audit Event Retention) are deleted by Odoo's daily vacuum; `0` keeps them
for good. Export what you need to keep longer.

## Caching

Every JSON answer of the token, userinfo, introspection and revocation endpoints, errors
included, carries `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749 §5.1). The
discovery document and the JWKS are public and carry no such header.

## Error Handling

RFC-compliant error codes: `invalid_request`, `invalid_client`, `invalid_grant`,
`invalid_scope`, `unsupported_grant_type`, `access_denied`. Errors that occur after a
valid redirect URI is established are returned as redirects (not direct JSON), per the
OAuth2 spec.

## Transport

Serve all endpoints over HTTPS; set Strict-Transport-Security on the reverse proxy.
`odoo_oidc.require_https` (default `True`) rejects plain HTTP requests at the
application level. Odoo must be run behind a proxy that sets `X-Forwarded-Proto: https`
with `proxy_mode = True` in `odoo.conf`.

`odoo_oidc.require_https` and `odoo_oidc.pkce_require_s256` are on whenever the
parameter is missing. Switching one off in the settings stores the explicit value
`False`; deleting the parameter switches it back on.

## Hardening TODOs

- Add anti-phishing UX to the consent page (e.g., display client logo/description).
- Consider peppering token hashes and adding DB row-level access control.
- Consider binding authorization codes to the client IP.
