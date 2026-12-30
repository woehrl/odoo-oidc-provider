# Odoo OIDC Provider

Use Odoo as an **OpenID Connect / OAuth 2.0 identity provider**: users sign in
to third-party applications (relying parties, clients) with their Odoo account.

The module is called `odoo_oidc_provider`. Besides Odoo it needs `PyJWT`
(`requirements.txt`); `cryptography` comes with Odoo. No changes to `odoo.conf`
are needed other than `proxy_mode = True` behind a TLS-terminating reverse proxy.

## Status

**In production use on Odoo 19.** As of 2026-12-07:

- The module installs on Odoo 18, 19 and 20 and its test suite passes there
  (about 110 tests each, endpoints called over HTTP).
- Concurrent requests were checked against a server with four workers
  (30 parallel requests per endpoint).
- The consent, logout and sign-in-again pages were opened in a browser on
  Odoo 19, in English and German.

## Supported Odoo versions

One branch per Odoo series, as usual for Odoo modules:

| Branch | Odoo | Python |
|--------|------|--------|
| `18.0` | 18.0 | 3.10 – 3.13 |
| `19.0` | 19.0 | 3.10 – 3.13 |
| `20.0` | 20.0 | 3.12 – 3.14 |

The sources differ between the branches where Odoo's API does; a fix is made
on each branch. The manifest version starts with the Odoo series
(`19.0.x.y.z`).

## Installation

1. Put this repository on Odoo's addons path (it contains the module folder
   `odoo_oidc_provider`) and check out the branch for your Odoo series.
   As a git submodule of an Odoo.sh project the folder is added by itself.
2. Install `requirements.txt` (`PyJWT`). Odoo.sh installs it from the
   submodule by itself.
3. Install **OpenID Connect Provider** from Apps.
4. *Settings → OIDC Provider → Configuration → Settings*: set the
   **Issuer URL** (e.g. `https://odoo.example.com`).
5. *Configuration → Keys*: generate an RSA key pair.
6. *Configuration → Clients*: register the application — exact redirect URIs,
   allowed scopes, who may sign in, public (PKCE, no secret) or confidential.
7. Give the application the discovery URL:
   `https://odoo.example.com/.well-known/openid-configuration`.

An example for a single-page application is in `docs/example-spa.md`.

## Endpoints

| Path | Purpose |
|------|---------|
| `/.well-known/openid-configuration` | Discovery document (OIDC Discovery, RFC 8414) |
| `/.well-known/oauth-authorization-server` | The same document under the name of RFC 8414, for OAuth clients that do not speak OpenID Connect |
| `/.well-known/jwks.json` | Public signing keys |
| `/oauth/authorize` | Authorization Code flow with PKCE, consent page |
| `/oauth/token` | Code exchange and refresh |
| `/oauth/userinfo` | Claims of the signed-in user |
| `/oauth/introspect` | Token introspection (RFC 7662) |
| `/oauth/revoke` | Token revocation (RFC 7009) |
| `/oauth/end_session` | RP-initiated logout |

## What is implemented

- **Authorization Code flow with PKCE**, required for every client (S256;
  `plain` only when enabled),
  public and confidential clients (`client_secret_basic`, `client_secret_post`),
  exact redirect URI matching, consent page with optional custom CSS.
- **Who may sign in** per client: internal users, all users including portal,
  or members of chosen groups.
- **ID tokens** (RS256) with `auth_time`, `amr`, `acr`, `nonce`, `at_hash`;
  `prompt=login` and `max_age` ask the user before the Odoo session is ended.
- **Scopes and claims**: `openid`, `profile`, `email`, `org`, `groups`,
  `address`, `phone`, `preferences` (see `docs/scopes.md`). `email` is always
  the **login**, never the e-mail of the contact, which users can change
  themselves; `groups` holds external IDs (`base.group_user`), not names.
- **Access tokens**, opaque or as JWT (RFC 9068) with an audience of their own.
  A request that names another API in `resource` (RFC 8707) than the client's
  audience is refused.
- **Refresh tokens** rotated on every use, with reuse detection (RFC 9700) and
  an upper limit for one sign-in (90 days by default). Tokens end when the user
  is deactivated, the password changes or two-factor authentication is reset.
- **Logout** to registered post-logout URIs; a confirmation page unless a
  verified `id_token_hint` names the signed-in user. The tokens issued from
  the session that ends are revoked, except for clients set to stay connected.
- **Keys**: RSA key generation in the UI, rotation without downtime.
- **Rate limiting** per endpoint, address and client; CORS per registered origin.
- **Audit log** of codes, tokens, introspection, revocation, refusals and
  logouts with IP address and user agent; entries are deleted after 180 days
  (configurable).
- **Translations** of the administration and of the pages users see: Arabic,
  Brazilian Portuguese, Chinese (simplified), Dutch, French, German, Italian,
  Polish, Spanish and Turkish. The descriptions of the scopes on the consent
  page are data and stay in English until an administrator changes them. The
  translations were not reviewed by native speakers.

## What is not implemented

- Implicit and hybrid flows; grant types other than `authorization_code` and
  `refresh_token` (no client credentials, password or device flow).
- `prompt=none`; `acr_values` is not enforced, the claim only reports what
  happened.
- Pairwise subject identifiers, dynamic client registration, request objects
  (JAR, PAR).
- Front- and back-channel logout notifications. Logging out of Odoo itself
  (not through `/oauth/end_session`) does not revoke tokens already issued.

## Production checklist

- Set the **Issuer URL** instead of relying on `web.base.url`, which Odoo
  rewrites when an administrator logs in through another address.
- Run behind TLS with `proxy_mode = True`; keep **Require HTTPS** and
  **Require PKCE S256** on, and enable HSTS on the reverse proxy.
- Register exact redirect URIs per client and give every client its allowed
  scopes (a client without scopes gets none).
- Restrict who may sign in per client (internal users, all users, or groups).
- Identify users by `sub` or the login, not by a self-editable e-mail address.
- Generate RSA keys in Odoo and plan their rotation; private keys stay with the
  System group.
- Check that Odoo sees the real client addresses (`proxy_mode`), otherwise all
  requests share one rate-limit bucket.
- Review *Settings → OIDC Provider → Security → Events*.

## Development

```
ruff check .                          # style + security lint
bandit -r . -c pyproject.toml -ll     # SAST, medium+ severity
pip-audit -r requirements.txt         # known CVEs in dependencies
odoo-bin -d <db> -i odoo_oidc_provider --test-enable --test-tags /odoo_oidc_provider --stop-after-init
```

The Odoo tests play the client's part against a running Odoo. They need
`PyJWT`, which the official Odoo Docker images (`odoo:18.0`, `odoo:19.0`,
`odoo:20.0`) do not ship. GitHub Actions run ruff, bandit and pip-audit on
every branch (`.github/workflows/ci.yml`).

Further reading: `docs/architecture.md`, `docs/security.md`, `docs/scopes.md`.

## Support

Questions, or help with the setup: [fw@woehrl.biz](mailto:fw@woehrl.biz).

If this module is useful to you, you can support its development:

[![Donate](https://img.shields.io/badge/Donate-PayPal-blue.svg)](https://www.paypal.me/FWoehrl)

## License

LGPL-3
