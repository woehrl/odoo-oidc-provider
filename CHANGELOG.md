# Changelog

Changes of `odoo_oidc_provider` that an administrator or the developer of a connected
application should know about, newest first. *Changed behaviour* lists what an existing
installation or application can notice after the update. Versions before 18.0.1.11.0 are
in the git history only.

## 18.0.1.11.1 (2026-12-30)

### Fixed

- Client form: the explanations above the redirect URIs, the post-logout redirect
  URIs, the allowed scopes and the consent page CSS, and the note about the secret of
  a new client, were squeezed into the narrow label column. They now use the full
  width, as do the fields below them.

### Updating

- The update replaces the form view. Nothing else changes.

## 18.0.1.11.0 (2026-12-30)

### Changed behaviour

- **`resource` parameter (RFC 8707).** A client that has an *Access Token Audience*
  refuses a request to `/oauth/authorize` or `/oauth/token` whose `resource` parameter
  names anything but that audience, with the error `invalid_target` (a trailing slash
  is ignored). Until now the parameter was ignored. This concerns a client only if it
  has an audience **and** its application sends `resource` with another value: look at
  your clients with JWT access tokens before the update. Clients without an audience
  behave as before.
- The *Access Token Audience* can be set for opaque access tokens too and is always
  shown. A value left behind on a client that was switched from JWT back to opaque was
  hidden and without effect; it now counts for the check above. Empty the field if it
  is not wanted.

### Added

- The discovery document is also served as `/.well-known/oauth-authorization-server`
  (RFC 8414), where OAuth clients that do not speak OpenID Connect look first.
- Client option **Stay Connected After Sign-Out**, off by default: the tokens of such
  a client survive when the browser session they were issued from ends through
  `/oauth/end_session`. Deactivating the user, a new password, a reset of two-factor
  authentication, withdrawn access and the refresh token lifetime still end them.

### Updating

- The update adds the column `auth_oidc_client.keep_tokens_on_logout`. There is no
  migration script, and existing clients keep their behaviour.
- Nothing to do afterwards, unless a client sends `resource` (see above).
