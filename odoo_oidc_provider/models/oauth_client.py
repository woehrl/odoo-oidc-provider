from odoo import api, fields, models, _
from odoo.exceptions import ValidationError
import hashlib
import hmac
import secrets

# Prefix marking a client_secret stored as SHA-256 rather than plaintext.
# Secrets from before the hashing change are migrated on first successful use.
SECRET_HASH_PREFIX = "sha256$"  # noqa: S105 - storage format marker, not a credential


# Selection value of auth_oidc.client.access_token_format
FORMAT_JWT = "jwt"


def _hash_secret(raw_secret):
    return SECRET_HASH_PREFIX + hashlib.sha256(raw_secret.encode()).hexdigest()


class OAuthClient(models.Model):
    _name = "auth_oidc.client"
    _description = "OIDC/OAuth2 Client"

    name = fields.Char(required=True)
    client_id = fields.Char(required=True, index=True)
    client_secret = fields.Char(groups="base.group_system", copy=False)
    redirect_uris = fields.Text(
        help="One redirect URI per line (exact match).",
    )
    post_logout_redirect_uris = fields.Text(
        string="Post-Logout Redirect URIs",
        help="One URI per line (exact match). Only these targets are allowed "
        "for post_logout_redirect_uri at the end_session endpoint.",
    )
    allowed_scopes = fields.Many2many(
        "auth_oidc.scope",
        "auth_oidc_client_scope_rel",
        "client_id",
        "scope_id",
        string="Allowed Scopes",
    )
    consent_css = fields.Text(
        string="Consent Page CSS",
        help="Custom CSS injected into the consent page for this client.",
    )
    allow_public_spa = fields.Boolean(
        string="Allow Public SPA",
        help="Allow public single-page apps without a client secret (PKCE required).",
        default=False,
    )
    auto_consent = fields.Boolean(
        string="Auto-Consent",
        help="Skip consent screen for this client unless prompt=consent is used.",
        default=False,
    )
    is_confidential = fields.Boolean(
        default=True,
        help="Marks whether client secrets are expected and validated.",
    )
    active = fields.Boolean(default=True)
    access_mode = fields.Selection(
        [
            ("internal", "Internal users"),
            ("all", "All users, including portal"),
            ("groups", "Members of selected groups"),
        ],
        string="Who May Sign In",
        default="internal",
        required=True,
        help="Which Odoo users may sign in to this application. Checked when a "
        "sign-in is authorized and again whenever a token is used or refreshed.",
    )
    access_token_format = fields.Selection(
        [("opaque", "Opaque (random string)"), ("jwt", "JWT (RFC 9068)")],
        string="Access Token Format",
        default="opaque",
        required=True,
        help="Opaque tokens can only be checked by asking Odoo (userinfo, introspection). "
        "A JWT access token is signed like an ID token, so an API can verify it on its own; "
        "it is meant for the API named as its audience.",
    )
    access_token_audience = fields.Char(
        string="Access Token Audience",
        help="Identifier of the API (resource server) that accepts this client's access "
        "tokens, e.g. https://api.example.com. It becomes the aud claim of JWT access "
        "tokens; the API must reject tokens issued for any other audience.",
    )
    access_group_ids = fields.Many2many(
        "res.groups",
        "auth_oidc_client_group_rel",
        "client_id",
        "group_id",
        string="Allowed Groups",
    )
    keep_tokens_on_logout = fields.Boolean(
        string="Stay Connected After Sign-Out",
        default=False,
        help="Tokens of this application survive when the user signs out of the browser session they were issued "
        "from. For applications that work in the background, such as an AI assistant. Deactivating the user, a new "
        "password and the refresh token lifetime still end the connection.",
    )

    _client_id_unique = models.Constraint(
        "unique(client_id)",
        "Client ID must be unique.",
    )

    def _resource_audience(self):
        """The API this client's access tokens are for, as compared with ``resource``."""
        self.ensure_one()
        return (self.access_token_audience or "").strip().rstrip("/")

    def _signs_access_tokens(self):
        """Whether this client gets JWT access tokens instead of opaque ones."""
        self.ensure_one()
        return self.access_token_format == FORMAT_JWT

    @api.constrains("access_token_format", "access_token_audience", "client_id")
    def _check_access_token_audience(self):
        for client in self:
            if client._signs_access_tokens() and not (client.access_token_audience or "").strip():
                raise ValidationError(_("JWT access tokens need an audience: the identifier of the API they are for."))
        # An access token whose aud is a client ID reads like an ID token for
        # that client: a client that does not check the typ header would take
        # a token meant for an API as a sign-in. Archived clients count too,
        # they can be restored.
        all_clients = self.with_context(active_test=False).sudo().search([])
        client_ids = {(c.client_id or "").strip() for c in all_clients} - {""}
        audiences = {(c.access_token_audience or "").strip() for c in all_clients} - {""}
        for client in self:
            if (client.access_token_audience or "").strip() in client_ids:
                raise ValidationError(_(
                    "The access token audience must not be the client ID of an application: "
                    "use the identifier of the API, e.g. its URL."
                ))
            if (client.client_id or "").strip() in audiences:
                raise ValidationError(_(
                    "This client ID is used as the access token audience of another application."
                ))

    @api.constrains("access_mode", "access_group_ids")
    def _check_access_groups(self):
        for client in self:
            if client.access_mode == "groups" and not client.access_group_ids:
                raise ValidationError(_("Select at least one group that may sign in."))

    def _user_allowed(self, user):
        """Whether ``user`` may sign in to this application."""
        self.ensure_one()
        user = user.sudo()
        if not user or not user.active or user._is_public():
            return False
        if self.access_mode == "all":
            return True
        if self.access_mode == "groups":
            # all_group_ids: the user's groups including implied ones
            return bool(self.sudo().access_group_ids & user.all_group_ids)
        return user._is_internal()

    @api.onchange("allow_public_spa")
    def _onchange_allow_public_spa(self):
        # A public SPA is by definition non-confidential; clear the flag in the
        # form so enabling SPA can't leave a stale is_confidential=True that the
        # _check_confidential_secret constraint would then reject on save.
        if self.allow_public_spa:
            self.is_confidential = False

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            allow_public_spa = vals.get("allow_public_spa", False)
            if allow_public_spa:
                # Enforce the invariant for programmatic paths (import, API)
                # that don't run onchange.
                vals["is_confidential"] = False
            if not allow_public_spa and vals.get("is_confidential", True) and not vals.get("client_secret"):
                # Auto-generated secrets are stored hashed and therefore not
                # retrievable; use "Generate Secret" to obtain a usable value.
                vals["client_secret"] = _hash_secret(secrets.token_urlsafe(32))
        return super().create(vals_list)

    def write(self, vals):
        if vals.get("allow_public_spa"):
            vals.setdefault("is_confidential", False)
        res = super().write(vals)
        for client in self:
            if not client.allow_public_spa and client.is_confidential and not client.client_secret:
                client.client_secret = _hash_secret(secrets.token_urlsafe(32))
        return res

    def verify_secret(self, provided_secret):
        """Constant-time client secret check. Secrets are stored as SHA-256;
        plaintext values from before the hashing change are verified once and
        upgraded in place."""
        self.ensure_one()
        stored = self.client_secret or ""
        if not provided_secret or not stored:
            return False
        if stored.startswith(SECRET_HASH_PREFIX):
            return hmac.compare_digest(stored, _hash_secret(provided_secret))
        if hmac.compare_digest(stored, provided_secret):
            self.sudo().client_secret = _hash_secret(provided_secret)
            return True
        return False

    @api.constrains("is_confidential", "client_secret", "allow_public_spa")
    def _check_confidential_secret(self):
        for client in self:
            if client.allow_public_spa and client.is_confidential:
                raise ValidationError(_("Public SPA clients cannot be confidential."))
            if client.is_confidential and not client.client_secret:
                raise ValidationError(_("Confidential clients must have a client secret."))

    @api.model
    def get_by_client_id(self, client_id):
        """Return a single active client by its public identifier."""
        return self.search(
            [("client_id", "=", client_id), ("active", "=", True)], limit=1
        )

    def _parsed_redirect_uris(self):
        """Normalize configured redirect URIs into a list for comparisons."""
        self.ensure_one()
        return [
            uri.strip()
            for uri in (self.redirect_uris or "").splitlines()
            if uri.strip()
        ]

    def validate_redirect_uri(self, uri):
        """Check if the provided URI is contained in the configured list."""
        self.ensure_one()
        if not uri:
            return False
        return uri.strip() in self._parsed_redirect_uris()

    def _parsed_post_logout_uris(self):
        self.ensure_one()
        return [
            uri.strip()
            for uri in (self.post_logout_redirect_uris or "").splitlines()
            if uri.strip()
        ]

    def validate_post_logout_uri(self, uri):
        """Exact match against the registered post-logout redirect URIs."""
        self.ensure_one()
        if not uri:
            return False
        return uri.strip() in self._parsed_post_logout_uris()

    def action_generate_secret(self):
        self.ensure_one()
        raw_secret = secrets.token_urlsafe(32)
        self.client_secret = _hash_secret(raw_secret)
        # Show the raw value once in a dialog with a copy-to-clipboard field;
        # it is stored hashed and cannot be retrieved afterwards. The dialog
        # gets the value as a default of an unsaved record: no row is written,
        # so the raw secret never reaches the database or its backups.
        return {
            "type": "ir.actions.act_window",
            "name": _("New Client Secret"),
            "res_model": "auth_oidc.secret_reveal",
            "view_mode": "form",
            "target": "new",
            "context": {"default_client_id": self.id, "default_secret": raw_secret},
        }

    def action_revoke_authorizations(self):
        """Remove all tokens, auth codes, and consents for this client."""
        token_model = self.env["auth_oidc.token"].sudo()
        code_model = self.env["auth_oidc.authorization_code"].sudo()
        consent_model = self.env["auth_oidc.consent"].sudo()
        event_model = self.env["auth_oidc.event"].sudo()

        for client in self:
            tokens = token_model.search([("client_id", "=", client.id)])
            codes = code_model.search([("client_id", "=", client.id)])
            consents = consent_model.search([("client_id", "=", client.id)])

            token_count = len(tokens)
            code_count = len(codes)
            consent_count = len(consents)

            tokens.unlink()
            codes.unlink()
            consents.unlink()

            event_model.create(
                {
                    "event_type": "client_revoked",
                    "description": (
                        f"Revoked {token_count} tokens, {code_count} codes, "
                        f"and {consent_count} consents"
                    ),
                    "client_id": client.id,
                }
            )
        return True


class OAuthSecretReveal(models.TransientModel):
    _name = "auth_oidc.secret_reveal"
    _description = "One-time display of a generated client secret"

    client_id = fields.Many2one("auth_oidc.client", readonly=True)
    # Not stored: the raw secret only exists in the dialog (see
    # action_generate_secret), never in a table.
    secret = fields.Char(readonly=True, store=False)
