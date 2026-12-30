from datetime import datetime, timedelta, timezone
import hashlib
import secrets

from odoo import api, fields, models
from odoo.exceptions import UserError

# Longest time one sign-in can be kept alive through refresh tokens, in days.
REFRESH_MAX_DAYS_PARAM = "odoo_oidc.refresh_token_max_days"
REFRESH_MAX_DAYS_DEFAULT = 90

# A refresh token presented again this soon after it was exchanged is refused
# without further consequences: a client that sent the same request twice
# (retry after a lost response, two browser tabs) is not an attacker. Later
# than that, reuse means the token leaked, and the whole sign-in is revoked.
REFRESH_REUSE_GRACE = timedelta(seconds=10)


class OAuthScope(models.Model):
    _name = "auth_oidc.scope"
    _description = "OIDC Scope"

    name = fields.Char(required=True)
    description = fields.Text()
    active = fields.Boolean(default=True)

    _auth_oidc_scope_name_unique = models.Constraint(
        "unique(name)",
        "Scope name must be unique.",
    )


class OAuthToken(models.Model):
    _name = "auth_oidc.token"
    _description = "OIDC Token"

    token_type = fields.Selection(
        [("access", "Access Token"), ("refresh", "Refresh Token")],
        required=True,
        index=True,
    )
    token = fields.Char(required=True, index=True)
    token_value = fields.Char(
        string="Raw Token",
        compute="_compute_token_value",
        store=False,
        help="Raw token value, only available in-memory after creation.",
    )
    client_id = fields.Many2one(
        "auth_oidc.client",
        required=True,
        ondelete="cascade",
    )
    user_id = fields.Many2one(
        "res.users",
        required=True,
        ondelete="cascade",
    )
    expires_at = fields.Datetime(required=True, index=True)
    scope_ids = fields.Many2many(
        "auth_oidc.scope",
        "auth_oidc_token_scope_rel",
        "token_id",
        "scope_id",
    )
    auth_code_id = fields.Many2one(
        "auth_oidc.authorization_code",
        ondelete="set null",
        index=True,
        help="Authorization code this token was issued from; used to revoke "
        "tokens when a code replay is detected (RFC 6749 §4.1.2).",
    )
    grant_id = fields.Char(
        index=True,
        help="Random identifier shared by all tokens that go back to the same "
        "sign-in, so that they can be revoked together.",
    )
    rotated_at = fields.Datetime(
        help="Set on a refresh token once it has been exchanged for a new one. "
        "It is kept until it expires to recognise a later reuse.",
    )
    auth_time = fields.Datetime(help="When the user's browser session signed in.")
    amr = fields.Char(help="Space-delimited authentication method references (RFC 8176).")
    grant_started_at = fields.Datetime(
        help="When the sign-in this token goes back to was completed. Refresh "
        "tokens carry it over on rotation; no token outlives this moment by more "
        "than the configured refresh-token lifetime limit.",
    )

    _auth_oidc_token_unique = models.Constraint(
        "unique(token)",
        "Token value must be unique.",
    )

    def _compute_token_value(self):
        """Expose raw token via context after creation without persisting it."""
        token_map = self.env.context.get("token_value_map") or {}
        default_val = self.env.context.get("token_value")
        for rec in self:
            rec.token_value = token_map.get(rec.id) or default_val

    @staticmethod
    def _hash_token(token_value):
        return hashlib.sha256(token_value.encode()).hexdigest()

    @api.model
    def _normalize_scopes(self, scopes):
        """Return a scope recordset for the given input (names or records)."""
        scope_model = self.env["auth_oidc.scope"]
        if isinstance(scopes, models.Model):
            return scopes
        if not scopes:
            return scope_model.browse()
        names = []
        ids = []
        for scope in scopes:
            if isinstance(scope, models.Model):
                ids.append(scope.id)
            else:
                names.append(scope)
        domain = []
        if ids:
            domain.append(("id", "in", ids))
        if names:
            domain.append(("name", "in", names))
        return scope_model.search(domain or [])

    @api.model
    def _refresh_max_age(self):
        """Longest time a sign-in can be extended through refresh tokens."""
        raw = self.env["ir.config_parameter"].sudo().get_param(REFRESH_MAX_DAYS_PARAM)
        try:
            days = int(raw)
        except (TypeError, ValueError):
            days = 0
        return timedelta(days=days if days > 0 else REFRESH_MAX_DAYS_DEFAULT)

    @api.model
    def _issuer(self):
        """Issuer for tokens built here: what the controller resolved for the
        current request, else the configured issuer."""
        issuer = self.env.context.get("oidc_issuer")
        if not issuer:
            icp = self.env["ir.config_parameter"].sudo()
            issuer = icp.get_param("odoo_oidc.issuer") or icp.get_param("web.base.url") or ""
        return issuer.strip().rstrip("/")

    @api.model
    def _authentication_claims(self, auth_time, amr):
        """``auth_time``, ``amr`` and ``acr`` as far as they are known.

        ``acr`` is "2" when a second factor was part of the sign-in and "1"
        for a single factor.
        """
        claims = {}
        if auth_time:
            claims["auth_time"] = int(auth_time.replace(tzinfo=timezone.utc).timestamp())
        methods = (amr or "").split()
        if methods:
            claims["amr"] = methods
            claims["acr"] = "2" if "mfa" in methods else "1"
        return claims

    @api.model
    def _jwt_access_token_problem(self):
        """Why a JWT access token cannot be signed right now, or None."""
        try:
            import jwt  # noqa: F401
        except Exception as exc:  # noqa: BLE001 - optional dependency missing
            return f"JWT library missing: {exc}"
        key = self.env["auth_oidc.key"].sudo().get_active_signing_key()
        if not key:
            return "No active signing key"
        if not key.private_key_pem:
            return "Signing key missing secret material"
        return None

    @api.model
    def _access_token_jwt(self, client, user, scopes, issued_at, expires_at, auth_time=None, amr=None):
        """A signed access token an API can verify on its own (RFC 9068).

        It differs from an ID token in its type (``at+jwt``) and its audience
        (the API, not the client), so neither can be passed off as the other.
        The value is stored hashed like an opaque token, which keeps
        revocation, introspection and userinfo working unchanged.
        """
        problem = self._jwt_access_token_problem()
        if problem:
            raise UserError(problem)
        import jwt

        key = self.env["auth_oidc.key"].sudo().get_active_signing_key()
        scope_names = scopes.mapped("name")
        claims = {
            "iss": self._issuer(),
            "sub": str(user.id),
            "aud": client.access_token_audience.strip(),
            "client_id": client.client_id,
            "iat": int(issued_at.replace(tzinfo=timezone.utc).timestamp()),
            "exp": int(expires_at.replace(tzinfo=timezone.utc).timestamp()),
            "jti": secrets.token_urlsafe(16),
            "scope": " ".join(scope_names),
        }
        if "groups" in scope_names:
            claims["groups"] = user._oidc_group_claims()
        claims.update(self._authentication_claims(auth_time, amr))
        return jwt.encode(
            claims,
            key.private_key_pem,
            algorithm=key.alg,
            headers={"kid": key.kid, "alg": key.alg, "typ": "at+jwt"},
        )

    @api.model
    def _create_token(
        self, token_type, client, user, scopes, ttl_seconds,
        auth_code=None, grant_started_at=None, grant_id=None, signed=False, auth_time=None, amr=None,
    ):
        now = datetime.utcnow()
        grant_started_at = grant_started_at or now
        expires_at = min(
            now + timedelta(seconds=ttl_seconds), grant_started_at + self._refresh_max_age()
        ).replace(microsecond=0)
        scope_records = self._normalize_scopes(scopes)
        if signed:
            token_value = self._access_token_jwt(client, user, scope_records, now, expires_at, auth_time, amr)
        else:
            token_value = secrets.token_urlsafe(32)
        hashed = self._hash_token(token_value)
        record = self.create(
            {
                "token_type": token_type,
                "token": hashed,
                "client_id": client.id,
                "user_id": user.id,
                "expires_at": fields.Datetime.to_string(expires_at),
                "scope_ids": [(6, 0, scope_records.ids)],
                "auth_code_id": auth_code.id if auth_code else False,
                "grant_started_at": fields.Datetime.to_string(grant_started_at),
                "grant_id": grant_id or secrets.token_hex(16),
                "auth_time": auth_time,
                "amr": amr or False,
            }
        )
        # Keep raw token in context only (not persisted) for immediate return.
        token_map = {rec.id: token_value for rec in record}
        return record.with_context(token_value_map=token_map, token_value=token_value)

    @api.model
    def create_access_token(
        self, client, user, scopes, ttl_seconds=3600,
        auth_code=None, grant_started_at=None, grant_id=None, auth_time=None, amr=None,
    ):
        """Minimal access token creation helper."""
        return self._create_token(
            "access", client, user, scopes, ttl_seconds,
            auth_code=auth_code, grant_started_at=grant_started_at, grant_id=grant_id,
            signed=client._signs_access_tokens(), auth_time=auth_time, amr=amr,
        )

    @api.model
    def create_refresh_token(
        self, client, user, scopes, ttl_seconds=30 * 24 * 3600,
        auth_code=None, grant_started_at=None, grant_id=None, auth_time=None, amr=None,
    ):
        """Minimal refresh token creation helper."""
        return self._create_token(
            "refresh", client, user, scopes, ttl_seconds,
            auth_code=auth_code, grant_started_at=grant_started_at, grant_id=grant_id,
            auth_time=auth_time, amr=amr,
        )

    def _revoke_grant(self, reason):
        """Drop every token of the sign-in ``self`` (one token) belongs to."""
        self.ensure_one()
        client, user = self.client_id, self.user_id
        tokens = self.search([("grant_id", "=", self.grant_id)]) if self.grant_id else self
        count = len(tokens)
        tokens.unlink()
        self.env["auth_oidc.event"].sudo()._log(
            "token_revoked", f"{reason}; revoked {count} token(s)", client=client, user=user
        )
        return count

    @api.model
    def revoke_for_users(self, users, reason):
        """Drop every token and unused authorization code of ``users`` and
        record why. Returns the number of tokens removed."""
        tokens = self.sudo().search([("user_id", "in", users.ids)])
        codes = self.env["auth_oidc.authorization_code"].sudo().search(
            [("user_id", "in", users.ids), ("used", "=", False)]
        )
        events = self.env["auth_oidc.event"].sudo()
        for user in users:
            count = len(tokens.filtered(lambda t, user=user: t.user_id == user))
            if count:
                events._log("token_revoked", f"Revoked {count} token(s): {reason}", user=user)
        total = len(tokens)
        tokens.unlink()
        codes.unlink()
        return total

    @api.model
    def revoke_for_session(self, user, signed_in_at):
        """Drop the tokens and unused authorization codes issued from the
        browser session of ``user`` that signed in at ``signed_in_at``.
        Returns the number of tokens removed.

        Codes and tokens carry the sign-in time of their session
        (``auth_time``), refreshed tokens included; nothing else ties them to
        it. Without a sign-in time nothing is removed. Clients set to stay
        connected (``keep_tokens_on_logout``) are left out.
        """
        if not user or not signed_in_at:
            return 0
        domain = [
            ("user_id", "=", user.id), ("auth_time", "=", signed_in_at),
            ("client_id.keep_tokens_on_logout", "=", False),
        ]
        tokens = self.sudo().search(domain)
        self.env["auth_oidc.authorization_code"].sudo().search(domain + [("used", "=", False)]).unlink()
        count = len(tokens)
        tokens.unlink()
        return count

    @api.model
    def revoke_for_auth_code(self, auth_code):
        """Revoke all tokens issued from a replayed authorization code."""
        tokens = self.search([("auth_code_id", "=", auth_code.id)])
        count = len(tokens)
        tokens.unlink()
        return count

    @api.model
    def validate_access_token(self, token_value):
        """Return a valid access token record or False."""
        if not token_value:
            return False
        hashed = self._hash_token(token_value)
        token = self.search(
            [
                ("token", "=", hashed),
                ("token_type", "=", "access"),
            ],
            limit=1,
        )
        if not token:
            return False
        if token.expires_at and fields.Datetime.to_datetime(
            token.expires_at
        ) < datetime.utcnow():
            return False
        if not token.user_id or not token.client_id or not token.client_id.active:
            return False
        if not token.client_id._user_allowed(token.user_id):
            return False
        return token

    @api.model
    def rotate_refresh_token(self, refresh_token_value, client):
        """Exchange a refresh token for a new access and refresh token.

        The exchanged token is kept, marked as rotated, until it expires: if
        it is presented again, it has leaked, and every token of that sign-in
        is revoked (RFC 9700 §4.14.2).
        """
        if not refresh_token_value or not client:
            return False, False
        hashed = self._hash_token(refresh_token_value)
        refresh_token = self.search(
            [
                ("token", "=", hashed),
                ("token_type", "=", "refresh"),
            ],
            limit=1,
        )
        if not refresh_token:
            return False, False
        if refresh_token.client_id != client:
            return False, False
        if refresh_token.rotated_at:
            if datetime.utcnow() - refresh_token.rotated_at > REFRESH_REUSE_GRACE:
                refresh_token._revoke_grant("Refresh token reuse detected")
            return False, False
        if refresh_token.expires_at and fields.Datetime.to_datetime(
            refresh_token.expires_at
        ) < datetime.utcnow():
            return False, False
        if not refresh_token.client_id.active or not client.active:
            return False, False
        if not client._user_allowed(refresh_token.user_id):
            # The user was deactivated or lost access to this application.
            refresh_token.unlink()
            return False, False

        # Rotation must not keep a sign-in alive forever. Tokens from before
        # this limit existed count from their own creation.
        started = refresh_token.grant_started_at or refresh_token.create_date
        if started + self._refresh_max_age() <= datetime.utcnow():
            refresh_token.unlink()
            return False, False

        scopes = refresh_token.scope_ids
        client = refresh_token.client_id
        user = refresh_token.user_id
        # Tokens from before grant_id existed start a new family here.
        grant_id = refresh_token.grant_id or secrets.token_hex(16)
        # A refresh is not a new sign-in: the authentication facts carry over.
        grant = {
            "grant_started_at": started,
            "grant_id": grant_id,
            "auth_time": refresh_token.auth_time,
            "amr": refresh_token.amr,
        }
        new_access = self.create_access_token(client, user, scopes, **grant)
        new_refresh = self.create_refresh_token(client, user, scopes, **grant)
        refresh_token.write({"rotated_at": fields.Datetime.now(), "grant_id": grant_id})
        return new_access, new_refresh

    @api.model
    def cron_cleanup_expired(self):
        """Remove expired tokens to limit table growth."""
        now = fields.Datetime.to_string(datetime.utcnow())
        expired = self.search([("expires_at", "<", now)], limit=500)
        expired.unlink()
