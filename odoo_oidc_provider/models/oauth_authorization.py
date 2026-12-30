import json
import logging
import re
from datetime import datetime, timedelta
import hmac
import secrets
import hashlib
import base64

from odoo import api, fields, models, _
from odoo.exceptions import UserError
from odoo.http import request

# How long audit events are kept, in days. 0 keeps them for good.
EVENT_RETENTION_DAYS_PARAM = "odoo_oidc.event_retention_days"
EVENT_RETENTION_DAYS_DEFAULT = 180

# ID tokens and JWT access tokens are valid for at most an hour, and an expired
# key is no longer published: a key that expires sooner than this (with five
# minutes for clocks that differ) signs only when there is no other.
SIGNING_KEY_MARGIN = timedelta(minutes=65)

_logger = logging.getLogger(__name__)


def _b64url_encode(raw_bytes):
    return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode()


def _b64url_int(value):
    length = (value.bit_length() + 7) // 8
    return _b64url_encode(value.to_bytes(length, byteorder="big"))


class OAuthKey(models.Model):
    _name = "auth_oidc.key"
    _description = "OIDC Signing/Verification Key"

    name = fields.Char(required=True)
    kid = fields.Char(required=True, index=True, help="Key identifier published in JWKS")
    alg = fields.Selection(
        [("RS256", "RS256")],
        required=True,
        default="RS256",
    )
    kty = fields.Selection(
        [("RSA", "RSA")],
        required=True,
        default="RSA",
    )
    use = fields.Selection(
        [("sig", "Signature")],
        required=True,
        default="sig",
    )
    public_jwk = fields.Text(
        help="JSON representation of the public JWK that will be exposed at the JWKS endpoint.",
    )
    private_key_pem = fields.Text(
        groups="base.group_system",
        help="Private key in PEM format (required for signing). Restrict access.",
    )
    active = fields.Boolean(default=True)
    expires_at = fields.Datetime()

    _sql_constraints = [
        ("auth_oidc_kid_unique", "unique(kid)", "Key ID must be unique."),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get("kid"):
                vals["kid"] = secrets.token_hex(8)
        records = super().create(vals_list)
        records._sync_public_jwk()
        return records

    def write(self, vals):
        res = super().write(vals)
        if {"public_jwk", "private_key_pem", "alg", "kty"} & set(vals):
            self._sync_public_jwk()
        return res

    @api.model
    def get_active_signing_key(self):
        """The key to sign with now, or an empty recordset.

        The key that expires first, as long as it outlives the tokens it signs.
        Near its expiry the next key takes over. If there is none, the key that
        lasts longest goes on signing until it expires: tokens that cannot be
        verified for their last minutes are better than no sign-in at all.
        """
        domain = [("use", "=", "sig"), ("active", "=", True)]
        candidates = self.search(domain, order="expires_at asc, id desc")
        now = datetime.utcnow()
        closing = self.browse()
        for key in candidates:
            if not key.expires_at:
                return key
            expires_at = fields.Datetime.to_datetime(key.expires_at)
            if expires_at > now + SIGNING_KEY_MARGIN:
                return key
            if expires_at > now:
                closing = key
        if closing:
            _logger.warning(
                "OIDC: signing key %s expires at %s UTC and there is no other key; tokens it signs now"
                " cannot be verified after that. Add a new key.", closing.kid, closing.expires_at,
            )
            return closing
        # Every key has expired. The JWKS endpoint no longer publishes them,
        # so nobody could verify a token signed with one: refuse instead.
        if candidates:
            _logger.error("OIDC: every signing key has expired; no ID token or JWT access token can be issued")
        return self.browse()

    def _sync_public_jwk(self):
        """Fill in public_jwk from the stored RSA private key.

        Only asymmetric keys: for a symmetric algorithm the "public" JWK would
        be the secret itself, published by the JWKS endpoint.
        """
        for key in self:
            if key.public_jwk or not key.private_key_pem:
                continue
            if key.kty == "RSA":
                try:
                    from cryptography.hazmat.primitives import serialization
                    from cryptography.hazmat.backends import default_backend
                except Exception:
                    _logger.warning("cryptography package unavailable; cannot derive public JWK for key %s", key.kid)
                    continue
                try:
                    private_key = serialization.load_pem_private_key(
                        key.private_key_pem.encode(), password=None, backend=default_backend()
                    )
                    numbers = private_key.public_key().public_numbers()
                    jwk_value = json.dumps(
                        {
                            "kty": "RSA",
                            "alg": key.alg,
                            "use": key.use,
                            "kid": key.kid,
                            "n": _b64url_int(numbers.n),
                            "e": _b64url_int(numbers.e),
                        }
                    )
                    key.public_jwk = jwk_value
                except Exception:
                    _logger.warning("Could not derive public JWK for key %s", key.kid, exc_info=True)
                    continue

    def action_generate_rsa_key(self):
        """Generate an RSA key pair and fill public JWK."""
        self.ensure_one()
        try:
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.primitives import serialization
        except Exception as exc:
            raise UserError(
                _("cryptography package is required for RSA generation: %s") % exc
            ) from exc
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode()
        numbers = private_key.public_key().public_numbers()
        jwk_value = json.dumps(
            {
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": self.kid or secrets.token_hex(8),
                "n": _b64url_int(numbers.n),
                "e": _b64url_int(numbers.e),
            }
        )
        vals = {
            "alg": "RS256",
            "kty": "RSA",
            "use": "sig",
            "private_key_pem": pem,
            "public_jwk": jwk_value,
        }
        if not self.kid:
            vals["kid"] = secrets.token_hex(8)
        self.write(vals)
        return True


# RFC 7636 §4.1: code_verifier is 43-128 characters from the unreserved set.
PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


class OAuthAuthorizationCode(models.Model):
    _name = "auth_oidc.authorization_code"
    _description = "OIDC Authorization Code"

    code = fields.Char(required=True, index=True, help="SHA-256 hash of the code.")
    code_value = fields.Char(
        string="Raw Code",
        compute="_compute_code_value",
        store=False,
        help="Raw authorization code, only available in-memory after creation.",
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
    redirect_uri = fields.Char(required=True)
    redirect_uri_explicit = fields.Boolean(
        default=True,
        help="Whether the client sent redirect_uri in the authorization request. "
        "If so, RFC 6749 §4.1.3 requires the identical value at the token endpoint.",
    )
    scope = fields.Char(help="Space-delimited scopes.")
    nonce = fields.Char(help="Opaque client-provided nonce for ID Token.")
    code_challenge = fields.Char()
    code_challenge_method = fields.Selection(
        [("plain", "plain"), ("S256", "S256")],
        default="plain",
    )
    expires_at = fields.Datetime(required=True)
    used = fields.Boolean(default=False)
    auth_time = fields.Datetime(help="When the user's browser session signed in.")
    amr = fields.Char(help="Space-delimited authentication method references (RFC 8176).")

    _sql_constraints = [
        ("auth_oidc_code_unique", "unique(code)", "Authorization code must be unique."),
    ]

    def _compute_code_value(self):
        """Expose the raw code via context after creation without persisting it."""
        code_map = self.env.context.get("code_value_map") or {}
        for rec in self:
            rec.code_value = code_map.get(rec.id)

    @staticmethod
    def _hash_code(code_value):
        return hashlib.sha256(code_value.encode()).hexdigest()

    @api.model
    def create_code(
        self,
        client,
        user,
        redirect_uri,
        scope,
        nonce=None,
        code_challenge=None,
        code_challenge_method="plain",
        lifetime_sec=600,
        redirect_uri_explicit=True,
        auth_time=None,
        amr=None,
    ):
        code_value = secrets.token_urlsafe(32)
        expires_at = fields.Datetime.to_string(
            datetime.utcnow() + timedelta(seconds=lifetime_sec)
        )
        record = self.create(
            {
                "code": self._hash_code(code_value),
                "client_id": client.id,
                "user_id": user.id,
                "redirect_uri": redirect_uri,
                "redirect_uri_explicit": redirect_uri_explicit,
                "scope": scope,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method or "plain",
                "expires_at": expires_at,
                "auth_time": auth_time,
                "amr": " ".join(amr or []) or False,
            }
        )
        return record.with_context(code_value_map={record.id: code_value})

    @api.model
    def find_by_code(self, code_value):
        if not code_value:
            return self.browse()
        return self.search([("code", "=", self._hash_code(code_value))], limit=1)

    def consume(self, code_verifier=None):
        self.ensure_one()
        if self.used:
            return False
        if self.expires_at and fields.Datetime.to_datetime(self.expires_at) < datetime.utcnow():
            return False
        # /oauth/authorize issues no code without a code_challenge, so a code
        # lacking one is never redeemed, whatever created it.
        if not self.code_challenge:
            return False
        if not code_verifier or not PKCE_VERIFIER_RE.match(code_verifier):
            return False
        if self.code_challenge_method == "S256":
            hashed = hashlib.sha256(code_verifier.encode()).digest()
            verifier_challenge = _b64url_encode(hashed)
        else:
            verifier_challenge = code_verifier
        if not hmac.compare_digest(verifier_challenge, self.code_challenge):
            return False
        self.used = True
        return True

    @api.model
    def cron_cleanup_expired(self):
        """Remove expired or used authorization codes."""
        now = fields.Datetime.to_string(datetime.utcnow())
        expired = self.search(
            ["|", ("used", "=", True), ("expires_at", "<", now)], limit=500
        )
        expired.unlink()


class OAuthConsent(models.Model):
    _name = "auth_oidc.consent"
    _description = "OIDC User Consent"

    user_id = fields.Many2one("res.users", required=True, ondelete="cascade")
    client_id = fields.Many2one("auth_oidc.client", required=True, ondelete="cascade")
    scope_ids = fields.Many2many(
        "auth_oidc.scope",
        "auth_oidc_consent_scope_rel",
        "consent_id",
        "scope_id",
    )
    granted = fields.Boolean(default=True)
    granted_at = fields.Datetime(default=lambda self: fields.Datetime.now())

    _sql_constraints = [
        (
            "auth_oidc_consent_unique",
            "unique(user_id, client_id)",
            "A consent per user/client already exists.",
        ),
    ]

    def covers_scopes(self, requested_scopes):
        self.ensure_one()
        if not self.granted:
            return False
        consented = set(self.scope_ids.mapped("name"))
        return set(requested_scopes).issubset(consented)


class OAuthEvent(models.Model):
    _name = "auth_oidc.event"
    _description = "OIDC Event Log"
    _order = "create_date desc"

    event_type = fields.Char(required=True)
    description = fields.Text()
    client_id = fields.Many2one("auth_oidc.client", ondelete="set null")
    user_id = fields.Many2one("res.users", ondelete="set null")
    ip_address = fields.Char()
    user_agent = fields.Char()

    @api.model
    def _log(self, event_type, description, client=None, user=None):
        """Record an event, with the address and user agent of the current
        HTTP request when there is one."""
        http_request = request.httprequest if request else None
        return self.sudo().create(
            {
                "event_type": event_type,
                "description": description,
                "client_id": client.id if client else False,
                "user_id": user.id if user else False,
                "ip_address": http_request.remote_addr if http_request else False,
                "user_agent": http_request.headers.get("User-Agent") if http_request else False,
            }
        )

    @api.model
    def _retention_days(self):
        raw = self.env["ir.config_parameter"].sudo().get_param(EVENT_RETENTION_DAYS_PARAM)
        if raw is False or raw is None:  # never configured; int(False) would mean "keep for good"
            return EVENT_RETENTION_DAYS_DEFAULT
        try:
            days = int(raw)
        except (TypeError, ValueError):
            return EVENT_RETENTION_DAYS_DEFAULT
        return days if days >= 0 else EVENT_RETENTION_DAYS_DEFAULT

    @api.autovacuum
    def _gc_events(self):
        """Delete events older than the retention period. Every userinfo call
        writes one, so the table would otherwise grow without bound."""
        days = self._retention_days()
        if not days:
            return
        cutoff = fields.Datetime.now() - timedelta(days=days)
        self.env.cr.execute("DELETE FROM auth_oidc_event WHERE create_date < %s", [cutoff])
        removed = self.env.cr.rowcount
        self.invalidate_model()
        _logger.info("Removed %s OIDC events older than %s days", removed, days)
