import base64
import hashlib
import json
import logging
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from markupsafe import Markup

from odoo import http, fields
from odoo.exceptions import ConcurrencyError
from odoo.http import request
from odoo.service.model import PG_CONCURRENCY_EXCEPTIONS_TO_RETRY

from ..models.res_users import SESSION_AUTH_AMR, SESSION_AUTH_TIME
from ..models.settings import issuer_problem

_logger = logging.getLogger(__name__)

RATE_LIMIT_DEFAULTS = {
    "authorize": (30, 60),
    "token": (60, 60),
    "userinfo": (120, 60),
    "introspect": (60, 60),
    "revoke": (60, 60),
    "end_session": (30, 60),
}

# Added to the authorize URL when the user is sent to the login form because
# the request demanded a fresh sign-in (prompt=login, max_age): the time it was
# demanded. A sign-in after that moment satisfies the demand, for as long as
# REAUTH_WINDOW gives the user to complete it.
REAUTH_PARAM = "oidc_reauth"
REAUTH_WINDOW = 600

# Errors Odoo answers by rolling back and running the request again. The
# endpoints' catch-all handlers must let them through: caught, they ended as
# HTTP 500 whenever two requests changed the same row at the same time.
RETRIED_BY_ODOO = PG_CONCURRENCY_EXCEPTIONS_TO_RETRY + (ConcurrencyError,)


def _json_response(payload, status=200, headers=None, no_store=True):
    base_headers = {"Content-Type": "application/json"}
    if no_store:
        # RFC 6749 §5.1: responses that carry tokens or other sensitive
        # information must not be kept by any cache. The public discovery
        # documents are the only ones that opt out.
        base_headers["Cache-Control"] = "no-store"
        base_headers["Pragma"] = "no-cache"
    if headers:
        base_headers.update(headers)
    return http.Response(json.dumps(payload), status=status, headers=base_headers)


def _issuer_url():
    """Canonical issuer URL (OIDC Discovery 1.0 §3, Core 1.0 §2).

    Precedence:
      1. ``odoo_oidc.issuer`` — dedicated, stable parameter (recommended).
      2. ``web.base.url`` — legacy fallback. Odoo rewrites this parameter whenever an
         admin logs in through a different URL (unless ``web.base.url.freeze`` is set),
         so it can silently flip to http:// and break every relying party.
      3. The request's host URL — last resort for unconfigured dev instances.

    The result is never influenced by the Host header once a parameter is set.
    """
    icp = request.env["ir.config_parameter"].sudo()
    base = icp.get_param("odoo_oidc.issuer") or icp.get_param("web.base.url")
    if base:
        return base.strip().rstrip("/")
    return request.httprequest.host_url.rstrip("/")


def _issuer_error():
    """Return an error description if the configured issuer would yield a
    spec-violating discovery document or ID token, else None. Logged at error
    level so operators see the misconfiguration, not just the relying parties."""
    issuer = _issuer_url()
    problem = issuer_problem(issuer, require_https=_bool_param("odoo_oidc.require_https", True))
    if problem:
        _logger.error("OIDC issuer misconfigured (%r): %s", issuer, problem)
        return f"Issuer misconfigured: {problem}"
    return None


def _id_token_problem(token_model):
    """Why no ID token can be signed right now, or None. Logged for the
    operator; the caller answers ``server_error`` without the reason."""
    problem = _issuer_error() or token_model._jwt_access_token_problem()
    if problem:
        _logger.error("Cannot issue ID tokens: %s", problem)
    return problem


def _foreign_resource(client):
    """Whether the request asks for tokens for another API than the client's.

    RFC 8707: ``resource`` names the API the tokens are for and may be repeated.
    Tokens of a client are for its Access Token Audience and nothing else; a
    client without one has nothing to compare with, and the parameter is ignored.
    """
    audience = client._resource_audience()
    asked = request.httprequest.values.getlist("resource")
    return bool(audience) and any(item.strip().rstrip("/") != audience for item in asked)


def _utc_epoch(naive_utc_dt):
    """Epoch seconds for a naive datetime that is known to be UTC (Odoo's
    storage convention). A bare .timestamp() would interpret it as local time."""
    return int(naive_utc_dt.replace(tzinfo=timezone.utc).timestamp())


def _expires_in(token):
    """Remaining lifetime of a token record in seconds."""
    delta = fields.Datetime.to_datetime(token.expires_at) - datetime.utcnow()
    return max(0, int(delta.total_seconds()))


def _user_type(user):
    """Return a simple user type label."""
    # Public user check: Odoo flags the website anonymous user via _is_public().
    if getattr(user, "_is_public", lambda: False)():
        return "public"
    # Portal users are marked by the built-in 'share' boolean.
    if getattr(user, "share", False):
        return "portal"
    # Everything else is an internal user.
    return "internal"


def _origin_host(origin):
    try:
        parsed = urlparse(origin)
    except Exception:
        return None, None
    if not parsed.scheme or not parsed.netloc:
        return None, None
    return parsed.scheme, parsed.netloc.lower()


def _normalize_netloc(scheme, netloc):
    """Strip default ports (80 for http, 443 for https) so that
    'https://host:443' and 'https://host' compare equal."""
    _STANDARD = {"http": "80", "https": "443"}
    if netloc.startswith("["):
        return netloc  # IPv6 — leave as-is
    if ":" in netloc:
        host, port = netloc.rsplit(":", 1)
        if _STANDARD.get(scheme) == port:
            return host
    return netloc


def _origin_allowed_for_client(origin, client):
    """Exact origin match (scheme + host + port, default ports normalized)
    against the origins of the client's registered redirect URIs.
    No subdomain wildcards: a registered https://app.example.com/callback
    allows exactly the origin https://app.example.com and nothing else."""
    scheme, origin_netloc = _origin_host(origin)
    if not scheme or not origin_netloc:
        return False
    origin_norm = _normalize_netloc(scheme, origin_netloc)
    for uri in client._parsed_redirect_uris():
        parsed = urlparse(uri)
        if not parsed.scheme or not parsed.netloc:
            continue
        redirect_norm = _normalize_netloc(parsed.scheme, parsed.netloc.lower())
        if scheme == parsed.scheme and origin_norm == redirect_norm:
            return True
    return False


def _cors_headers(origin, client=None):
    if not origin:
        return {}
    if client and _origin_allowed_for_client(origin, client):
        allowed = True
    else:
        # Preflight arrives before client authentication; match the origin
        # against any active client's registered redirect URI origins.
        allowed = False
        for c in request.env["auth_oidc.client"].sudo().search([("active", "=", True)]):
            if _origin_allowed_for_client(origin, c):
                allowed = True
                break
    if not allowed:
        return {}
    # No Access-Control-Allow-Credentials: these endpoints authenticate via
    # Authorization header / body parameters, never via cookies.
    return {
        "Access-Control-Allow-Origin": origin,
        "Vary": "Origin",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Authorization, Content-Type",
    }


def _claimed_client(params):
    """The client a request names, for rate-limit bucketing only: nothing here
    proves that the request comes from that client. Unknown client IDs yield
    None, so a caller cannot create buckets at will."""
    client_id = params.get("client_id")
    auth_header = request.httprequest.headers.get("Authorization", "")
    if auth_header.lower().startswith("basic "):
        try:
            client_id = base64.b64decode(auth_header.split(" ", 1)[1]).decode().split(":", 1)[0]
        except Exception:  # noqa: BLE001 - malformed header: no client
            return None
    if not client_id:
        return None
    return request.env["auth_oidc.client"].sudo().get_by_client_id(client_id) or None


def _rate_limit(bucket, client=None):
    defaults = RATE_LIMIT_DEFAULTS.get(bucket, (30, 60))
    config = request.env["ir.config_parameter"].sudo()
    try:
        limit = int(config.get_param(f"odoo_oidc.rate_limit.{bucket}.limit", defaults[0]))
    except Exception:
        limit = defaults[0]
    try:
        window = int(config.get_param(f"odoo_oidc.rate_limit.{bucket}.window", defaults[1]))
    except Exception:
        window = defaults[1]
    http_request = getattr(request, "httprequest", None)
    ip_addr = getattr(http_request, "remote_addr", "unknown")
    key_parts = [bucket, ip_addr]
    if client and getattr(client, "client_id", None):
        key_parts.append(client.client_id)
    key = ":".join(key_parts)
    allowed, retry_after = request.env["auth_oidc.rate_limit"].sudo().register_hit(
        key, limit, window
    )
    if not allowed:
        headers = {}
        if retry_after:
            headers["Retry-After"] = str(retry_after)
        return _json_response(
            {"error": "rate_limited", "error_description": "Too many requests"},
            status=429,
            headers=headers,
        )
    return None


def _log_event(event_type, description, client=None, user=None):
    http_request = getattr(request, "httprequest", None)
    ip_addr = getattr(http_request, "remote_addr", None)
    user_agent = None
    if http_request and hasattr(http_request, "headers"):
        user_agent = http_request.headers.get("User-Agent")
    request.env["auth_oidc.event"].sudo().create(
        {
            "event_type": event_type,
            "description": description,
            "client_id": getattr(client, "id", False),
            "user_id": getattr(user, "id", False),
            "ip_address": ip_addr,
            "user_agent": user_agent,
        }
    )


def _require_https():
    if not _bool_param("odoo_oidc.require_https", True):
        return None
    if request.httprequest.scheme != "https":
        return _json_response(
            {"error": "invalid_request", "error_description": "HTTPS required"},
            status=400,
        )
    return None


def _trusted_css(value):
    """Wrap admin-defined consent-page CSS so QWeb emits it unescaped.

    The browser does not decode entities inside <style>, so escaped CSS
    (">" combinators, quotes) would be broken. Up to Odoo 18 the template used
    t-raw for this; that directive is deprecated in 19.0 and gone in 20.0, and
    t-out escapes plain strings. Both sources (odoo_oidc.consent_css,
    client.consent_css) are writable by base.group_system only, hence trusted.
    """
    return Markup(value or "")  # noqa: S704  # nosec B704


def _bool_param(name, default=False):
    """Retrieve a boolean system parameter from ir.config_parameter."""
    val = request.env["ir.config_parameter"].sudo().get_param(name)
    if val is False or val is None:
        return default
    return str(val).lower() in ("1", "true", "yes")


def _cors_public_headers():
    """Wildcard CORS headers for public discovery documents (any origin)."""
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Accept, Content-Type",
    }


def _verify_id_token_hint(hint):
    """Verify an id_token_hint against our own signing keys and issuer.
    Expired tokens are accepted (per OIDC RP-Initiated Logout) but the
    signature must be ours. Returns the claims dict or None."""
    try:
        import jwt
        from cryptography.hazmat.primitives import serialization
    except Exception:  # noqa: BLE001 - optional dependency missing
        return None
    try:
        header = jwt.get_unverified_header(hint)
    except Exception:  # noqa: BLE001 - not a JWT
        return None
    key_model = request.env["auth_oidc.key"].sudo()
    domain = [("use", "=", "sig")]
    if header.get("kid"):
        domain.append(("kid", "=", header["kid"]))
    for key in key_model.search(domain):
        if not key.private_key_pem:
            continue
        try:
            private_key = serialization.load_pem_private_key(
                key.private_key_pem.encode(), password=None
            )
            return jwt.decode(
                hint,
                key=private_key.public_key(),
                algorithms=["RS256"],
                issuer=_issuer_url(),
                options={"verify_exp": False, "verify_aud": False},
            )
        except Exception:  # noqa: BLE001 - try remaining keys
            _logger.debug("id_token_hint did not verify against key %s", key.kid)
            continue
    return None


def _session_signed_in_at(session_auth_time):
    """The session's sign-in time in the form codes and tokens store it."""
    if not session_auth_time:
        return None
    return datetime.fromtimestamp(session_auth_time, timezone.utc).replace(tzinfo=None)


def _reauthenticated(session_auth_time, marker):
    """Whether the session signed in after this very request demanded it."""
    try:
        demanded_at = int(marker)
    except (TypeError, ValueError):
        return False
    return (
        session_auth_time is not None
        and session_auth_time >= demanded_at
        and 0 <= int(time.time()) - demanded_at <= REAUTH_WINDOW
    )


def _login_required(prompts, max_age, session_auth_time, marker):
    """Whether an authorization request demands a new sign-in (OIDC Core
    §3.1.2.1: prompt=login, max_age). A session whose sign-in time is unknown
    never satisfies max_age."""
    if _reauthenticated(session_auth_time, marker):
        return False
    if "login" in prompts:
        return True
    if max_age is not None:
        # ">=": max_age=0 asks for a new sign-in every time.
        return session_auth_time is None or int(time.time()) - session_auth_time >= max_age
    return False


def _force_login(params):
    """End the session and continue the same authorization request after a
    new sign-in. Only on the user's confirmation (see ``authorize``)."""
    query = {k: v for k, v in params.items() if k not in ("decision", "csrf_token", REAUTH_PARAM)}
    query[REAUTH_PARAM] = str(int(time.time()))
    request.session.logout(keep_db=True)
    target = "/oauth/authorize?" + urlencode(query)
    return request.redirect("/web/login?" + urlencode({"redirect": target}), local=True)


def _render_page(template, values):
    """Render one of the pages that act on a click (consent, sign in again,
    sign out). They must never be shown inside a frame: a page that embeds
    them invisibly could make the user click a button without seeing it."""
    response = request.render(template, values)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    return response


def _redirect_error(redirect_uri, error, description=None, state=None):
    """Redirect to redirect_uri with an OAuth2 error response."""
    parsed = urlparse(redirect_uri)
    query = dict(parse_qsl(parsed.query))
    query["error"] = error
    if description:
        query["error_description"] = description
    if state:
        query["state"] = state
    redirect_url = urlunparse((
        parsed.scheme, parsed.netloc, parsed.path,
        parsed.params, urlencode(query), parsed.fragment,
    ))
    return request.redirect(redirect_url, local=False)


class OidcController(http.Controller):
    # The same document under both names: OAuth clients that do not speak OpenID
    # Connect, MCP clients among them, look under the one of RFC 8414 first.
    @http.route(
        ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"],
        auth="public",
        type="http",
        csrf=False,
        methods=["GET", "OPTIONS"],
    )
    def openid_configuration(self, **kwargs):
        # Handle CORS preflight — discovery documents must be reachable from
        # any origin so browser-based OIDC clients can auto-discover endpoints.
        if request.httprequest.method == "OPTIONS":
            return http.Response(status=204, headers=_cors_public_headers())
        https_guard = _require_https()
        if https_guard:
            return https_guard
        # Refuse to publish a document that advertises non-TLS endpoints or an issuer
        # that violates Discovery §3 — clients would either reject it or, worse, post
        # authorization codes to a plaintext token endpoint.
        issuer_error = _issuer_error()
        if issuer_error:
            return _json_response(
                {"error": "server_error", "error_description": issuer_error},
                status=500,
                headers=_cors_public_headers(),
            )
        base_url = _issuer_url()
        scope_model = request.env["auth_oidc.scope"].sudo()
        scopes = scope_model.search([("active", "=", True)]).mapped("name")
        # Reflect actual PKCE methods: if S256-only is enforced, drop plain.
        pkce_methods = ["S256"]
        if not _bool_param("odoo_oidc.pkce_require_s256", True):
            pkce_methods.append("plain")
        config = {
            # RFC 8414 / OIDC Discovery required fields
            "issuer": base_url,
            "authorization_endpoint": f"{base_url}/oauth/authorize",
            "token_endpoint": f"{base_url}/oauth/token",
            "jwks_uri": f"{base_url}/.well-known/jwks.json",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            # Recommended / commonly expected fields
            "userinfo_endpoint": f"{base_url}/oauth/userinfo",
            "end_session_endpoint": f"{base_url}/oauth/end_session",
            "revocation_endpoint": f"{base_url}/oauth/revoke",
            "introspection_endpoint": f"{base_url}/oauth/introspect",
            "scopes_supported": scopes,
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
                "none",
            ],
            "code_challenge_methods_supported": pkce_methods,
            "acr_values_supported": ["1", "2"],
            "claims_supported": [
                "sub", "iss", "aud", "iat", "exp", "auth_time", "acr", "amr", "azp",
                "nonce", "at_hash", "user_type",
                # profile
                "name", "preferred_username",
                # email
                "email", "email_verified",
                # address
                "street", "street2", "city", "zip", "state", "country",
                # phone
                "phone",
                # preferences
                "lang", "tz",
                # org
                "company_id", "company_name", "company_vat",
                "company_registry", "company_country", "company_city",
                "company_zip", "company_street", "company_street2",
                "company_phone", "partner_id", "partner_ref",
                # groups
                "groups",
            ],
        }
        return _json_response(config, headers=_cors_public_headers(), no_store=False)

    @http.route(
        "/.well-known/jwks.json",
        auth="public",
        type="http",
        csrf=False,
        methods=["GET", "OPTIONS"],
    )
    def jwks(self, **kwargs):
        # Handle CORS preflight — JWKS must be reachable from any origin so
        # clients can validate ID Token signatures in the browser.
        if request.httprequest.method == "OPTIONS":
            return http.Response(status=204, headers=_cors_public_headers())
        https_guard = _require_https()
        if https_guard:
            return https_guard
        key_model = request.env["auth_oidc.key"].sudo()
        keys = []
        now = datetime.utcnow()
        for key in key_model.search([("use", "=", "sig"), ("active", "=", True)]):
            if key.expires_at and fields.Datetime.to_datetime(key.expires_at) <= now:
                continue
            if not key.public_jwk:
                continue
            try:
                jwk = json.loads(key.public_jwk)
            except Exception:  # noqa: BLE001 - invalid JWK payload
                _logger.warning("Skipping key %s: public_jwk is not valid JSON", key.kid)
                continue
            jwk["kid"] = key.kid
            jwk.setdefault("use", key.use)
            jwk.setdefault("alg", key.alg)
            keys.append(jwk)
        return _json_response({"keys": keys}, headers=_cors_public_headers(), no_store=False)

    def _render_consent(self, client, scopes, params):
        global_css = request.env["ir.config_parameter"].sudo().get_param("odoo_oidc.consent_css")
        return _render_page(
            "odoo_oidc_provider.consent_page",
            {
                "client": client,
                "scopes": scopes,
                "params": params,
                "global_css": _trusted_css(global_css),
                "client_css": _trusted_css(client.consent_css),
            },
        )

    def _required_scopes(self, client, scope_string):
        scopes_requested = (scope_string or "").split()
        if not scopes_requested:
            return []
        allowed = set(client.allowed_scopes.mapped("name"))
        if allowed:
            scopes_requested = [s for s in scopes_requested if s in allowed]
        elif not _bool_param("odoo_oidc.allow_all_scopes_when_unset", False):
            scopes_requested = []
        return scopes_requested

    @http.route(
        "/oauth/authorize",
        auth="user",
        type="http",
        methods=["GET", "POST"],
    )
    def authorize(self, **params):
        https_guard = _require_https()
        if https_guard:
            return https_guard
        rl_guard = _rate_limit("authorize", _claimed_client(params))
        if rl_guard:
            return rl_guard

        response_type = params.get("response_type")
        client_id = params.get("client_id")
        redirect_uri = params.get("redirect_uri")
        scope = params.get("scope", "")
        state = params.get("state")
        nonce = params.get("nonce")
        code_challenge = params.get("code_challenge")
        code_challenge_method = params.get("code_challenge_method", "S256")
        prompt = params.get("prompt")

        if response_type != "code" or not client_id:
            return _json_response({"error": "unsupported_response_type"}, status=400)

        client = request.env["auth_oidc.client"].sudo().get_by_client_id(client_id)
        if not client:
            return _json_response({"error": "unauthorized_client"}, status=401)

        redirect_target = redirect_uri or (client._parsed_redirect_uris() or [None])[0]
        if not redirect_target or not client.validate_redirect_uri(redirect_target):
            return _json_response({"error": "invalid_request"}, status=400)

        # From this point redirect_uri is validated; errors must be returned
        # as redirects per RFC 6749 §4.1.2.1 / OIDC Core §3.1.2.6.
        if not client._user_allowed(request.env.user):
            _log_event("access_denied", "User may not sign in to this client", client=client, user=request.env.user)
            return _redirect_error(redirect_target, "access_denied",
                                   "This account may not sign in to this application", state)

        scopes_asked = (scope or "").split()
        requested_scopes = self._required_scopes(client, scope)
        scope_str = " ".join(requested_scopes)

        # RFC 6749 §4.1.2.1: reject rather than silently grant nothing, and
        # never drop openid silently — the client expects an OIDC response.
        if scopes_asked and not requested_scopes:
            return _redirect_error(redirect_target, "invalid_scope",
                                   "None of the requested scopes are allowed for this client", state)
        if "openid" in scopes_asked and "openid" not in requested_scopes:
            return _redirect_error(redirect_target, "invalid_scope",
                                   "openid scope is not allowed for this client", state)

        # PKCE for every client, confidential ones included: the code is then
        # bound to the browser that asked for it (RFC 9700 §2.1.1).
        if not code_challenge:
            return _redirect_error(redirect_target, "invalid_request",
                                   "PKCE code_challenge required", state)

        if code_challenge_method not in {"S256", "plain"}:
            return _redirect_error(redirect_target, "invalid_request",
                                   "Unsupported code_challenge_method", state)

        # Enforce server-side PKCE S256 requirement (configurable).
        if code_challenge and code_challenge_method == "plain":
            if _bool_param("odoo_oidc.pkce_require_s256", True):
                return _redirect_error(redirect_target, "invalid_request",
                                       "code_challenge_method=plain not allowed; use S256", state)

        if _foreign_resource(client):
            return _redirect_error(redirect_target, "invalid_target",
                                   "The requested resource is not the one this client is registered for", state)

        # prompt is a space-delimited list (OIDC Core §3.1.2.1).
        prompts = set((prompt or "").split())
        max_age = None
        if params.get("max_age") not in (None, ""):
            try:
                max_age = int(params["max_age"])
            except ValueError:
                max_age = -1
            if max_age < 0:
                return _redirect_error(redirect_target, "invalid_request",
                                       "max_age must be a non-negative integer", state)

        session_auth_time = request.session.get(SESSION_AUTH_TIME)
        if _login_required(prompts, max_age, session_auth_time, params.get(REAUTH_PARAM)):
            # Ending the session is the user's decision: any web page can send
            # a browser here with prompt=login or max_age=0, and a bare link
            # must not sign the user out. The decision comes back as a POST,
            # which Odoo accepts only with the session's CSRF token.
            decision = params.get("decision") if request.httprequest.method == "POST" else None
            if decision == "sign_in_again":
                return _force_login(params)
            if decision == "cancel":
                return _redirect_error(redirect_target, "access_denied",
                                       "The user did not sign in again", state)
            return _render_page(
                "odoo_oidc_provider.reauth_confirm_page",
                {"client": client, "params": {k: v for k, v in params.items() if k not in ("decision", "csrf_token")}},
            )

        consent_model = request.env["auth_oidc.consent"].sudo()
        consent = consent_model.search(
            [("user_id", "=", request.env.user.id), ("client_id", "=", client.id)],
            limit=1,
        )
        consent_needed = "consent" in prompts or not consent or not consent.covers_scopes(requested_scopes)
        if client.auto_consent and "consent" not in prompts:
            consent_needed = False

        if request.httprequest.method == "GET" and consent_needed:
            scopes = request.env["auth_oidc.scope"].sudo().search(
                [("name", "in", requested_scopes)]
            )
            return self._render_consent(client, scopes, params)

        if request.httprequest.method == "POST" and consent_needed:
            decision = params.get("decision")
            if decision != "approve":
                _log_event("consent_denied", "User denied consent", client=client, user=request.env.user)
                return _redirect_error(redirect_target, "access_denied",
                                       "User denied consent", state)
            scopes = request.env["auth_oidc.scope"].sudo().search(
                [("name", "in", requested_scopes)]
            )
            if consent:
                consent.write({"scope_ids": [(6, 0, scopes.ids)], "granted": True})
            else:
                consent_model.create(
                    {
                        "user_id": request.env.user.id,
                        "client_id": client.id,
                        "scope_ids": [(6, 0, scopes.ids)],
                        "granted": True,
                    }
                )

        code_model = request.env["auth_oidc.authorization_code"].sudo()
        auth_code = code_model.create_code(
            client=client,
            user=request.env.user,
            redirect_uri=redirect_target,
            scope=scope_str,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method or "S256",
            redirect_uri_explicit=bool(redirect_uri),
            auth_time=_session_signed_in_at(session_auth_time),
            # Recorded at sign-in; sessions from before that report no amr.
            amr=request.session.get(SESSION_AUTH_AMR) or None,
        )
        _log_event("authorization_code", "Issued authorization code", client=client, user=request.env.user)

        parsed = urlparse(redirect_target)
        query = dict(parse_qsl(parsed.query))
        query["code"] = auth_code.code_value
        if state:
            query["state"] = state
        redirect_url = urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                urlencode(query),
                parsed.fragment,
            )
        )
        # Allow off-site redirects (required for OIDC clients); default local=True would force current host.
        return request.redirect(redirect_url, local=False)

    def _authenticate_client(self, params):
        auth_header = request.httprequest.headers.get("Authorization", "")
        client_id = params.get("client_id")
        client_secret = params.get("client_secret")

        if auth_header.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth_header.split(" ", 1)[1]).decode()
                client_id, client_secret = decoded.split(":", 1)
            except Exception:  # noqa: BLE001 - minimal placeholder
                return None

        client = request.env["auth_oidc.client"].sudo().get_by_client_id(client_id)
        if not client:
            return None
        if client.is_confidential and not client.verify_secret(client_secret):
            return None
        if not client.is_confidential and client_secret:
            return None
        if client.allow_public_spa and client_secret:
            return None
        return client

    def _build_id_token(self, client, user, scope_names, nonce=None, access_token=None, auth_time=None, amr=None):
        try:
            import jwt  # type: ignore
        except Exception as exc:  # noqa: BLE001
            return None, f"JWT library missing: {exc}"

        key = request.env["auth_oidc.key"].sudo().get_active_signing_key()
        if not key:
            return None, "No active signing key"
        if not key.private_key_pem:
            return None, "Signing key missing secret material"
        issuer_error = _issuer_error()
        if issuer_error:
            return None, issuer_error
        now_epoch = _utc_epoch(datetime.utcnow())
        # auth_time is when the user's session signed in (OIDC Core §2), not
        # when this token was minted. It comes with the authorization code; a
        # session from before that was recorded falls back to the user's
        # latest sign-in anywhere.
        login_date = user.login_date
        claims = {
            "iss": _issuer_url(),
            "sub": str(user.id),
            "aud": [client.client_id],
            "iat": now_epoch,
            "exp": now_epoch + 3600,
            "auth_time": _utc_epoch(login_date) if login_date else now_epoch,
            "azp": client.client_id,
        }
        claims.update(request.env["auth_oidc.token"]._authentication_claims(auth_time, amr))
        partner = user.partner_id
        commercial_partner = partner.commercial_partner_id if partner else False
        if nonce:
            claims["nonce"] = nonce
        if "email" in scope_names:
            claims.update(user._oidc_email_claims())
        if "profile" in scope_names:
            claims["name"] = user.name
        claims["user_type"] = _user_type(user)
        if "org" in scope_names:
            # Only a contact that is a company counts as one. A person without
            # a company is their own commercial partner; reported as a company,
            # a name the person can change would pass for an organisation.
            if commercial_partner and commercial_partner.is_company:
                claims["company_id"] = commercial_partner.id
                claims["company_name"] = commercial_partner.name
                if commercial_partner.vat:
                    claims["company_vat"] = commercial_partner.vat
                if commercial_partner.company_registry:
                    claims["company_registry"] = commercial_partner.company_registry
                if commercial_partner.country_id:
                    claims["company_country"] = commercial_partner.country_id.code or commercial_partner.country_id.name
                if commercial_partner.city:
                    claims["company_city"] = commercial_partner.city
                if commercial_partner.zip:
                    claims["company_zip"] = commercial_partner.zip
                if commercial_partner.street:
                    claims["company_street"] = commercial_partner.street
                if commercial_partner.street2:
                    claims["company_street2"] = commercial_partner.street2
                if commercial_partner.phone:
                    claims["company_phone"] = commercial_partner.phone
            if partner:
                claims["partner_id"] = partner.id
                if partner.ref:
                    claims["partner_ref"] = partner.ref
        if "groups" in scope_names:
            groups = user._oidc_group_claims()
            if groups:
                claims["groups"] = groups
        if "address" in scope_names and commercial_partner:
            if commercial_partner.street:
                claims["street"] = commercial_partner.street
            if commercial_partner.street2:
                claims["street2"] = commercial_partner.street2
            if commercial_partner.city:
                claims["city"] = commercial_partner.city
            if commercial_partner.zip:
                claims["zip"] = commercial_partner.zip
            if commercial_partner.state_id:
                claims["state"] = commercial_partner.state_id.code or commercial_partner.state_id.name
            if commercial_partner.country_id:
                claims["country"] = commercial_partner.country_id.code or commercial_partner.country_id.name
        if "phone" in scope_names:
            if commercial_partner and commercial_partner.phone:
                claims["phone"] = commercial_partner.phone
            elif user.phone:
                claims["phone"] = user.phone
        if "preferences" in scope_names:
            if user.lang:
                claims["lang"] = user.lang
            if user.tz:
                claims["tz"] = user.tz

        if access_token:
            try:
                digest = hashlib.sha256(access_token.encode()).digest()[:16]
                claims["at_hash"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            except Exception:  # noqa: BLE001
                _logger.warning("Could not compute at_hash for ID token", exc_info=True)

        headers = {"kid": key.kid, "alg": key.alg}
        signed = jwt.encode(
            claims,
            key.private_key_pem if key.alg.startswith("RS") else key.private_key_pem,
            algorithm=key.alg,
            headers=headers,
        )
        return signed, None

    @http.route(
        "/oauth/token",
        auth="public",
        type="http",
        csrf=False,
        methods=["POST", "OPTIONS"],
    )
    def token(self, **params):
        https_guard = _require_https()
        if https_guard:
            return https_guard
        origin = request.httprequest.headers.get("Origin")
        if request.httprequest.method == "OPTIONS":
            return http.Response(status=204, headers=_cors_headers(origin))
        try:
            rl_guard = _rate_limit("token", _claimed_client(params))
            if rl_guard:
                return rl_guard

            grant_type = params.get("grant_type")
            token_model = request.env["auth_oidc.token"].sudo().with_context(oidc_issuer=_issuer_url())
            code_model = request.env["auth_oidc.authorization_code"].sudo()
            client = self._authenticate_client(params)
            if not client:
                return _json_response({"error": "invalid_client"}, status=401, headers=_cors_headers(origin))

            if _foreign_resource(client):
                return _json_response({"error": "invalid_target"}, status=400, headers=_cors_headers(origin, client))

            if client._signs_access_tokens():
                # Check before a code or refresh token is used up: a JWT that
                # cannot be signed must not cost the client its grant.
                problem = _issuer_error() or token_model._jwt_access_token_problem()
                if problem:
                    _logger.error("Cannot issue JWT access tokens for client %s: %s", client.client_id, problem)
                    return _json_response({"error": "server_error"}, status=500, headers=_cors_headers(origin, client))

            if grant_type == "authorization_code":
                code_value = params.get("code")
                redirect_uri = params.get("redirect_uri")
                code_verifier = params.get("code_verifier")
                auth_code = code_model.find_by_code(code_value)

                if not auth_code or auth_code.client_id != client:
                    return _json_response({"error": "invalid_grant"}, status=400, headers=_cors_headers(origin, client))

                if auth_code.used:
                    # RFC 6749 §4.1.2: a replayed code revokes everything
                    # previously issued on the strength of that code.
                    revoked = token_model.revoke_for_auth_code(auth_code)
                    if revoked:
                        _log_event(
                            "token_revoked",
                            f"Authorization code replay detected; revoked {revoked} token(s)",
                            client=client,
                            user=auth_code.user_id,
                        )
                    return _json_response({"error": "invalid_grant"}, status=400, headers=_cors_headers(origin, client))

                # RFC 6749 §4.1.3: redirect_uri is required and must match if it
                # was sent in the authorization request, and must be absent or
                # matching if the authorization request relied on the default.
                if auth_code.redirect_uri_explicit:
                    redirect_ok = redirect_uri == auth_code.redirect_uri
                else:
                    redirect_ok = not redirect_uri or redirect_uri == auth_code.redirect_uri

                # Checked before the code is used up: an application that asked
                # for openid must not be left with tokens but no ID token, and
                # a code that can be redeemed once the key is back.
                if "openid" in (auth_code.scope or "").split() and _id_token_problem(token_model):
                    return _json_response({"error": "server_error"}, status=500, headers=_cors_headers(origin, client))

                if not redirect_ok or not auth_code.consume(code_verifier):
                    return _json_response({"error": "invalid_grant"}, status=400, headers=_cors_headers(origin, client))

                # The user may have been deactivated or lost access to this
                # client since the code was issued; the code stays consumed.
                if not client._user_allowed(auth_code.user_id):
                    _log_event("access_denied", "User may not sign in to this client",
                               client=client, user=auth_code.user_id)
                    return _json_response({"error": "invalid_grant"}, status=400, headers=_cors_headers(origin, client))

                scope_names = (auth_code.scope or "").split()
                scopes = request.env["auth_oidc.scope"].sudo().search(
                    [("name", "in", scope_names)]
                )
                user = auth_code.user_id.sudo()
                authentication = {"auth_time": auth_code.auth_time, "amr": auth_code.amr}
                access = token_model.create_access_token(client, user, scopes, auth_code=auth_code, **authentication)
                refresh = token_model.create_refresh_token(
                    client, user, scopes, auth_code=auth_code,
                    grant_started_at=access.grant_started_at, grant_id=access.grant_id, **authentication,
                )
                access_token_value = access.token_value
                refresh_token_value = refresh.token_value
                if not access_token_value or not refresh_token_value:
                    # Never fall back to the stored hash; fail loudly instead.
                    raise ValueError("Raw token value unavailable after creation")

                id_token = None
                id_token_error = None
                if "openid" in scope_names:
                    id_token, id_token_error = self._build_id_token(
                        client,
                        user,
                        scope_names,
                        nonce=auth_code.nonce,
                        access_token=access_token_value,
                        **authentication,
                    )

                response = {
                    "access_token": access_token_value,
                    "token_type": "bearer",
                    "expires_in": _expires_in(access),
                    "refresh_token": refresh_token_value,
                    "scope": " ".join(scope_names),
                }
                if id_token:
                    response["id_token"] = id_token
                elif id_token_error:
                    response["id_token_error"] = id_token_error

                _log_event("token_issued", "Issued access/refresh tokens", client=client, user=user)
                return _json_response(response, headers=_cors_headers(origin, client))

            if grant_type == "refresh_token":
                refresh_token_value = params.get("refresh_token")
                # As above: a refresh token is not exchanged while the ID
                # token that belongs to the answer cannot be signed.
                presented = token_model.search(
                    [("token", "=", token_model._hash_token(refresh_token_value or "")), ("token_type", "=", "refresh")],
                    limit=1,
                )
                if (
                    presented.client_id == client
                    and "openid" in presented.scope_ids.mapped("name")
                    and _id_token_problem(token_model)
                ):
                    return _json_response({"error": "server_error"}, status=500, headers=_cors_headers(origin, client))
                access, new_refresh = token_model.rotate_refresh_token(
                    refresh_token_value, client
                )
                if not access:
                    return _json_response({"error": "invalid_grant"}, status=400, headers=_cors_headers(origin, client))
                access_token_value = access.token_value
                refresh_token_value = new_refresh.token_value if new_refresh else None
                if not access_token_value or (new_refresh and not refresh_token_value):
                    raise ValueError("Raw token value unavailable after rotation")
                scope_names = access.scope_ids.mapped("name")
                response = {
                    "access_token": access_token_value,
                    "token_type": "bearer",
                    "expires_in": _expires_in(access),
                    "scope": " ".join(scope_names),
                }
                if new_refresh:
                    response["refresh_token"] = refresh_token_value
                # Per OIDC Core §12.2, return a fresh id_token when openid scope is present
                if "openid" in scope_names:
                    id_token, id_token_error = self._build_id_token(
                        client,
                        access.user_id.sudo(),
                        scope_names,
                        access_token=access_token_value,
                        auth_time=access.auth_time,
                        amr=access.amr,
                    )
                    if id_token:
                        response["id_token"] = id_token
                    elif id_token_error:
                        response["id_token_error"] = id_token_error
                _log_event("token_rotated", "Rotated refresh token", client=client, user=access.user_id)
                return _json_response(response, headers=_cors_headers(origin, client))

            return _json_response({"error": "unsupported_grant_type"}, status=400, headers=_cors_headers(origin, client))
        except RETRIED_BY_ODOO:
            raise
        except Exception:
            _logger.exception("Unhandled error in /oauth/token")
            return _json_response({"error": "server_error"}, status=500, headers=_cors_headers(origin))

    @http.route(
        "/oauth/revoke",
        auth="public",
        type="http",
        csrf=False,
        methods=["POST", "OPTIONS"],
    )
    def revoke(self, **params):
        https_guard = _require_https()
        if https_guard:
            return https_guard
        origin = request.httprequest.headers.get("Origin")
        if request.httprequest.method == "OPTIONS":
            return http.Response(status=204, headers=_cors_headers(origin))
        try:
            rl_guard = _rate_limit("revoke", _claimed_client(params))
            if rl_guard:
                return rl_guard

            client = self._authenticate_client(params)
            if not client:
                return _json_response({"error": "invalid_client"}, status=401, headers=_cors_headers(origin))
            token_value = params.get("token")
            if not token_value:
                return _json_response({"error": "invalid_request"}, status=400, headers=_cors_headers(origin, client))
            token_model = request.env["auth_oidc.token"].sudo()
            hashed = token_model._hash_token(token_value)
            token = token_model.search([("token", "=", hashed)], limit=1)
            if token and token.client_id == client:
                user = token.user_id
                token.unlink()
                _log_event("token_revoked", "Token revoked", client=client, user=user)
            else:
                _log_event("token_revoke_failed", "No token revoked", client=client, user=None)
            return _json_response({}, headers=_cors_headers(origin, client))
        except RETRIED_BY_ODOO:
            raise
        except Exception:
            _logger.exception("Unhandled error in /oauth/revoke")
            return _json_response({"error": "server_error"}, status=500, headers=_cors_headers(origin))

    @http.route(
        "/oauth/introspect",
        auth="public",
        type="http",
        csrf=False,
        methods=["POST", "OPTIONS"],
    )
    def introspect(self, **params):
        https_guard = _require_https()
        if https_guard:
            return https_guard
        origin = request.httprequest.headers.get("Origin")
        if request.httprequest.method == "OPTIONS":
            return http.Response(status=204, headers=_cors_headers(origin))
        try:
            rl_guard = _rate_limit("introspect", _claimed_client(params))
            if rl_guard:
                return rl_guard

            client = self._authenticate_client(params)
            if not client:
                return _json_response({"error": "invalid_client"}, status=401, headers=_cors_headers(origin))
            token_value = params.get("token")
            if not token_value:
                return _json_response({"error": "invalid_request"}, status=400, headers=_cors_headers(origin, client))
            token_model = request.env["auth_oidc.token"].sudo()
            hashed = token_model._hash_token(token_value)
            token = token_model.search([("token", "=", hashed)], limit=1)
            if not token or token.client_id != client:
                _log_event("token_introspection_failed", "Inactive or foreign token", client=client, user=None)
                return _json_response({"active": False}, headers=_cors_headers(origin, client))
            active = token.expires_at and fields.Datetime.to_datetime(
                token.expires_at
            ) > datetime.utcnow()
            if active and token.rotated_at:
                _log_event("token_introspection_failed", "Rotated refresh token", client=client, user=token.user_id)
                return _json_response({"active": False}, headers=_cors_headers(origin, client))
            if active and not client._user_allowed(token.user_id):
                _log_event("token_introspection_failed", "User may not use this client", client=client, user=token.user_id)
                return _json_response({"active": False}, headers=_cors_headers(origin, client))
            if not active:
                _log_event("token_introspection_failed", "Expired token", client=client, user=token.user_id)
                return _json_response({"active": False}, headers=_cors_headers(origin, client))
            payload = {
                "active": True,
                "client_id": token.client_id.client_id,
                "token_type": token.token_type,
                "exp": _utc_epoch(fields.Datetime.to_datetime(token.expires_at)),
                "sub": str(token.user_id.id),
                "scope": " ".join(token.scope_ids.mapped("name")),
            }
            _log_event("token_introspected", "Token introspection", client=client, user=token.user_id)
            return _json_response(payload, headers=_cors_headers(origin, client))
        except RETRIED_BY_ODOO:
            raise
        except Exception:
            _logger.exception("Unhandled error in /oauth/introspect")
            return _json_response({"error": "server_error"}, status=500, headers=_cors_headers(origin))

    @http.route(
        "/oauth/userinfo",
        auth="public",
        type="http",
        csrf=False,
        methods=["GET", "OPTIONS"],
    )
    def userinfo(self, **kwargs):
        https_guard = _require_https()
        if https_guard:
            return https_guard
        origin = request.httprequest.headers.get("Origin")
        if request.httprequest.method == "OPTIONS":
            return http.Response(status=204, headers=_cors_headers(origin))
        try:
            rl_guard = _rate_limit("userinfo")
            if rl_guard:
                return rl_guard

            auth_header = request.httprequest.headers.get("Authorization", "")
            if not auth_header.lower().startswith("bearer "):
                return _json_response({"error": "invalid_token"}, status=401, headers=_cors_headers(origin))

            token_value = auth_header.split(" ", 1)[1]
            token = request.env["auth_oidc.token"].sudo().validate_access_token(token_value)
            if not token:
                _log_event("userinfo_failed", "Invalid access token", client=None, user=None)
                return _json_response({"error": "invalid_token"}, status=401, headers=_cors_headers(origin))

            user = token.user_id.sudo()
            scopes = set(token.scope_ids.mapped("name"))
            payload = {"sub": str(user.id)}
            if "profile" in scopes:
                payload["name"] = user.name
                # The login is usually the e-mail address: it is a profile
                # claim (OIDC Core §5.4), not something every token may read.
                payload["preferred_username"] = user.login
            if "email" in scopes:
                payload.update(user._oidc_email_claims())
            partner = user.partner_id
            commercial_partner = partner.commercial_partner_id if partner else False
            payload["user_type"] = _user_type(user)
            if "org" in scopes:
                # As in the ID token: no company claims for a person without one.
                if commercial_partner and commercial_partner.is_company:
                    payload["company_id"] = commercial_partner.id
                    payload["company_name"] = commercial_partner.name
                    if commercial_partner.vat:
                        payload["company_vat"] = commercial_partner.vat
                    if commercial_partner.company_registry:
                        payload["company_registry"] = commercial_partner.company_registry
                    if commercial_partner.country_id:
                        payload["company_country"] = commercial_partner.country_id.code or commercial_partner.country_id.name
                    if commercial_partner.city:
                        payload["company_city"] = commercial_partner.city
                    if commercial_partner.zip:
                        payload["company_zip"] = commercial_partner.zip
                    if commercial_partner.street:
                        payload["company_street"] = commercial_partner.street
                    if commercial_partner.street2:
                        payload["company_street2"] = commercial_partner.street2
                    if commercial_partner.phone:
                        payload["company_phone"] = commercial_partner.phone
                if partner:
                    payload["partner_id"] = partner.id
                    if partner.ref:
                        payload["partner_ref"] = partner.ref
            if "groups" in scopes:
                groups = user._oidc_group_claims()
                if groups:
                    payload["groups"] = groups
            if "address" in scopes and commercial_partner:
                if commercial_partner.street:
                    payload["street"] = commercial_partner.street
                if commercial_partner.street2:
                    payload["street2"] = commercial_partner.street2
                if commercial_partner.city:
                    payload["city"] = commercial_partner.city
                if commercial_partner.zip:
                    payload["zip"] = commercial_partner.zip
                if commercial_partner.state_id:
                    payload["state"] = commercial_partner.state_id.code or commercial_partner.state_id.name
                if commercial_partner.country_id:
                    payload["country"] = commercial_partner.country_id.code or commercial_partner.country_id.name
            if "phone" in scopes:
                if commercial_partner and commercial_partner.phone:
                    payload["phone"] = commercial_partner.phone
                elif user.phone:
                    payload["phone"] = user.phone
            if "preferences" in scopes:
                if user.lang:
                    payload["lang"] = user.lang
                if user.tz:
                    payload["tz"] = user.tz

            _log_event("userinfo", "Userinfo fetched", client=token.client_id, user=user)
            return _json_response(payload, headers=_cors_headers(origin, token.client_id))
        except RETRIED_BY_ODOO:
            raise
        except Exception:
            _logger.exception("Unhandled error in /oauth/userinfo")
            return _json_response({"error": "server_error"}, status=500, headers=_cors_headers(origin))

    @http.route(
        "/oauth/end_session",
        auth="public",
        type="http",
        csrf=False,  # RPs legitimately GET/POST here cross-site; the local
        # confirmation form is CSRF-checked manually below.
        methods=["GET", "POST"],
    )
    def end_session(self, **params):
        https_guard = _require_https()
        if https_guard:
            return https_guard
        rl_guard = _rate_limit("end_session")
        if rl_guard:
            return rl_guard

        id_token_hint = params.get("id_token_hint")
        post_logout = params.get("post_logout_redirect_uri")
        state = params.get("state")
        client_id_param = params.get("client_id")

        hint_claims = _verify_id_token_hint(id_token_hint) if id_token_hint else None
        hint_client_id = None
        if hint_claims:
            aud = hint_claims.get("aud")
            if isinstance(aud, list):
                hint_client_id = aud[0] if aud else None
            elif isinstance(aud, str):
                hint_client_id = aud
        if client_id_param and hint_client_id and client_id_param != hint_client_id:
            return _json_response(
                {"error": "invalid_request",
                 "error_description": "client_id does not match id_token_hint audience"},
                status=400,
            )

        client = None
        lookup_id = hint_client_id or client_id_param
        if lookup_id:
            client = request.env["auth_oidc.client"].sudo().get_by_client_id(lookup_id)

        # Only exact matches against the client's registered post-logout URIs
        # are followed; anything else falls back to the JSON confirmation.
        redirect_target = None
        if post_logout and client and client.validate_post_logout_uri(post_logout):
            redirect_target = post_logout

        # A verified id_token_hint for the user of this very session shows
        # that the RP asking is one that user signed in to. Without a hint, or
        # with a hint issued for somebody else, ask before ending the session
        # (OIDC RP-Initiated Logout 1.0 §2, §6): any ID token we ever signed
        # would otherwise log out whoever opens the link.
        hint_is_for_session = bool(hint_claims) and hint_claims.get("sub") == str(request.session.uid)
        if request.session.uid and not hint_is_for_session:
            decision = params.get("decision")
            csrf_ok = request.validate_csrf(params.get("csrf_token") or "")
            if request.httprequest.method == "POST" and decision == "cancel" and csrf_ok:
                return request.redirect("/", local=True)
            if not (request.httprequest.method == "POST" and decision == "confirm" and csrf_ok):
                safe_params = {
                    k: params[k]
                    for k in ("post_logout_redirect_uri", "client_id", "id_token_hint", "state")
                    if params.get(k)
                }
                return _render_page(
                    "odoo_oidc_provider.logout_confirm_page",
                    {"client": client, "params": safe_params},
                )

        if request.session.uid:
            # The tokens of this session end with it, for every client that is
            # not set to stay connected: a refresh token would otherwise
            # outlive the logout by weeks.
            # Tokens of the user's other sessions are left alone.
            revoked = request.env["auth_oidc.token"].revoke_for_session(
                request.env.user, _session_signed_in_at(request.session.get(SESSION_AUTH_TIME))
            )
            _log_event(
                "session_ended", f"Session ended via end_session; revoked {revoked} token(s)",
                client=client, user=request.env.user,
            )
            request.session.logout()

        if redirect_target:
            if state:
                parsed = urlparse(redirect_target)
                query = dict(parse_qsl(parsed.query))
                query["state"] = state
                redirect_target = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, urlencode(query), parsed.fragment,
                ))
            return request.redirect(redirect_target, local=False)
        return _json_response({"message": "Session ended"})
