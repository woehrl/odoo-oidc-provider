import time

from odoo import api, fields, models, tools
from odoo.http import request

# Kept in the Odoo session: when and how the browser session signed in.
SESSION_AUTH_TIME = "oidc_auth_time"
# The amr values (RFC 8176) of that sign-in, fixed when it happened.
SESSION_AUTH_AMR = "oidc_auth_amr"
# Where a credential check leaves its amr values for the sign-in that may
# follow in the same request (WSGI environ: gone with the request).
PENDING_AMR = "odoo_oidc.pending_amr"


class ResPartner(models.Model):
    _inherit = "res.partner"

    oidc_signup_email = fields.Char(
        string="OIDC: Address of Pending Link",
        copy=False,
        readonly=True,
        groups="base.group_system",
        help="E-mail address the pending invitation or password-reset link was "
        "sent to. Redeeming the link proves control of this mailbox.",
    )

    def signup_prepare(self, signup_type="signup"):
        # Every invitation and password-reset link goes through here before it
        # is mailed to the contact's address; remember where it went.
        result = super().signup_prepare(signup_type=signup_type)
        for partner in self.sudo():
            partner.oidc_signup_email = tools.email_normalize(partner.email) or False
        return result

    def write(self, vals):
        result = super().write(vals)
        if "email" in vals:
            # A link mailed to the previous address proves nothing about the
            # new one, and the contact's e-mail is editable by the user.
            pending = self.sudo().filtered("oidc_signup_email")
            if pending:
                pending.write({"oidc_signup_email": False})
        return result


class ResUsers(models.Model):
    _inherit = "res.users"

    oidc_verified_email = fields.Char(
        string="OIDC: Verified E-mail",
        copy=False,
        readonly=True,
        groups="base.group_system",
        help="Mailbox the user proved control of by redeeming an invitation or "
        "password-reset link. The email_verified claim is true while it equals the login.",
    )

    def _check_credentials(self, credential, env):
        result = super()._check_credentials(credential, env)
        if request and isinstance(result, dict) and result.get("auth_method"):
            # Decided now: whether this sign-in has to pass a second step
            # depends on the user's two-factor state at this moment. Worked
            # out later, a session that signed in with the password alone
            # would report mfa as soon as two-factor authentication is set up
            # or made mandatory.
            # Not written to the session here: credentials are also checked
            # without a sign-in (Odoo asks for the password again before
            # security settings), and that must not change what the session
            # reports about how it signed in.
            request.httprequest.environ[PENDING_AMR] = self._oidc_amr(result["auth_method"])
        return result

    def _update_last_login(self):
        # Runs right after the credentials were accepted. user.login_date is
        # the latest sign-in in any browser; auth_time and max_age are about
        # this session.
        if request:
            request.session[SESSION_AUTH_TIME] = int(time.time())
            # A sign-in whose method is unknown reports none; it does not
            # inherit the amr of the session's previous sign-in.
            request.session[SESSION_AUTH_AMR] = request.httprequest.environ.pop(PENDING_AMR, [])
        return super()._update_last_login()

    def _oidc_amr(self, auth_method):
        """Authentication method references (RFC 8176) of a sign-in of this
        user with ``auth_method``, taken while it happens; empty when nothing
        can be stated. ``mfa``: a user with two-factor authentication only gets
        a session after the second step (a code, or a device remembered from
        an earlier code)."""
        self.ensure_one()
        if auth_method != "password":
            return []
        return ["pwd", "mfa"] if self.sudo()._mfa_type() else ["pwd"]

    def write(self, vals):
        result = super().write(vals)
        # Tokens must not outlive the credentials they were obtained with.
        reason = None
        if "active" in vals and not vals["active"]:
            reason = "user deactivated"
        elif "password" in vals:
            reason = "password changed"
        elif "totp_secret" in vals and not vals["totp_secret"]:
            reason = "two-factor authentication reset"
        if reason:
            self.env["auth_oidc.token"].revoke_for_users(self, reason)
        return result

    @api.model
    def signup(self, values, token=None):
        partner = self.env["res.partner"]
        proven = False
        if token:
            partner = partner.sudo()._get_partner_from_token(token) or partner
            proven = partner.oidc_signup_email
        result = super().signup(values, token=token)
        if proven:
            partner.invalidate_recordset(["user_ids"])
            partner.user_ids[:1].oidc_verified_email = proven
        return result

    def _oidc_group_claims(self):
        """The ``groups`` claim: external IDs (``module.name``) of the user's
        groups, implied groups included.

        Not the display names: those are translated, so they depend on the
        language a token happens to be built in, and anybody who may edit
        groups can rename them. A group without an external ID is left out.
        """
        self.ensure_one()
        groups = self.sudo().all_group_ids
        return sorted({xml_id for xml_ids in groups._get_external_ids().values() for xml_id in xml_ids})

    def _oidc_email_claims(self):
        """The ``email`` and ``email_verified`` claims.

        The address is the login, never the contact's e-mail: users can edit
        that field themselves, and applications that match accounts by e-mail
        would let them take over somebody else's account. A login that is not
        an e-mail address yields no claim.
        """
        self.ensure_one()
        user = self.sudo()
        address = tools.email_normalize(user.login or "")
        if not address:
            return {}
        return {
            "email": user.login,
            "email_verified": bool(user.oidc_verified_email) and user.oidc_verified_email == address,
        }
