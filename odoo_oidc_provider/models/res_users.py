from odoo import api, fields, models, tools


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
