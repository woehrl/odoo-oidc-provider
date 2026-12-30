import base64
import hashlib
import json
import time
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, parse_qsl, urlparse

from odoo import fields, http
from odoo.exceptions import AccessError, ValidationError
from odoo.tests import HttpCase, TransactionCase, new_test_user, tagged
from odoo.tools import mute_logger

from ..models.res_users import SESSION_AUTH_AMR, SESSION_AUTH_TIME
from ..models.settings import issuer_problem

# RFC 7636 requires 43-128 chars from the unreserved set.
VALID_VERIFIER = "a-valid_verifier.with~43-chars-minimum-okay"


def _challenge_s256(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class TestOidcPkce(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.client = cls.env["auth_oidc.client"].create(
            {
                "name": "Test Client",
                "client_id": "client-pkce",
                "client_secret": "secret",
                "redirect_uris": "https://app.local/callback",
                "is_confidential": False,
            }
        )
        cls.scope = cls.env["auth_oidc.scope"].search([("name", "=", "openid")], limit=1)
        if not cls.scope:
            cls.scope = cls.env["auth_oidc.scope"].create(
                {"name": "openid", "description": "OpenID"}
            )
        cls.env["auth_oidc.consent"].create(
            {
                "user_id": cls.env.ref("base.user_admin").id,
                "client_id": cls.client.id,
                "scope_ids": [(6, 0, cls.scope.ids)],
            }
        )

    def _create_code(self, verifier=VALID_VERIFIER):
        return self.env["auth_oidc.authorization_code"].create_code(
            client=self.client,
            user=self.env.ref("base.user_admin"),
            redirect_uri="https://app.local/callback",
            scope="openid",
            code_challenge=_challenge_s256(verifier),
            code_challenge_method="S256",
        )

    def test_authorization_code_pkce(self):
        code = self._create_code()
        self.assertTrue(code.consume(VALID_VERIFIER))
        self.assertFalse(code.consume(VALID_VERIFIER))

    def test_code_stored_hashed(self):
        code = self._create_code()
        raw = code.code_value
        self.assertTrue(raw)
        self.assertNotEqual(code.code, raw)
        found = self.env["auth_oidc.authorization_code"].find_by_code(raw)
        self.assertEqual(found.id, code.id)

    def test_pkce_verifier_format_enforced(self):
        # RFC 7636: verifiers shorter than 43 chars must be rejected.
        short_verifier = "tooshort123"
        code = self._create_code(verifier=short_verifier)
        self.assertFalse(code.consume(short_verifier))

    def test_code_without_challenge_is_never_redeemed(self):
        code = self.env["auth_oidc.authorization_code"].create_code(
            client=self.client,
            user=self.env.ref("base.user_admin"),
            redirect_uri="https://app.local/callback",
            scope="openid",
        )
        self.assertFalse(code.consume())
        self.assertFalse(code.consume(VALID_VERIFIER))
        self.assertFalse(code.used)

    def test_refresh_rotation_requires_active_client(self):
        token_model = self.env["auth_oidc.token"]
        rt = token_model.create_refresh_token(
            self.client,
            self.env.ref("base.user_admin"),
            self.scope,
        )
        self.client.write({"active": False})
        access, new_refresh = token_model.rotate_refresh_token(
            rt.token_value, self.client
        )
        self.assertFalse(access)
        self.assertFalse(new_refresh)

    def test_refresh_token_bound_to_client(self):
        token_model = self.env["auth_oidc.token"]
        rt = token_model.create_refresh_token(
            self.client, self.env.ref("base.user_admin"), self.scope
        )
        other_client = self.env["auth_oidc.client"].create(
            {
                "name": "Other",
                "client_id": "other-client",
                "client_secret": "secret2",
                "redirect_uris": "https://other.local/callback",
            }
        )
        access, new_refresh = token_model.rotate_refresh_token(rt.token_value, other_client)
        self.assertFalse(access)
        self.assertFalse(new_refresh)

    def test_access_token_validation_uses_raw_value(self):
        token_model = self.env["auth_oidc.token"]
        access = token_model.create_access_token(
            self.client, self.env.ref("base.user_admin"), self.scope
        )
        validated = token_model.validate_access_token(access.token_value)
        self.assertEqual(validated.id, access.id)

    def test_replay_revokes_tokens_issued_from_code(self):
        token_model = self.env["auth_oidc.token"]
        code = self._create_code()
        self.assertTrue(code.consume(VALID_VERIFIER))
        access = token_model.create_access_token(
            self.client, self.env.ref("base.user_admin"), self.scope, auth_code=code
        )
        raw_access = access.token_value
        self.assertTrue(token_model.validate_access_token(raw_access))
        revoked = token_model.revoke_for_auth_code(code)
        self.assertEqual(revoked, 1)
        self.assertFalse(token_model.validate_access_token(raw_access))


class TestClientSecret(TransactionCase):
    def test_secret_hashed_on_generate(self):
        client = self.env["auth_oidc.client"].create(
            {
                "name": "Confidential",
                "client_id": "conf-client",
                "redirect_uris": "https://app.local/callback",
                "is_confidential": True,
            }
        )
        # Auto-generated secret must already be stored hashed.
        self.assertTrue(client.client_secret.startswith("sha256$"))
        # The raw secret is shown once in the reveal dialog the action opens.
        action = client.action_generate_secret()
        raw = action["context"]["default_secret"]
        # ... as an unsaved record: the raw value is never written to a table.
        reveal = self.env[action["res_model"]]
        self.assertNotIn("res_id", action)
        self.assertFalse(reveal._fields["secret"].store)
        self.assertFalse(reveal.search([]))
        self.assertTrue(client.client_secret.startswith("sha256$"))
        self.assertNotIn(raw, client.client_secret)
        self.assertTrue(client.verify_secret(raw))
        self.assertFalse(client.verify_secret("wrong-secret"))

    def test_legacy_plaintext_secret_upgraded_on_use(self):
        client = self.env["auth_oidc.client"].create(
            {
                "name": "Legacy",
                "client_id": "legacy-client",
                "client_secret": "plain-legacy-secret",
                "redirect_uris": "https://app.local/callback",
                "is_confidential": True,
            }
        )
        self.assertEqual(client.client_secret, "plain-legacy-secret")
        self.assertTrue(client.verify_secret("plain-legacy-secret"))
        # First successful verification migrates the stored value to a hash.
        self.assertTrue(client.client_secret.startswith("sha256$"))
        self.assertTrue(client.verify_secret("plain-legacy-secret"))
        self.assertFalse(client.verify_secret("wrong"))

    def test_public_spa_forces_non_confidential(self):
        # Creating a SPA client must not leave is_confidential True (which the
        # constraint would reject).
        client = self.env["auth_oidc.client"].create(
            {
                "name": "SPA",
                "client_id": "spa-client",
                "redirect_uris": "https://app.local/callback",
                "allow_public_spa": True,
                "is_confidential": True,
            }
        )
        self.assertFalse(client.is_confidential)
        self.assertFalse(client.client_secret)
        # Switching an existing confidential client to SPA also clears the flag.
        conf = self.env["auth_oidc.client"].create(
            {
                "name": "Conf",
                "client_id": "conf-to-spa",
                "redirect_uris": "https://app.local/callback",
                "is_confidential": True,
            }
        )
        self.assertTrue(conf.is_confidential)
        conf.write({"allow_public_spa": True})
        self.assertFalse(conf.is_confidential)

    def test_post_logout_uri_exact_match(self):
        client = self.env["auth_oidc.client"].create(
            {
                "name": "Logout Client",
                "client_id": "logout-client",
                "redirect_uris": "https://app.local/callback",
                "post_logout_redirect_uris": "https://app.local/logged-out",
                "is_confidential": False,
            }
        )
        self.assertTrue(client.validate_post_logout_uri("https://app.local/logged-out"))
        self.assertFalse(client.validate_post_logout_uri("https://app.local/other"))
        self.assertFalse(client.validate_post_logout_uri("https://evil.example/logged-out"))
        self.assertFalse(client.validate_post_logout_uri(None))


@tagged("post_install", "-at_install")
class TestIssuerConfig(TransactionCase):
    """OIDC Discovery 1.0 §3 / Core 1.0 §2: the issuer must be a stable https URL."""

    def test_https_issuer_is_valid(self):
        self.assertIsNone(issuer_problem("https://idp.test"))
        self.assertIsNone(issuer_problem("https://idp.test/odoo"))

    def test_http_issuer_rejected_when_https_required(self):
        self.assertIsNotNone(issuer_problem("http://idp.test", require_https=True))
        self.assertIsNone(issuer_problem("http://idp.test", require_https=False))

    def test_issuer_must_be_absolute_without_query_or_fragment(self):
        self.assertIsNotNone(issuer_problem("idp.test"))
        self.assertIsNotNone(issuer_problem(""))
        self.assertIsNotNone(issuer_problem("https://idp.test/?x=1"))
        self.assertIsNotNone(issuer_problem("https://idp.test/#frag"))

    def test_settings_normalise_trailing_slash(self):
        settings = self.env["res.config.settings"].create(
            {"issuer": "https://idp.test/", "require_https": True}
        )
        settings.set_values()
        param = self.env["ir.config_parameter"].sudo().get_str("odoo_oidc.issuer")
        self.assertEqual(param, "https://idp.test")

    def test_settings_reject_http_issuer_when_https_required(self):
        settings = self.env["res.config.settings"].create(
            {"issuer": "http://idp.test", "require_https": True}
        )
        with self.assertRaises(ValidationError):
            settings.set_values()


@tagged("post_install", "-at_install")
class TestDefaultOnSettings(TransactionCase):
    """Settings that are on by default must stay off once switched off: Odoo
    deletes the parameter of a Boolean saved as False, and a missing parameter
    means "on" for these."""

    def _save(self, **values):
        self.env["res.config.settings"].create(values).set_values()

    def _shown(self, name):
        return self.env["res.config.settings"].default_get([name])[name]

    def test_switching_off_sticks(self):
        icp = self.env["ir.config_parameter"].sudo()
        icp.set_str("odoo_oidc.issuer", False)
        for name, key in (
            ("require_https", "odoo_oidc.require_https"),
            ("pkce_require_s256", "odoo_oidc.pkce_require_s256"),
        ):
            icp.set_str(key, False)
            self.assertTrue(self._shown(name), "on while the parameter is missing")

            self._save(**{name: False})
            # "False" is the value the controller reads as off (see TestOidcHttp).
            self.assertEqual(icp.get_str(key), "False")
            self.assertFalse(self._shown(name))

            self._save()  # saving the form again without touching the switch
            self.assertEqual(icp.get_str(key), "False")
            self.assertFalse(self._shown(name))

            self._save(**{name: True})
            self.assertEqual(icp.get_str(key), "True")
            self.assertTrue(self._shown(name))


@tagged("post_install", "-at_install")
class TestClientAccess(TransactionCase):
    """Who may sign in to a client: internal users (default), all users, or
    the members of selected groups. Checked at sign-in and at every token use."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.client = cls.env["auth_oidc.client"].create(
            {
                "name": "Access Client",
                "client_id": "client-access",
                "redirect_uris": "https://app.local/callback",
                "is_confidential": False,
            }
        )
        cls.internal = new_test_user(cls.env, login="oidc_internal", groups="base.group_user")
        cls.portal = new_test_user(cls.env, login="oidc_portal", groups="base.group_portal")
        cls.scope = cls.env["auth_oidc.scope"].search([("name", "=", "openid")], limit=1)
        cls.tokens = cls.env["auth_oidc.token"]

    def test_default_is_internal_users_only(self):
        self.assertEqual(self.client.access_mode, "internal")
        self.assertTrue(self.client._user_allowed(self.internal))
        self.assertFalse(self.client._user_allowed(self.portal))
        self.assertFalse(self.client._user_allowed(self.env.ref("base.public_user")))

    def test_all_users_includes_portal_but_not_public(self):
        self.client.access_mode = "all"
        self.assertTrue(self.client._user_allowed(self.internal))
        self.assertTrue(self.client._user_allowed(self.portal))
        self.assertFalse(self.client._user_allowed(self.env.ref("base.public_user")))

    def test_selected_groups(self):
        group = self.env["res.groups"].create({"name": "OIDC Test Group"})
        self.client.write({"access_mode": "groups", "access_group_ids": [(6, 0, group.ids)]})
        self.assertFalse(self.client._user_allowed(self.internal))
        self.internal.write({"group_ids": [(4, group.id)]})
        self.assertTrue(self.client._user_allowed(self.internal))
        self.assertFalse(self.client._user_allowed(self.portal))

    def test_groups_mode_needs_a_group(self):
        with self.assertRaises(ValidationError):
            self.client.access_mode = "groups"

    def test_deactivated_user_is_refused_in_every_mode(self):
        self.client.access_mode = "all"
        self.portal.active = False
        self.assertFalse(self.client._user_allowed(self.portal))

    def test_tokens_stop_working_when_the_user_is_deactivated(self):
        access = self.tokens.create_access_token(self.client, self.internal, self.scope)
        refresh = self.tokens.create_refresh_token(self.client, self.internal, self.scope)
        self.assertTrue(self.tokens.validate_access_token(access.token_value))
        self.internal.active = False
        self.assertFalse(self.tokens.validate_access_token(access.token_value))
        new_access, new_refresh = self.tokens.rotate_refresh_token(refresh.token_value, self.client)
        self.assertFalse(new_access)
        self.assertFalse(new_refresh)
        self.assertFalse(refresh.exists(), "the refused refresh token is dropped")

    def test_tokens_stop_working_when_access_is_withdrawn(self):
        self.client.access_mode = "all"
        access = self.tokens.create_access_token(self.client, self.portal, self.scope)
        refresh = self.tokens.create_refresh_token(self.client, self.portal, self.scope)
        self.assertTrue(self.tokens.validate_access_token(access.token_value))
        self.client.access_mode = "internal"
        self.assertFalse(self.tokens.validate_access_token(access.token_value))
        self.assertEqual(self.tokens.rotate_refresh_token(refresh.token_value, self.client), (False, False))


@tagged("post_install", "-at_install")
class TestEmailClaim(TransactionCase):
    """The email claim is the login, never the contact's self-editable e-mail;
    email_verified is true once the user redeemed a link mailed to that address."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.user = new_test_user(
            cls.env, login="jane@example.com", email="jane@example.com", groups="base.group_portal"
        )

    def _redeem_link(self, signup_type="reset"):
        partner = self.user.partner_id
        partner.signup_prepare(signup_type=signup_type)
        return partner._generate_signup_token()

    def _complete(self, token):
        self.env["res.users"].signup({"password": "a-New-passw0rd!"}, token)

    def test_email_is_the_login_not_the_contact_address(self):
        self.user.partner_id.email = "ceo@example.com"
        self.assertEqual(
            self.user._oidc_email_claims(), {"email": "jane@example.com", "email_verified": False}
        )

    def test_no_claim_when_login_is_not_an_address(self):
        user = new_test_user(self.env, login="oidc_plain_login", email="someone@example.com")
        self.assertEqual(user._oidc_email_claims(), {})

    def test_verified_after_redeeming_a_link_sent_to_the_login(self):
        self.assertFalse(self.user._oidc_email_claims()["email_verified"])
        self._complete(self._redeem_link())
        self.assertEqual(self.user.oidc_verified_email, "jane@example.com")
        self.assertTrue(self.user._oidc_email_claims()["email_verified"])

    def test_invitation_link_counts_as_well(self):
        self._complete(self._redeem_link(signup_type="signup"))
        self.assertTrue(self.user._oidc_email_claims()["email_verified"])

    def test_link_sent_to_another_address_does_not_verify_the_login(self):
        self.user.partner_id.email = "other@example.com"
        self._complete(self._redeem_link())
        self.assertEqual(self.user.oidc_verified_email, "other@example.com")
        self.assertFalse(self.user._oidc_email_claims()["email_verified"])

    def test_changing_the_contact_address_after_the_link_was_sent(self):
        # Link goes to a mailbox the user controls, then the contact address is
        # switched to the login before the link is redeemed.
        self.user.partner_id.email = "other@example.com"
        token = self._redeem_link()
        self.user.partner_id.email = "jane@example.com"
        self._complete(token)
        self.assertFalse(self.user.oidc_verified_email)
        self.assertFalse(self.user._oidc_email_claims()["email_verified"])

    def test_verification_does_not_follow_a_changed_login(self):
        self._complete(self._redeem_link())
        self.user.login = "jane.new@example.com"
        self.assertEqual(
            self.user._oidc_email_claims(), {"email": "jane.new@example.com", "email_verified": False}
        )

    def test_self_signup_without_link_is_not_verified(self):
        self.env["ir.config_parameter"].sudo().set_str("auth_signup.invitation_scope", "b2c")
        self.env["res.users"].signup(
            {"login": "free@example.com", "name": "Free", "password": "a-New-passw0rd!"}
        )
        user = self.env["res.users"].search([("login", "=", "free@example.com")])
        self.assertEqual(user._oidc_email_claims(), {"email": "free@example.com", "email_verified": False})


@tagged("post_install", "-at_install")
class TestTokenLifetime(TransactionCase):
    """Tokens end with the credentials they were obtained with, and refresh
    tokens cannot keep one sign-in alive beyond the configured limit."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.client = cls.env["auth_oidc.client"].create(
            {
                "name": "Lifetime Client",
                "client_id": "client-lifetime",
                "redirect_uris": "https://app.local/callback",
                "is_confidential": False,
            }
        )
        cls.user = new_test_user(cls.env, login="oidc_lifetime", groups="base.group_user")
        cls.other = new_test_user(cls.env, login="oidc_lifetime_other", groups="base.group_user")
        cls.scope = cls.env["auth_oidc.scope"].search([("name", "=", "openid")], limit=1)
        cls.tokens = cls.env["auth_oidc.token"]

    def _issue(self, user, **kwargs):
        access = self.tokens.create_access_token(self.client, user, self.scope, **kwargs)
        refresh = self.tokens.create_refresh_token(self.client, user, self.scope, **kwargs)
        return access, refresh

    def _code(self, user):
        return self.env["auth_oidc.authorization_code"].create_code(
            client=self.client, user=user, redirect_uri="https://app.local/callback", scope="openid",
            code_challenge=_challenge_s256(VALID_VERIFIER), code_challenge_method="S256",
        )

    def _assert_revoked(self, action, reason):
        access, refresh = self._issue(self.user)
        code = self._code(self.user)
        kept_access, kept_refresh = self._issue(self.other)
        action()
        self.assertFalse((access | refresh).exists())
        self.assertFalse(code.exists(), "unused authorization codes go as well")
        self.assertTrue((kept_access | kept_refresh).exists(), "other users are not affected")
        event = self.env["auth_oidc.event"].search(
            [("event_type", "=", "token_revoked"), ("user_id", "=", self.user.id)], limit=1
        )
        self.assertIn(reason, event.description)
        self.assertNotIn(access.token_value, event.description)

    def test_deactivating_a_user_revokes_tokens(self):
        self._assert_revoked(lambda: self.user.write({"active": False}), "user deactivated")

    def test_password_change_revokes_tokens(self):
        self._assert_revoked(lambda: self.user._change_password("an0ther-Passw0rd!"), "password changed")

    def test_password_reset_link_revokes_tokens(self):
        def reset():
            self.user.partner_id.signup_prepare(signup_type="reset")
            token = self.user.partner_id._generate_signup_token()
            self.env["res.users"].signup({"password": "an0ther-Passw0rd!"}, token)

        self._assert_revoked(reset, "password changed")

    def test_two_factor_reset_revokes_tokens(self):
        if "totp_secret" not in self.env["res.users"]._fields:
            self.skipTest("auth_totp is not installed")
        # What res.users.action_totp_disable() does; the action itself only runs over HTTP.
        self._assert_revoked(
            lambda: self.user.sudo().write({"totp_secret": False}), "two-factor authentication reset"
        )

    def test_unrelated_changes_keep_tokens(self):
        access, refresh = self._issue(self.user)
        self.user.write({"name": "Renamed", "active": True})
        self.assertTrue((access | refresh).exists())

    def test_rotation_keeps_the_start_of_the_sign_in(self):
        started = datetime.utcnow().replace(microsecond=0) - timedelta(days=80)
        _access, refresh = self._issue(self.user, grant_started_at=started)
        # 30 days would lead past the 90-day limit: the token ends with the limit.
        self.assertEqual(refresh.expires_at, started + timedelta(days=90))
        new_access, new_refresh = self.tokens.rotate_refresh_token(refresh.token_value, self.client)
        self.assertTrue(new_access)
        self.assertEqual(new_refresh.grant_started_at, started)
        self.assertEqual(new_refresh.expires_at, started + timedelta(days=90))
        self.assertLessEqual(new_access.expires_at, started + timedelta(days=90))

    def test_sign_in_cannot_be_refreshed_beyond_the_limit(self):
        self.env["ir.config_parameter"].sudo().set_str("odoo_oidc.refresh_token_max_days", "30")
        _access, refresh = self._issue(self.user)
        # A token issued under a longer limit, now past the shortened one.
        refresh.write(
            {
                "grant_started_at": datetime.utcnow() - timedelta(days=31),
                "expires_at": datetime.utcnow() + timedelta(days=5),
            }
        )
        self.assertEqual(self.tokens.rotate_refresh_token(refresh.token_value, self.client), (False, False))
        self.assertFalse(refresh.exists())

    def test_tokens_from_before_the_limit_count_from_their_creation(self):
        _access, refresh = self._issue(self.user)
        refresh.grant_started_at = False
        self.env.flush_all()
        self.env.cr.execute(
            "UPDATE auth_oidc_token SET create_date = %s WHERE id = %s",
            [datetime.utcnow() - timedelta(days=91), refresh.id],
        )
        refresh.invalidate_recordset(["create_date"])
        self.assertEqual(self.tokens.rotate_refresh_token(refresh.token_value, self.client), (False, False))

    def test_limit_falls_back_to_90_days_when_unusable(self):
        icp = self.env["ir.config_parameter"].sudo()
        for value in ("0", "-5", "abc"):
            icp.set_str("odoo_oidc.refresh_token_max_days", value)
            self.assertEqual(self.tokens._refresh_max_age(), timedelta(days=90))
        icp.set_str("odoo_oidc.refresh_token_max_days", "7")
        self.assertEqual(self.tokens._refresh_max_age(), timedelta(days=7))


@tagged("post_install", "-at_install")
class TestGroupsClaim(TransactionCase):
    """The groups claim lists external IDs, not translatable display names."""

    def test_external_ids_instead_of_names(self):
        user = new_test_user(self.env, login="oidc_groups", groups="base.group_user,base.group_partner_manager")
        claim = user._oidc_group_claims()
        self.assertIn("base.group_user", claim)
        self.assertIn("base.group_partner_manager", claim)
        self.assertNotIn("base.group_system", claim)
        for value in claim:
            self.assertRegex(value, r"^[a-z0-9_]+\.[A-Za-z0-9_.]+$")

    def test_renaming_a_group_does_not_change_the_claim(self):
        user = new_test_user(self.env, login="oidc_groups", groups="base.group_user")
        before = user._oidc_group_claims()
        self.env.ref("base.group_user").name = "Renamed by an administrator"
        self.assertEqual(user._oidc_group_claims(), before)

    def test_group_without_external_id_is_left_out(self):
        user = new_test_user(self.env, login="oidc_groups", groups="base.group_user")
        group = self.env["res.groups"].create({"name": "Made in the UI"})
        user.write({"group_ids": [(4, group.id)]})
        listed = self.env["res.groups"].browse([self.env.ref(xml_id).id for xml_id in user._oidc_group_claims()])
        self.assertTrue(listed)
        self.assertNotIn(group, listed)
        # Once it has an external ID it is listed.
        self.env["ir.model.data"].create(
            {"module": "__custom__", "name": "group_app_admins", "model": "res.groups", "res_id": group.id}
        )
        self.assertIn("__custom__.group_app_admins", user._oidc_group_claims())


@tagged("post_install", "-at_install")
class TestRefreshReuse(TransactionCase):
    """An exchanged refresh token that shows up again has leaked: every token
    of that sign-in is revoked."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.client = cls.env["auth_oidc.client"].create(
            {
                "name": "Reuse Client",
                "client_id": "client-reuse",
                "redirect_uris": "https://app.local/callback",
                "is_confidential": False,
            }
        )
        cls.user = new_test_user(cls.env, login="oidc_reuse", groups="base.group_user")
        cls.scope = cls.env["auth_oidc.scope"].search([("name", "=", "openid")], limit=1)
        cls.tokens = cls.env["auth_oidc.token"]

    def _sign_in(self):
        access = self.tokens.create_access_token(self.client, self.user, self.scope)
        refresh = self.tokens.create_refresh_token(
            self.client, self.user, self.scope,
            grant_started_at=access.grant_started_at, grant_id=access.grant_id,
        )
        return access, refresh

    def test_rotation_keeps_the_family_and_marks_the_old_token(self):
        access, refresh = self._sign_in()
        new_access, new_refresh = self.tokens.rotate_refresh_token(refresh.token_value, self.client)
        self.assertTrue(refresh.exists())
        self.assertTrue(refresh.rotated_at)
        self.assertEqual({access.grant_id}, set((new_access | new_refresh | refresh).mapped("grant_id")))
        self.assertFalse(new_refresh.rotated_at)

    def test_immediate_repeat_is_refused_without_revoking(self):
        _access, refresh = self._sign_in()
        new_access, new_refresh = self.tokens.rotate_refresh_token(refresh.token_value, self.client)
        self.assertEqual(self.tokens.rotate_refresh_token(refresh.token_value, self.client), (False, False))
        self.assertTrue((new_access | new_refresh).exists())
        self.assertTrue(self.tokens.validate_access_token(new_access.token_value))

    def test_later_reuse_revokes_the_whole_sign_in(self):
        access, refresh = self._sign_in()
        other_access, other_refresh = self._sign_in()  # the same user on another device
        new_access, new_refresh = self.tokens.rotate_refresh_token(refresh.token_value, self.client)
        newer_access, newer_refresh = self.tokens.rotate_refresh_token(new_refresh.token_value, self.client)
        refresh.rotated_at = datetime.utcnow() - timedelta(minutes=1)
        self.assertEqual(self.tokens.rotate_refresh_token(refresh.token_value, self.client), (False, False))
        family = access | refresh | new_access | new_refresh | newer_access | newer_refresh
        self.assertFalse(family.exists())
        self.assertTrue((other_access | other_refresh).exists(), "other sign-ins are not affected")
        event = self.env["auth_oidc.event"].search(
            [("event_type", "=", "token_revoked"), ("user_id", "=", self.user.id)], limit=1
        )
        self.assertIn("reuse", event.description)
        self.assertEqual(event.client_id, self.client)

    def test_token_from_before_the_change_starts_a_family_on_rotation(self):
        _access, refresh = self._sign_in()
        refresh.grant_id = False
        new_access, new_refresh = self.tokens.rotate_refresh_token(refresh.token_value, self.client)
        self.assertTrue(new_access.grant_id)
        self.assertEqual(set((new_access | new_refresh | refresh).mapped("grant_id")), {new_access.grant_id})


@tagged("post_install", "-at_install")
class TestEventRetention(TransactionCase):
    def test_administrators_can_read_events_only(self):
        """The audit log is written by the module and by nobody else."""
        admin = self.env.ref("base.user_admin")
        event = self.env["auth_oidc.event"]._log("userinfo", "as recorded").with_user(admin)
        self.assertEqual(event.description, "as recorded")
        with self.assertRaises(AccessError):
            event.write({"description": "changed"})
        with self.assertRaises(AccessError):
            event.unlink()
        with self.assertRaises(AccessError):
            event.create({"event_type": "userinfo"})

    def _event(self, days_ago):
        event = self.env["auth_oidc.event"]._log("userinfo", f"{days_ago} days ago")
        self.env.flush_all()
        self.env.cr.execute(
            "UPDATE auth_oidc_event SET create_date = %s WHERE id = %s",
            [datetime.utcnow() - timedelta(days=days_ago), event.id],
        )
        return event

    def test_old_events_are_removed(self):
        self.assertEqual(self.env["auth_oidc.event"]._retention_days(), 180)
        old, recent = self._event(181), self._event(179)
        self.env["auth_oidc.event"]._gc_events()
        self.assertFalse(old.exists())
        self.assertTrue(recent.exists())

    def test_retention_is_configurable_and_zero_keeps_everything(self):
        icp = self.env["ir.config_parameter"].sudo()
        old, recent = self._event(40), self._event(20)
        icp.set_str("odoo_oidc.event_retention_days", "0")
        self.env["auth_oidc.event"]._gc_events()
        self.assertTrue((old | recent).exists())
        icp.set_str("odoo_oidc.event_retention_days", "30")
        self.env["auth_oidc.event"]._gc_events()
        self.assertFalse(old.exists())
        self.assertTrue(recent.exists())
        for unusable in ("-1", "abc"):
            icp.set_str("odoo_oidc.event_retention_days", unusable)
            self.assertEqual(self.env["auth_oidc.event"]._retention_days(), 180)


@tagged("post_install", "-at_install")
class TestAuthenticationClaims(TransactionCase):
    def test_amr_states_only_what_is_known(self):
        user = new_test_user(self.env, login="oidc_amr", groups="base.group_user")
        self.assertEqual(user._oidc_amr("password"), ["pwd"])
        self.assertEqual(user._oidc_amr(None), [], "session from before the method was recorded")
        self.assertEqual(user._oidc_amr("webauthn"), [])
        with patch.object(type(self.env["res.users"]), "_mfa_type", lambda self: "totp"):
            self.assertEqual(user._oidc_amr("password"), ["pwd", "mfa"])

    def test_amr_is_recorded_by_a_sign_in_only(self):
        user = new_test_user(self.env, login="oidc_amr_session", password="oidc_amr_pw1", groups="base.group_user")
        user = user.with_user(user)
        credential = {"type": "password", "login": user.login, "password": "oidc_amr_pw1"}
        browser = SimpleNamespace(session={}, httprequest=SimpleNamespace(environ={}))
        with patch("odoo.addons.odoo_oidc_provider.models.res_users.request", browser):
            # The login form: credentials are checked, then the sign-in is recorded.
            user._check_credentials(credential, {"interactive": True})
            self.assertNotIn(SESSION_AUTH_AMR, browser.session)
            user._update_last_login()
            self.assertEqual(browser.session[SESSION_AUTH_AMR], ["pwd"])
            signed_in = browser.session[SESSION_AUTH_TIME]
            # Later Odoo asks for the password again (security settings),
            # two-factor authentication having been set up in between: that
            # is no sign-in and changes nothing.
            with patch.object(type(self.env["res.users"]), "_mfa_type", lambda self: "totp"):
                user._check_credentials(credential, {"interactive": True})
            self.assertEqual(browser.session[SESSION_AUTH_AMR], ["pwd"])
            self.assertEqual(browser.session[SESSION_AUTH_TIME], signed_in)
            # A sign-in by a method the module knows nothing about reports
            # none, and does not keep the previous one.
            browser.httprequest.environ.clear()
            user._update_last_login()
            self.assertEqual(browser.session[SESSION_AUTH_AMR], [])

    def test_no_signature_with_an_expired_key(self):
        keys = self.env["auth_oidc.key"]
        keys.search([]).write({"active": False})
        expired = keys.create({"name": "Expired", "expires_at": datetime.utcnow() - timedelta(days=1)})
        with mute_logger("odoo.addons.odoo_oidc_provider.models.oauth_authorization"):
            self.assertFalse(keys.get_active_signing_key())
        current = keys.create({"name": "Current", "expires_at": datetime.utcnow() + timedelta(days=1)})
        self.assertEqual(keys.get_active_signing_key(), current)
        (expired | current).write({"active": False})
        unlimited = keys.create({"name": "Unlimited"})
        self.assertEqual(keys.get_active_signing_key(), unlimited)

    def test_next_key_signs_before_the_old_one_expires(self):
        """A key signs only tokens it outlives, unless there is no other key."""
        keys = self.env["auth_oidc.key"]
        keys.search([]).write({"active": False})
        logger = "odoo.addons.odoo_oidc_provider.models.oauth_authorization"

        def key(name, **left):
            return keys.create({"name": name, "expires_at": datetime.utcnow() + timedelta(**left)})

        closing = key("Closing", minutes=30)
        with self.assertLogs(logger, "WARNING"):
            self.assertEqual(keys.get_active_signing_key(), closing)
        # Two keys near their end: the one that lasts longer.
        later = key("Later", minutes=50)
        with self.assertLogs(logger, "WARNING"):
            self.assertEqual(keys.get_active_signing_key(), later)
        # A key that lasts takes over at once, with or without an expiry date.
        unlimited = keys.create({"name": "Unlimited"})
        self.assertEqual(keys.get_active_signing_key(), unlimited)
        following = key("Following", days=30)
        self.assertEqual(keys.get_active_signing_key(), following)
        # Until the margin is reached the key that expires first signs.
        earlier = key("Earlier", minutes=70)
        self.assertEqual(keys.get_active_signing_key(), earlier)
        earlier.expires_at = datetime.utcnow() + timedelta(minutes=61)
        self.assertEqual(keys.get_active_signing_key(), following)

    def test_acr_follows_amr(self):
        claims = self.env["auth_oidc.token"]._authentication_claims
        when = datetime(2026, 1, 2, 3, 4, 5)
        self.assertEqual(claims(when, "pwd"), {"auth_time": 1767323045, "amr": ["pwd"], "acr": "1"})
        self.assertEqual(claims(when, "pwd mfa")["acr"], "2")
        self.assertEqual(claims(None, False), {})


class TestOidcHttp(HttpCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.env["ir.config_parameter"].sudo().set_str("odoo_oidc.require_https", "False")
        cls.env["ir.config_parameter"].sudo().set_str("odoo_oidc.pkce_require_s256", "True")
        cls.scope_openid = cls.env["auth_oidc.scope"].search([("name", "=", "openid")], limit=1)
        if not cls.scope_openid:
            cls.scope_openid = cls.env["auth_oidc.scope"].create(
                {"name": "openid", "description": "OpenID"}
            )
        cls.scope_email = cls.env["auth_oidc.scope"].search([("name", "=", "email")], limit=1)
        if not cls.scope_email:
            cls.scope_email = cls.env["auth_oidc.scope"].create(
                {"name": "email", "description": "Email"}
            )
        cls.client = cls.env["auth_oidc.client"].create(
            {
                "name": "HTTP Client",
                "client_id": "http-client",
                "redirect_uris": "https://app.local/callback",
                "is_confidential": False,
                "allowed_scopes": [(6, 0, (cls.scope_openid | cls.scope_email).ids)],
            }
        )
        cls.env["auth_oidc.consent"].create(
            {
                "user_id": cls.env.ref("base.user_admin").id,
                "client_id": cls.client.id,
                "scope_ids": [(6, 0, (cls.scope_openid | cls.scope_email).ids)],
            }
        )
        # RSA signing key for ID tokens
        key = cls.env["auth_oidc.key"].create({"name": "Test RSA"})
        key.action_generate_rsa_key()

    def _authorize_and_get_code(self, verifier=VALID_VERIFIER, scope="openid%20email"):
        challenge = _challenge_s256(verifier)
        authorize_url = (
            "/oauth/authorize?"
            "response_type=code&client_id=http-client&redirect_uri=https%3A%2F%2Fapp.local%2Fcallback"
            f"&scope={scope}&code_challenge={challenge}&code_challenge_method=S256&state=abc&nonce=xyz"
        )
        response = self.url_open(authorize_url, allow_redirects=False)
        self.assertEqual(response.status_code, 303)
        params = parse_qs(urlparse(response.headers["Location"]).query)
        return params

    def test_authorize_token_flow_and_introspection_scope(self):
        self.authenticate("admin", "admin")
        params = self._authorize_and_get_code()
        self.assertIn("code", params)
        code = params["code"][0]

        token_response = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        )
        payload = token_response.json()
        self.assertIn("access_token", payload)
        self.assertIn("refresh_token", payload)
        self.assertIn("id_token", payload)
        self.assertEqual(payload["token_type"], "bearer")
        self.assertEqual(set(payload["scope"].split()), {"openid", "email"})
        self.assertLessEqual(payload["expires_in"], 3600)

        # Introspection with the same client returns active True
        basic = base64.b64encode(b"http-client:").decode()
        introspect_response = self.url_open(
            "/oauth/introspect",
            data={"token": payload["access_token"], "client_id": "http-client"},
            headers={"Authorization": f"Basic {basic}"},
            allow_redirects=False,
        )
        body = introspect_response.json()
        self.assertTrue(body["active"])
        self.assertEqual(body["client_id"], "http-client")

        # Replaying the same code is rejected and revokes the issued tokens
        replay_response = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        )
        self.assertEqual(replay_response.status_code, 400)
        self.assertEqual(replay_response.json()["error"], "invalid_grant")
        introspect_after = self.url_open(
            "/oauth/introspect",
            data={"token": payload["access_token"], "client_id": "http-client"},
            headers={"Authorization": f"Basic {basic}"},
            allow_redirects=False,
        )
        self.assertFalse(introspect_after.json()["active"])

        # Different client cannot introspect
        self.env["auth_oidc.client"].create(
            {
                "name": "Forbidden",
                "client_id": "forbidden-client",
                "client_secret": "forbid",
                "redirect_uris": "https://other.local/callback",
                "is_confidential": True,
            }
        )
        bad_basic = base64.b64encode(b"forbidden-client:forbid").decode()
        denied_response = self.url_open(
            "/oauth/introspect",
            data={"token": payload["access_token"], "client_id": "forbidden-client"},
            headers={"Authorization": f"Basic {bad_basic}"},
            allow_redirects=False,
        )
        self.assertFalse(denied_response.json()["active"])

    def test_all_scopes_claims_in_id_token_and_userinfo(self):
        # Exercises every scope-to-claim branch, so a partner/user field that a
        # new Odoo version drops surfaces here instead of as a 500 in production.
        scopes = self.env["auth_oidc.scope"].search([])
        self.assertGreaterEqual(len(scopes), 8)
        self.client.write({"allowed_scopes": [(6, 0, scopes.ids)]})
        self.env["auth_oidc.consent"].search([("client_id", "=", self.client.id)]).write(
            {"scope_ids": [(6, 0, scopes.ids)]}
        )
        admin = self.env.ref("base.user_admin")
        admin.partner_id.commercial_partner_id.write(
            {
                "phone": "+49 9971 9951004", "street": "Teststr. 1", "city": "Cham", "zip": "93413", "ref": "K-1",
                "is_company": True,
            }
        )
        self.authenticate("admin", "admin")
        params = self._authorize_and_get_code(scope="%20".join(scopes.mapped("name")))
        self.assertIn("code", params)
        token_response = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": params["code"][0],
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        )
        self.assertEqual(token_response.status_code, 200)
        payload = token_response.json()
        segment = payload["id_token"].split(".")[1]
        id_claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
        userinfo_response = self.url_open(
            "/oauth/userinfo",
            headers={"Authorization": f"Bearer {payload['access_token']}"},
            allow_redirects=False,
        )
        self.assertEqual(userinfo_response.status_code, 200)
        for claims in (id_claims, userinfo_response.json()):
            self.assertEqual(claims["phone"], "+49 9971 9951004")
            self.assertEqual(claims["street"], "Teststr. 1")
            self.assertEqual(claims["city"], "Cham")
            self.assertEqual(claims["zip"], "93413")
            self.assertEqual(claims["partner_ref"], "K-1")
            self.assertEqual(claims["company_id"], admin.partner_id.commercial_partner_id.id)
            self.assertIn("base.group_system", claims["groups"])
            self.assertIn("base.group_user", claims["groups"], "implied groups are listed")
            self.assertEqual(claims["groups"], sorted(claims["groups"]))
            self.assertIn("lang", claims)
            # The login "admin" is no address, and the contact's e-mail is never emitted.
            self.assertNotIn("email", claims)
            self.assertNotIn("email_verified", claims)

    def test_company_claims_only_for_a_contact_with_a_company(self):
        scope_org = self.env["auth_oidc.scope"].search([("name", "=", "org")], limit=1)
        self.client.write(
            {"auto_consent": True, "allowed_scopes": [(6, 0, (self.scope_openid | scope_org).ids)]}
        )
        person = new_test_user(self.env, login="oidc_person", groups="base.group_user")
        company = self.env["res.partner"].create({"name": "Kanal GmbH", "is_company": True, "vat": "DE123456789"})
        self.authenticate("oidc_person", "oidc_person")

        def claim_sets():
            code = self._authorize_and_get_code(scope="openid%20org")["code"][0]
            payload = self.url_open(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code", "code": code, "client_id": "http-client",
                    "redirect_uri": "https://app.local/callback", "code_verifier": VALID_VERIFIER,
                },
                allow_redirects=False,
            ).json()
            segment = payload["id_token"].split(".")[1]
            userinfo = self.url_open(
                "/oauth/userinfo",
                headers={"Authorization": f"Bearer {payload['access_token']}"},
                allow_redirects=False,
            )
            return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))), userinfo.json()

        # A person without a company is no company, whatever the name says.
        self.assertFalse(person.partner_id.is_company)
        self.assertEqual(person.partner_id.commercial_partner_id, person.partner_id)
        for claims in claim_sets():
            self.assertEqual(claims["partner_id"], person.partner_id.id)
            self.assertFalse([name for name in claims if name.startswith("company_")], claims)

        # A contact person of a company reports that company.
        person.partner_id.parent_id = company
        for claims in claim_sets():
            self.assertEqual(claims["partner_id"], person.partner_id.id)
            self.assertEqual(claims["company_id"], company.id)
            self.assertEqual(claims["company_name"], "Kanal GmbH")
            self.assertEqual(claims["company_vat"], "DE123456789")

        # A user whose own contact is the company reports itself.
        person.partner_id.write({"parent_id": False, "is_company": True})
        for claims in claim_sets():
            self.assertEqual(claims["company_id"], person.partner_id.id)

    def test_pkce_is_required_for_confidential_clients_too(self):
        self.env["auth_oidc.client"].create(
            {
                "name": "Server App",
                "client_id": "server-app",
                "client_secret": "server-secret",
                "redirect_uris": "https://server.local/callback",
                "is_confidential": True,
                "auto_consent": True,
                "allowed_scopes": [(6, 0, self.scope_openid.ids)],
            }
        )
        self.authenticate("admin", "admin")
        url = (
            "/oauth/authorize?response_type=code&client_id=server-app"
            "&redirect_uri=https%3A%2F%2Fserver.local%2Fcallback&scope=openid&state=abc"
        )
        refused = self.url_open(url, allow_redirects=False)
        self.assertEqual(refused.status_code, 303)
        self.assertTrue(refused.headers["Location"].startswith("https://server.local/callback?"))
        params = parse_qs(urlparse(refused.headers["Location"]).query)
        self.assertEqual(params["error"], ["invalid_request"])
        self.assertEqual(params["state"], ["abc"])
        self.assertNotIn("code", params)

        granted = self.url_open(
            f"{url}&code_challenge={_challenge_s256(VALID_VERIFIER)}&code_challenge_method=S256",
            allow_redirects=False,
        )
        code = parse_qs(urlparse(granted.headers["Location"]).query)["code"][0]
        basic = base64.b64encode(b"server-app:server-secret").decode()
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://server.local/callback",
        }
        # The client secret alone does not redeem the code.
        without_verifier = self.url_open(
            "/oauth/token", data=data, headers={"Authorization": f"Basic {basic}"}, allow_redirects=False
        )
        self.assertEqual(without_verifier.status_code, 400)
        self.assertEqual(without_verifier.json()["error"], "invalid_grant")
        with_verifier = self.url_open(
            "/oauth/token",
            data=dict(data, code_verifier=VALID_VERIFIER),
            headers={"Authorization": f"Basic {basic}"},
            allow_redirects=False,
        )
        self.assertEqual(with_verifier.status_code, 200)
        self.assertIn("id_token", with_verifier.json())

    def test_portal_user_refused_unless_client_allows(self):
        new_test_user(self.env, login="oidc_portal_http", groups="base.group_portal")
        self.authenticate("oidc_portal_http", "oidc_portal_http")
        url = (
            "/oauth/authorize?response_type=code&client_id=http-client"
            "&redirect_uri=https%3A%2F%2Fapp.local%2Fcallback&scope=openid%20email"
            f"&code_challenge={_challenge_s256(VALID_VERIFIER)}&code_challenge_method=S256&state=abc"
        )
        response = self.url_open(url, allow_redirects=False)
        self.assertEqual(response.status_code, 303)
        params = parse_qs(urlparse(response.headers["Location"]).query)
        self.assertEqual(params["error"], ["access_denied"])
        self.assertEqual(params["state"], ["abc"])
        self.assertNotIn("code", params)
        self.assertTrue(
            self.env["auth_oidc.event"].search(
                [("event_type", "=", "access_denied"), ("client_id", "=", self.client.id)]
            )
        )
        # Opened up for portal users, the same request reaches the consent page.
        self.client.access_mode = "all"
        response = self.url_open(url, allow_redirects=False)
        self.assertEqual(response.status_code, 200)
        self.assertIn("HTTP Client", response.text)

    def test_code_not_redeemable_after_access_was_withdrawn(self):
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        group = self.env["res.groups"].create({"name": "OIDC Nobody"})
        self.client.write({"access_mode": "groups", "access_group_ids": [(6, 0, group.ids)]})
        response = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "invalid_grant")

    def test_userinfo_and_introspection_refuse_a_user_without_access(self):
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        payload = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        ).json()
        bearer = {"Authorization": f"Bearer {payload['access_token']}"}
        self.assertEqual(self.url_open("/oauth/userinfo", headers=bearer).status_code, 200)
        group = self.env["res.groups"].create({"name": "OIDC Nobody"})
        self.client.write({"access_mode": "groups", "access_group_ids": [(6, 0, group.ids)]})
        self.assertEqual(self.url_open("/oauth/userinfo", headers=bearer).status_code, 401)
        introspection = self.url_open(
            "/oauth/introspect",
            data={"token": payload["access_token"], "client_id": "http-client"},
            allow_redirects=False,
        ).json()
        self.assertFalse(introspection["active"])

    def test_revoke_answers_200_and_logs_the_event(self):
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        payload = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        ).json()
        response = self.url_open(
            "/oauth/revoke", data={"token": payload["access_token"], "client_id": "http-client"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(self.env["auth_oidc.token"].validate_access_token(payload["access_token"]))
        event = self.env["auth_oidc.event"].search(
            [("event_type", "=", "token_revoked"), ("client_id", "=", self.client.id)], limit=1
        )
        self.assertEqual(event.user_id, self.env.ref("base.user_admin"))
        # RFC 7009: an unknown token is not an error either.
        again = self.url_open(
            "/oauth/revoke", data={"token": payload["access_token"], "client_id": "http-client"},
        )
        self.assertEqual(again.status_code, 200)

    def test_refresh_returns_new_tokens_and_an_id_token(self):
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        first = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        ).json()
        response = self.url_open(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": first["refresh_token"], "client_id": "http-client"},
            allow_redirects=False,
        )
        self.assertEqual(response.status_code, 200)
        second = response.json()
        self.assertNotEqual(second["access_token"], first["access_token"])
        self.assertNotEqual(second["refresh_token"], first["refresh_token"])
        segment = second["id_token"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
        self.assertEqual(claims["sub"], str(self.env.ref("base.user_admin").id))
        self.assertNotIn("nonce", claims)

    def _token_request(self, **data):
        return self.url_open("/oauth/token", data=dict(data, client_id="http-client"), allow_redirects=False)

    def test_reused_refresh_token_ends_the_sign_in(self):
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        first = self._token_request(
            grant_type="authorization_code", code=code,
            redirect_uri="https://app.local/callback", code_verifier=VALID_VERIFIER,
        ).json()
        tokens = self.env["auth_oidc.token"].search([("client_id", "=", self.client.id)])
        self.assertEqual(len(tokens), 2)
        self.assertEqual(len(set(tokens.mapped("grant_id"))), 1, "access and refresh token share one sign-in")
        second = self._token_request(grant_type="refresh_token", refresh_token=first["refresh_token"]).json()
        self.assertIn("access_token", second)
        # The exchanged token is no longer active ...
        introspection = self.url_open(
            "/oauth/introspect", data={"token": first["refresh_token"], "client_id": "http-client"},
        ).json()
        self.assertFalse(introspection["active"])
        # ... and using it again later revokes what was issued since.
        self.env["auth_oidc.token"].search([("rotated_at", "!=", False)]).rotated_at = (
            datetime.utcnow() - timedelta(minutes=1)
        )
        replay = self._token_request(grant_type="refresh_token", refresh_token=first["refresh_token"])
        self.assertEqual(replay.status_code, 400)
        self.assertEqual(replay.json()["error"], "invalid_grant")
        bearer = {"Authorization": f"Bearer {second['access_token']}"}
        self.assertEqual(self.url_open("/oauth/userinfo", headers=bearer).status_code, 401)
        again = self._token_request(grant_type="refresh_token", refresh_token=second["refresh_token"])
        self.assertEqual(again.status_code, 400)

    def test_rate_limit_buckets_are_per_address_and_client(self):
        buckets = self.env["auth_oidc.rate_limit"]
        self._token_request(grant_type="unsupported")
        self.assertTrue(buckets.search([("key", "=like", "token:%:http-client")]))
        # A client ID nobody registered does not get a bucket of its own.
        self.url_open("/oauth/token", data={"grant_type": "x", "client_id": "made-up"}, allow_redirects=False)
        self.assertFalse(buckets.search([("key", "like", "made-up")]))
        self.assertEqual(len(buckets.search([("key", "=like", "token:%")])), 2)

    def test_rate_limit_answers_429_over_the_limit(self):
        self.env["ir.config_parameter"].sudo().set_str("odoo_oidc.rate_limit.token.limit", "2")
        codes = [self._token_request(grant_type="unsupported").status_code for _ in range(3)]
        self.assertEqual(codes, [400, 400, 429])

    def test_rate_limit_window_starts_again_in_the_same_bucket(self):
        buckets = self.env["auth_oidc.rate_limit"]
        self.assertEqual(buckets.register_hit("test:window", 1, 60), (True, 0))
        allowed, retry_after = buckets.register_hit("test:window", 1, 60)
        self.assertFalse(allowed)
        self.assertTrue(1 <= retry_after <= 60)
        later = fields.Datetime.now() + timedelta(seconds=61)
        with patch.object(fields.Datetime, "now", return_value=later):
            self.assertEqual(buckets.register_hit("test:window", 1, 60), (True, 0))
        self.assertEqual(len(buckets.search([("key", "=", "test:window")])), 1)

    def _code_exchange(self):
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        return self._token_request(
            grant_type="authorization_code", code=code,
            redirect_uri="https://app.local/callback", code_verifier=VALID_VERIFIER,
        )

    def _jwks_key(self, token):
        import jwt

        kid = jwt.get_unverified_header(token)["kid"]
        jwks = self.url_open("/.well-known/jwks.json").json()["keys"]
        return jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(next(k for k in jwks if k["kid"] == kid)))

    def test_access_token_stays_opaque_by_default(self):
        payload = self._code_exchange().json()
        self.assertEqual(self.client.access_token_format, "opaque")
        self.assertEqual(payload["access_token"].count("."), 0)

    def test_jwt_access_token_is_for_the_api_not_the_client(self):
        import jwt

        self.client.write({"access_token_format": "jwt", "access_token_audience": "https://api.app.local"})
        issuer = self._discovery()["issuer"]
        payload = self._code_exchange().json()
        access, id_token = payload["access_token"], payload["id_token"]
        self.assertEqual(jwt.get_unverified_header(access)["typ"], "at+jwt")
        claims = jwt.decode(
            access, key=self._jwks_key(access), algorithms=["RS256"],
            audience="https://api.app.local", issuer=issuer,
        )
        self.assertEqual(claims["sub"], str(self.env.ref("base.user_admin").id))
        self.assertEqual(claims["client_id"], "http-client")
        self.assertEqual(set(claims["scope"].split()), {"openid", "email"})
        self.assertTrue(claims["jti"])
        self.assertLessEqual(claims["exp"] - claims["iat"], 3600)
        self.assertNotIn("email", claims)
        # An API checking the audience rejects the ID token, and the client
        # rejects the access token where it expects an ID token.
        with self.assertRaises(jwt.InvalidAudienceError):
            jwt.decode(id_token, key=self._jwks_key(id_token), algorithms=["RS256"], audience="https://api.app.local")
        with self.assertRaises(jwt.InvalidAudienceError):
            jwt.decode(access, key=self._jwks_key(access), algorithms=["RS256"], audience="http-client")
        self.assertNotEqual(jwt.get_unverified_header(id_token).get("typ"), "at+jwt")

    def test_jwt_access_token_is_stored_hashed_and_works_like_an_opaque_one(self):
        self.client.write({"access_token_format": "jwt", "access_token_audience": "https://api.app.local"})
        payload = self._code_exchange().json()
        access = payload["access_token"]
        tokens = self.env["auth_oidc.token"]
        record = tokens.search([("client_id", "=", self.client.id), ("token_type", "=", "access")])
        self.assertEqual(record.token, hashlib.sha256(access.encode()).hexdigest())
        self.assertFalse(tokens.search([("token", "=", access)]))
        bearer = {"Authorization": f"Bearer {access}"}
        self.assertEqual(self.url_open("/oauth/userinfo", headers=bearer).status_code, 200)
        introspection = self.url_open(
            "/oauth/introspect", data={"token": access, "client_id": "http-client"},
        ).json()
        self.assertTrue(introspection["active"])
        # The ID token is not an access token.
        id_bearer = {"Authorization": f"Bearer {payload['id_token']}"}
        self.assertEqual(self.url_open("/oauth/userinfo", headers=id_bearer).status_code, 401)
        # Revocation takes effect at Odoo's own endpoints at once.
        self.url_open("/oauth/revoke", data={"token": access, "client_id": "http-client"})
        self.assertEqual(self.url_open("/oauth/userinfo", headers=bearer).status_code, 401)
        # A refresh yields a JWT again.
        refreshed = self._token_request(grant_type="refresh_token", refresh_token=payload["refresh_token"]).json()
        self.assertEqual(refreshed["access_token"].count("."), 2)

    def test_jwt_access_token_lists_groups_when_the_scope_is_granted(self):
        import jwt

        scope_groups = self.env["auth_oidc.scope"].search([("name", "=", "groups")])
        scopes = self.scope_openid | scope_groups
        self.client.write(
            {
                "access_token_format": "jwt",
                "access_token_audience": "https://api.app.local",
                "allowed_scopes": [(6, 0, scopes.ids)],
            }
        )
        self.env["auth_oidc.consent"].search([("client_id", "=", self.client.id)]).write(
            {"scope_ids": [(6, 0, scopes.ids)]}
        )
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code(scope="openid%20groups")["code"][0]
        access = self._token_request(
            grant_type="authorization_code", code=code,
            redirect_uri="https://app.local/callback", code_verifier=VALID_VERIFIER,
        ).json()["access_token"]
        claims = jwt.decode(access, options={"verify_signature": False})
        self.assertIn("base.group_system", claims["groups"])

    @mute_logger("odoo.addons.odoo_oidc_provider.controllers.main")
    def test_jwt_access_token_without_signing_key_keeps_the_code(self):
        self.client.write({"access_token_format": "jwt", "access_token_audience": "https://api.app.local"})
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        keys = self.env["auth_oidc.key"].search([])
        keys.write({"active": False})
        request = {
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "https://app.local/callback", "code_verifier": VALID_VERIFIER,
        }
        response = self._token_request(**request)
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"error": "server_error"})
        self.assertFalse(self.env["auth_oidc.authorization_code"].find_by_code(code).used)
        keys.write({"active": True})
        self.assertEqual(self._token_request(**request).status_code, 200)

    def test_access_token_audience_is_no_client_id(self):
        # A JWT access token with a client ID as aud reads like an ID token for that client.
        other = self.env["auth_oidc.client"].create({
            "name": "Other", "client_id": "other-app", "redirect_uris": "https://other.local/cb",
            "is_confidential": False,
        })
        for audience in ("other-app", " other-app ", "http-client"):
            with self.assertRaises(ValidationError):
                self.client.write({"access_token_format": "jwt", "access_token_audience": audience})
        self.client.write({"access_token_format": "jwt", "access_token_audience": "https://api.app.local"})
        with self.assertRaises(ValidationError):
            other.client_id = "https://api.app.local"
        other.active = False
        with self.assertRaises(ValidationError):
            self.client.access_token_audience = "other-app"

    def test_jwt_access_tokens_need_an_audience(self):
        with self.assertRaises(ValidationError):
            self.client.access_token_format = "jwt"

    def _sign_in(self, seconds_ago=0):
        """The administrator's browser session, signed in ``seconds_ago``, as
        the login form leaves it."""
        signed_in = int(time.time()) - seconds_ago
        self.authenticate(
            "admin", "admin", session_extra={SESSION_AUTH_TIME: signed_in, SESSION_AUTH_AMR: ["pwd"]}
        )
        return signed_in

    def _authorize_url(self, extra=""):
        return (
            "/oauth/authorize?response_type=code&client_id=http-client"
            "&redirect_uri=https%3A%2F%2Fapp.local%2Fcallback&scope=openid%20email"
            f"&code_challenge={_challenge_s256(VALID_VERIFIER)}&code_challenge_method=S256&state=abc{extra}"
        )

    def _authorize(self, extra=""):
        return self.url_open(self._authorize_url(extra), allow_redirects=False)

    def _answer_sign_in_page(self, extra, decision):
        """Submit the sign-in-again page of an authorize request as the browser does."""
        # Odoo 20 has HttpCase.csrf_token(); before that the token comes from http.Request.
        csrf_token = self.csrf_token() if hasattr(self, "csrf_token") else http.Request.csrf_token(self)
        data = dict(parse_qsl(urlparse(self._authorize_url(extra)).query), decision=decision, csrf_token=csrf_token)
        return self.url_open("/oauth/authorize", data=data, allow_redirects=False)

    def _demand_sign_in(self, extra):
        """An authorize request that demands a new sign-in: the page asks, the
        user confirms. Returns the authorize URL the login form continues with."""
        page = self._authorize(extra)
        self.assertEqual(page.status_code, 200)
        self.assertIn("Sign in again", page.text)
        return self._assert_sent_to_login(self._answer_sign_in_page(extra, "sign_in_again"))

    def _assert_code(self, response):
        self.assertEqual(response.status_code, 303)
        params = parse_qs(urlparse(response.headers["Location"]).query)
        self.assertIn("code", params, response.headers["Location"])
        return params["code"][0]

    def _assert_sent_to_login(self, response):
        """Returns the authorize URL the login form continues with."""
        self.assertEqual(response.status_code, 303)
        location = urlparse(response.headers["Location"])
        self.assertEqual(location.path, "/web/login")
        target = parse_qs(location.query)["redirect"][0]
        self.assertTrue(target.startswith("/oauth/authorize?"))
        self.assertIn("oidc_reauth=", target)
        return target

    def _id_claims(self, payload):
        segment = payload["id_token"].split(".")[1]
        return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))

    def _exchange(self, code):
        return self._token_request(
            grant_type="authorization_code", code=code,
            redirect_uri="https://app.local/callback", code_verifier=VALID_VERIFIER,
        ).json()

    def test_auth_time_and_amr_describe_the_session(self):
        import jwt

        self.client.write({"access_token_format": "jwt", "access_token_audience": "https://api.app.local"})
        signed_in = self._sign_in(seconds_ago=7200)
        payload = self._exchange(self._assert_code(self._authorize()))
        claims = self._id_claims(payload)
        self.assertEqual(claims["auth_time"], signed_in)
        self.assertEqual(claims["amr"], ["pwd"])
        self.assertEqual(claims["acr"], "1")
        access_claims = jwt.decode(payload["access_token"], options={"verify_signature": False})
        self.assertEqual(access_claims["auth_time"], signed_in)
        self.assertEqual(access_claims["amr"], ["pwd"])
        # A refresh is not a new sign-in.
        refreshed = self._token_request(grant_type="refresh_token", refresh_token=payload["refresh_token"]).json()
        self.assertEqual(self._id_claims(refreshed)["auth_time"], signed_in)
        self.assertEqual(self._id_claims(refreshed)["amr"], ["pwd"])

    def test_amr_is_fixed_at_sign_in(self):
        # A session that signed in with the password alone stays a password
        # sign-in when two-factor authentication is set up afterwards.
        self._sign_in(seconds_ago=60)
        with patch.object(type(self.env["res.users"]), "_mfa_type", lambda self: "totp"):
            claims = self._id_claims(self._exchange(self._assert_code(self._authorize())))
        self.assertEqual(claims["amr"], ["pwd"])
        self.assertEqual(claims["acr"], "1")

    def test_no_amr_for_a_session_without_a_recorded_sign_in(self):
        self.authenticate("admin", "admin")  # a session from before amr was recorded
        claims = self._id_claims(self._exchange(self._assert_code(self._authorize())))
        self.assertNotIn("amr", claims)
        self.assertNotIn("acr", claims)

    def test_login_form_records_when_and_how_the_session_signed_in(self):
        self.authenticate(None, None)
        before = int(time.time())
        # Odoo 20 has HttpCase.csrf_token(); before that the token comes from http.Request.
        csrf_token = self.csrf_token() if hasattr(self, "csrf_token") else http.Request.csrf_token(self)
        response = self.url_open(
            "/web/login",
            data={"login": "admin", "password": "admin", "csrf_token": csrf_token},
            allow_redirects=False,
        )
        self.assertEqual(response.status_code, 303)
        # Odoo rotates the session ID on login. The test harness planted its
        # own session cookie under another domain key; drop it so that the
        # cookie the login just set is the one that gets sent.
        for cookie in [c for c in self.opener.cookies if c.name == "session_id" and c.value == self.session.sid]:
            self.opener.cookies.clear(cookie.domain, cookie.path, cookie.name)
        claims = self._id_claims(self._exchange(self._assert_code(self._authorize("&max_age=60"))))
        self.assertGreaterEqual(claims["auth_time"], before)
        self.assertLessEqual(claims["auth_time"], int(time.time()))
        self.assertEqual(claims["amr"], ["pwd"])

    def test_prompt_login_demands_a_new_sign_in(self):
        self._sign_in(seconds_ago=30)
        target = self._demand_sign_in("&prompt=login")
        # The old session is gone ...
        self.assertEqual(urlparse(self._authorize().headers["Location"]).path, "/web/login")
        # ... and after signing in again the same request goes through.
        self._sign_in(seconds_ago=-1)
        code = self._assert_code(self.url_open(target, allow_redirects=False))
        self.assertTrue(self._exchange(code)["id_token"])

    def test_a_link_demanding_a_new_sign_in_does_not_end_the_session(self):
        # Any web page can send the browser here with prompt=login or max_age=0.
        self._sign_in(seconds_ago=30)
        for extra in ("&prompt=login", "&max_age=0"):
            page = self._authorize(extra)
            self.assertEqual(page.status_code, 200)
            self.assertIn("HTTP Client", page.text)
            self._assert_code(self._authorize())

    def test_declining_to_sign_in_again(self):
        self._sign_in(seconds_ago=30)
        response = self._answer_sign_in_page("&prompt=login", "cancel")
        self.assertEqual(response.status_code, 303)
        location = urlparse(response.headers["Location"])
        self.assertEqual(location._replace(query="").geturl(), "https://app.local/callback")
        params = parse_qs(location.query)
        self.assertEqual(params["error"], ["access_denied"])
        self.assertEqual(params["state"], ["abc"])
        self._assert_code(self._authorize())

    def test_signing_in_again_needs_the_csrf_token(self):
        self._sign_in(seconds_ago=30)
        data = dict(parse_qsl(urlparse(self._authorize_url("&prompt=login")).query), decision="sign_in_again")
        with mute_logger("odoo.http"):
            response = self.url_open("/oauth/authorize", data=data, allow_redirects=False)
        self.assertEqual(response.status_code, 400)
        self._assert_code(self._authorize())

    def test_prompt_login_is_not_satisfied_by_an_older_sign_in(self):
        now = int(time.time())
        self._sign_in(seconds_ago=3600)
        self._demand_sign_in(f"&prompt=login&oidc_reauth={now - 10}")
        # A marker from long ago does not help either, whatever the session's age.
        self._sign_in(seconds_ago=700)
        self._demand_sign_in(f"&prompt=login&oidc_reauth={now - 800}")
        self._sign_in(seconds_ago=700)
        self._demand_sign_in("&prompt=login&oidc_reauth=tomorrow")

    def test_max_age(self):
        self._sign_in(seconds_ago=120)
        self._assert_code(self._authorize("&max_age=3600"))
        self._demand_sign_in("&max_age=60")
        # max_age=0 always asks, and is satisfied by the sign-in that follows.
        self._sign_in()
        target = self._demand_sign_in("&max_age=0")
        self._sign_in(seconds_ago=-1)
        self._assert_code(self.url_open(target, allow_redirects=False))

    def test_max_age_needs_a_known_sign_in_time(self):
        self.authenticate("admin", "admin")  # a session from before sign-in times were recorded
        self._assert_code(self._authorize())
        self._demand_sign_in("&max_age=86400")

    def test_max_age_must_be_a_number(self):
        self._sign_in()
        for bad in ("soon", "-1"):
            response = self._authorize(f"&max_age={bad}")
            self.assertEqual(response.status_code, 303)
            params = parse_qs(urlparse(response.headers["Location"]).query)
            self.assertEqual(params["error"], ["invalid_request"])

    def test_end_session_only_trusts_a_hint_for_the_signed_in_user(self):
        self._sign_in()
        admin_token = self._exchange(self._assert_code(self._authorize()))["id_token"]
        # Somebody else's browser opens a logout link carrying the admin's ID token.
        new_test_user(self.env, login="oidc_bystander", groups="base.group_user")
        self.authenticate("oidc_bystander", "oidc_bystander")
        for _attempt in range(2):  # still signed in the second time
            response = self.url_open(f"/oauth/end_session?id_token_hint={admin_token}", allow_redirects=False)
            self.assertEqual(response.status_code, 200)
            self.assertIn("Sign out", response.text)
        # In the admin's own session the hint ends the session without asking.
        self._sign_in()
        response = self.url_open(f"/oauth/end_session?id_token_hint={admin_token}", allow_redirects=False)
        self.assertEqual(response.json(), {"message": "Session ended"})
        self.assertEqual(urlparse(self._authorize().headers["Location"]).path, "/web/login")

    def test_end_session_revokes_the_tokens_of_that_session(self):
        token_model = self.env["auth_oidc.token"]
        admin = self.env.ref("base.user_admin")
        # The same user in another browser, signed in an hour earlier.
        self._sign_in(seconds_ago=3600)
        elsewhere = self._exchange(self._assert_code(self._authorize()))
        # Somebody else's tokens.
        bystander = new_test_user(self.env, login="oidc_other_user", groups="base.group_user")
        foreign = token_model.create_access_token(self.client, bystander, self.scope_openid)
        # This browser: tokens, one of them refreshed, and a code not yet redeemed.
        self._sign_in()
        here = self._exchange(self._assert_code(self._authorize()))
        refreshed = self._token_request(grant_type="refresh_token", refresh_token=here["refresh_token"]).json()
        pending_code = self._assert_code(self._authorize())
        self.assertEqual(self._userinfo(refreshed["access_token"]).status_code, 200)

        response = self.url_open(f"/oauth/end_session?id_token_hint={here['id_token']}", allow_redirects=False)
        self.assertEqual(response.json(), {"message": "Session ended"})

        self.assertEqual(self._userinfo(refreshed["access_token"]).status_code, 401)
        self.assertEqual(self._userinfo(here["access_token"]).status_code, 401)
        refused = self._token_request(grant_type="refresh_token", refresh_token=refreshed["refresh_token"])
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(refused.json()["error"], "invalid_grant")
        self.assertEqual(
            self._token_request(
                grant_type="authorization_code", code=pending_code,
                redirect_uri="https://app.local/callback", code_verifier=VALID_VERIFIER,
            ).status_code,
            400,
        )
        # The other browser and the other user keep working.
        self.assertEqual(self._userinfo(elsewhere["access_token"]).status_code, 200)
        self.assertEqual(
            self._token_request(grant_type="refresh_token", refresh_token=elsewhere["refresh_token"]).status_code,
            200,
        )
        self.assertTrue(foreign.exists())
        event = self.env["auth_oidc.event"].search(
            [("event_type", "=", "session_ended"), ("user_id", "=", admin.id)], order="id desc", limit=1
        )
        self.assertIn("revoked", event.description)

    def test_client_set_to_stay_connected_survives_end_session(self):
        token_model = self.env["auth_oidc.token"]
        admin = self.env.ref("base.user_admin")
        self._sign_in()
        first = self._exchange(self._assert_code(self._authorize()))
        signed_in_at = token_model.search([("token", "=", token_model._hash_token(first["access_token"]))]).auth_time
        self.assertTrue(signed_in_at)
        archived = self.env["auth_oidc.client"].create({
            "name": "Archived", "client_id": "archived-client", "redirect_uris": "https://old.local/callback",
            "active": False,
        })
        leftover = token_model.create_access_token(archived, admin, self.scope_openid, auth_time=signed_in_at)
        pending_code = self._assert_code(self._authorize())
        self.client.keep_tokens_on_logout = True
        # A client from before the option existed has no value in the column.
        self.env.flush_all()
        self.env.cr.execute("UPDATE auth_oidc_client SET keep_tokens_on_logout = NULL WHERE id = %s", [archived.id])
        self.env.invalidate_all()

        self.url_open(f"/oauth/end_session?id_token_hint={first['id_token']}", allow_redirects=False)
        self.assertEqual(self._userinfo(first["access_token"]).status_code, 200)
        self.assertFalse(leftover.exists())
        # A sign-in that was under way can be completed.
        self.assertIn("access_token", self._exchange(pending_code))
        # It stays connected after a refresh, until the password changes.
        second = self._token_request(grant_type="refresh_token", refresh_token=first["refresh_token"]).json()
        self.assertEqual(self._userinfo(second["access_token"]).status_code, 200)
        admin.password = "another-password"
        self.assertEqual(self._userinfo(second["access_token"]).status_code, 401)

    def test_end_session_without_a_sign_in_time_revokes_nothing(self):
        # A session from before the sign-in time was recorded: its tokens
        # cannot be told apart from the user's other tokens.
        self.authenticate("admin", "admin")
        tokens = self._exchange(self._assert_code(self._authorize()))
        response = self.url_open(f"/oauth/end_session?id_token_hint={tokens['id_token']}", allow_redirects=False)
        self.assertEqual(response.json(), {"message": "Session ended"})
        self.assertEqual(self._userinfo(tokens["access_token"]).status_code, 200)

    def _userinfo(self, access_token):
        return self.url_open(
            "/oauth/userinfo", headers={"Authorization": f"Bearer {access_token}"}, allow_redirects=False
        )

    def test_no_grant_is_spent_while_no_id_token_can_be_signed(self):
        """Without a signing key the application gets server_error, and its
        code and refresh token still work once the key is back."""
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        exchange = {
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "https://app.local/callback", "code_verifier": VALID_VERIFIER,
        }
        keys = self.env["auth_oidc.key"].search([])
        keys.write({"active": False})
        with mute_logger("odoo.addons.odoo_oidc_provider.controllers.main"):
            refused = self._token_request(**exchange)
        self.assertEqual(refused.status_code, 500)
        self.assertEqual(refused.json(), {"error": "server_error"})
        self.assertFalse(self.env["auth_oidc.token"].search([("client_id", "=", self.client.id)]))
        keys.write({"active": True})
        issued = self._token_request(**exchange)
        self.assertEqual(issued.status_code, 200)
        self.assertIn("id_token", issued.json())

        refresh = {"grant_type": "refresh_token", "refresh_token": issued.json()["refresh_token"]}
        keys.write({"active": False})
        with mute_logger("odoo.addons.odoo_oidc_provider.controllers.main"):
            refused = self._token_request(**refresh)
        self.assertEqual(refused.status_code, 500)
        self.assertEqual(refused.json(), {"error": "server_error"})
        keys.write({"active": True})
        refreshed = self._token_request(**refresh)
        self.assertEqual(refreshed.status_code, 200)
        self.assertIn("id_token", refreshed.json())

    def test_answers_with_tokens_or_claims_are_not_cached(self):
        issued = self._code_exchange()
        self.assertEqual(issued.headers["Cache-Control"], "no-store")
        self.assertEqual(issued.headers["Pragma"], "no-cache")
        tokens = issued.json()
        self.assertEqual(self._userinfo(tokens["access_token"]).headers["Cache-Control"], "no-store")
        introspection = self.url_open(
            "/oauth/introspect", data={"token": tokens["access_token"], "client_id": "http-client"},
        )
        self.assertEqual(introspection.headers["Cache-Control"], "no-store")
        refused = self._token_request(grant_type="unsupported")
        self.assertEqual(refused.headers["Cache-Control"], "no-store")
        # The public documents may be cached.
        for path in ("/.well-known/openid-configuration", "/.well-known/jwks.json"):
            self.assertNotIn("no-store", self.url_open(path).headers.get("Cache-Control", ""))

    def test_userinfo_gives_the_login_with_the_profile_scope_only(self):
        admin = self.env.ref("base.user_admin")
        tokens = self._code_exchange().json()  # openid email
        claims = self._userinfo(tokens["access_token"]).json()
        self.assertEqual(claims["sub"], str(admin.id))
        self.assertNotIn("preferred_username", claims)
        self.assertNotIn("name", claims)

        profile = self.env["auth_oidc.scope"].search([("name", "=", "profile")], limit=1)
        self.client.write({"allowed_scopes": [(4, profile.id)]})
        self.env["auth_oidc.consent"].search([("client_id", "=", self.client.id)]).write(
            {"scope_ids": [(4, profile.id)]}
        )
        code = self._authorize_and_get_code(scope="openid%20profile")["code"][0]
        tokens = self._token_request(
            grant_type="authorization_code", code=code,
            redirect_uri="https://app.local/callback", code_verifier=VALID_VERIFIER,
        ).json()
        claims = self._userinfo(tokens["access_token"]).json()
        self.assertEqual(claims["preferred_username"], admin.login)
        self.assertEqual(claims["name"], admin.name)

    def test_disallowed_scope_returns_invalid_scope(self):
        self.authenticate("admin", "admin")
        params = self._authorize_and_get_code(scope="profile")
        self.assertNotIn("code", params)
        self.assertEqual(params["error"][0], "invalid_scope")

    def test_end_session_does_not_open_redirect(self):
        # Unauthenticated request with an unregistered redirect target must
        # not be followed.
        response = self.url_open(
            "/oauth/end_session?post_logout_redirect_uri=https%3A%2F%2Fevil.example%2Fphish",
            allow_redirects=False,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["message"], "Session ended")

    def test_end_session_with_own_id_token_ends_the_session(self):
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        payload = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        ).json()
        response = self.url_open(
            "/oauth/end_session?id_token_hint=" + payload["id_token"], allow_redirects=False
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"message": "Session ended"})
        # Signed out: the authorization endpoint sends the browser to the login form.
        again = self.url_open("/oauth/authorize?response_type=code&client_id=http-client", allow_redirects=False)
        self.assertIn("/web/login", again.headers.get("Location", ""))

    def test_end_session_asks_for_confirmation(self):
        self.authenticate("admin", "admin")
        response = self.url_open("/oauth/end_session", allow_redirects=False)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Sign out", response.text)
        # The GET alone must not have ended the session.
        check = self.url_open("/oauth/end_session", allow_redirects=False)
        self.assertIn("Sign out", check.text)

    def test_consent_page_renders_client_and_custom_css(self):
        # Guards the QWeb output of the consent page (directives were renamed
        # between Odoo versions): client name, client id, scope names and the
        # custom CSS must reach the browser, the CSS unescaped.
        self.env["auth_oidc.consent"].search([("client_id", "=", self.client.id)]).unlink()
        self.client.write({"auto_consent": False, "consent_css": ".card > .card-body { color: #123456; }"})
        self.authenticate("admin", "admin")
        challenge = _challenge_s256(VALID_VERIFIER)
        response = self.url_open(
            "/oauth/authorize?response_type=code&client_id=http-client"
            "&redirect_uri=https%3A%2F%2Fapp.local%2Fcallback&scope=openid%20email"
            f"&code_challenge={challenge}&code_challenge_method=S256&state=abc",
            allow_redirects=False,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("HTTP Client", response.text)
        self.assertIn("<code>http-client</code>", response.text)
        self.assertIn(">openid</span>", response.text)
        self.assertIn(".card > .card-body { color: #123456; }", response.text)

    def test_pages_that_act_on_a_click_refuse_to_be_framed(self):
        self.env["auth_oidc.consent"].search([("client_id", "=", self.client.id)]).unlink()
        self.client.auto_consent = False
        self._sign_in(seconds_ago=30)
        pages = {
            "consent": self._authorize(),
            "sign in again": self._authorize("&prompt=login"),
            "sign out": self.url_open("/oauth/end_session", allow_redirects=False),
        }
        for name, response in pages.items():
            with self.subTest(page=name):
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
                self.assertEqual(response.headers.get("Content-Security-Policy"), "frame-ancestors 'none'")

    def test_pages_bring_a_stylesheet(self):
        # web.layout loads none: without the assets the pages are bare text.
        self.env["auth_oidc.consent"].search([("client_id", "=", self.client.id)]).unlink()
        self.client.auto_consent = False
        self._sign_in(seconds_ago=30)
        pages = {
            "consent": self._authorize(),
            "sign in again": self._authorize("&prompt=login"),
            "sign out": self.url_open("/oauth/end_session", allow_redirects=False),
        }
        for name, response in pages.items():
            with self.subTest(page=name):
                self.assertRegex(response.text, r'<link[^>]+web\.assets_frontend[^>]*\.css')

    def test_logout_confirmation_shows_client_name(self):
        self.authenticate("admin", "admin")
        response = self.url_open("/oauth/end_session?client_id=http-client", allow_redirects=False)
        self.assertEqual(response.status_code, 200)
        self.assertIn("HTTP Client", response.text)

    def test_cors_exact_origin_only(self):
        registered_origin = "https://app.local"
        response = self.url_open(
            "/oauth/token",
            data={"grant_type": "unsupported"},
            headers={"Origin": registered_origin},
            allow_redirects=False,
        )
        self.assertEqual(
            response.headers.get("Access-Control-Allow-Origin"), registered_origin
        )
        self.assertFalse(response.headers.get("Access-Control-Allow-Credentials"))
        # Subdomains of a registered origin are no longer allowed.
        response = self.url_open(
            "/oauth/token",
            data={"grant_type": "unsupported"},
            headers={"Origin": "https://sub.app.local"},
            allow_redirects=False,
        )
        self.assertFalse(response.headers.get("Access-Control-Allow-Origin"))

    def test_resource_must_be_the_audience_of_the_client(self):
        """RFC 8707: tokens are only issued for the API the client is registered for."""
        self._sign_in()
        own, foreign = "&resource=https%3A%2F%2Fapi.test%2Fmcp", "&resource=https%3A%2F%2Fother.test%2Fmcp"
        # Without an audience there is nothing to compare with.
        self._assert_code(self._authorize(foreign))

        self.client.access_token_audience = "https://api.test/mcp"
        for extra in (foreign, own + foreign):
            refused = self._authorize(extra)
            self.assertEqual(refused.status_code, 303)
            self.assertIn("error=invalid_target", refused.headers["Location"])
        self._assert_code(self._authorize())
        self._assert_code(self._authorize(own + "%2F"))
        code = self._assert_code(self._authorize(own))
        exchange = {
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "https://app.local/callback", "code_verifier": VALID_VERIFIER,
        }
        refused = self._token_request(resource="https://other.test/mcp", **exchange)
        self.assertEqual((refused.status_code, refused.json()["error"]), (400, "invalid_target"))
        # The code was not spent on the refusal.
        tokens = self._token_request(resource="https://api.test/mcp", **exchange).json()
        self.assertIn("access_token", tokens)
        refused = self._token_request(
            grant_type="refresh_token", refresh_token=tokens["refresh_token"], resource="https://other.test/mcp",
        )
        self.assertEqual(refused.json()["error"], "invalid_target")
        refreshed = self._token_request(
            grant_type="refresh_token", refresh_token=tokens["refresh_token"], resource="https://api.test/mcp",
        )
        self.assertEqual(refreshed.status_code, 200)

    def test_metadata_is_served_under_the_oauth_name_as_well(self):
        response = self.url_open("/.well-known/oauth-authorization-server")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), self._discovery())
        self.assertEqual(response.headers["Access-Control-Allow-Origin"], "*")

    def _discovery(self):
        response = self.url_open("/.well-known/openid-configuration")
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_discovery_uses_configured_issuer_consistently(self):
        # Discovery §4.3: published issuer must equal what clients configured, and
        # every advertised endpoint must live under it — regardless of web.base.url.
        icp = self.env["ir.config_parameter"].sudo()
        icp.set_str("odoo_oidc.issuer", "https://idp.test")
        icp.set_str("web.base.url", "http://rewritten-by-admin-login.test")
        doc = self._discovery()
        self.assertEqual(doc["issuer"], "https://idp.test")
        for key in (
            "authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint",
            "end_session_endpoint", "revocation_endpoint", "introspection_endpoint",
        ):
            self.assertTrue(doc[key].startswith("https://idp.test/"), f"{key} = {doc[key]}")

    def test_discovery_falls_back_to_web_base_url(self):
        icp = self.env["ir.config_parameter"].sudo()
        icp.set_str("odoo_oidc.issuer", False)
        icp.set_str("web.base.url", "https://fallback.test")
        doc = self._discovery()
        self.assertEqual(doc["issuer"], "https://fallback.test")
        self.assertEqual(doc["token_endpoint"], "https://fallback.test/oauth/token")

    def test_id_token_iss_matches_configured_issuer(self):
        # OIDC Core §2 + Discovery §4.3: the iss claim must be the same value the
        # discovery document publishes, so relying parties can validate it.
        self.env["ir.config_parameter"].sudo().set_str("odoo_oidc.issuer", "https://idp.test")
        self.authenticate("admin", "admin")
        code = self._authorize_and_get_code()["code"][0]
        payload = self.url_open(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.local/callback",
                "code_verifier": VALID_VERIFIER,
                "client_id": "http-client",
            },
            allow_redirects=False,
        ).json()
        claims_b64 = payload["id_token"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(claims_b64 + "=" * (-len(claims_b64) % 4)))
        self.assertEqual(claims["iss"], "https://idp.test")
        self.assertEqual(claims["iss"], self._discovery()["issuer"])
