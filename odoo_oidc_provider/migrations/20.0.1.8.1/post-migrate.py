"""Three help texts said the opposite of what the module does.

They were about viewing a generated client secret, who has to use S256, and
expired keys in the JWKS. An update keeps the stored translations of a view whose
English text changed, and the .po files do not replace stored values: reset the
three views to English. Odoo loads the .po files right after this script, which
fills the languages again.
"""


def migrate(cr, version):
    if not version:
        return
    cr.execute(
        """
        UPDATE ir_ui_view v
           SET arch_db = jsonb_build_object('en_US', v.arch_db -> 'en_US')
          FROM ir_model_data d
         WHERE d.module = 'odoo_oidc_provider'
           AND d.model = 'ir.ui.view'
           AND d.name IN ('view_auth_oidc_client_form', 'view_auth_oidc_key_form', 'view_auth_oidc_settings')
           AND d.res_id = v.id
           AND v.arch_db ? 'en_US'
        """
    )
