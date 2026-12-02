"""Drop stored translations that an update would otherwise keep.

When the English text of a view changes, Odoo carries the stored value of every
other language over to the changed term if both are similar, and the .po files do
not replace a stored value during an update. The dashboard guide therefore kept
the old English sentence in every other language, and a menu name that was edited
in the database would keep the old name.

Odoo loads the .po files right after this script, which fills the languages again.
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
           AND d.name = 'view_auth_oidc_dashboard_form'
           AND d.res_id = v.id
           AND v.arch_db ? 'en_US'
        """
    )
    cr.execute(
        """
        UPDATE ir_ui_menu m
           SET name = jsonb_build_object('en_US', m.name -> 'en_US')
          FROM ir_model_data d
         WHERE d.module = 'odoo_oidc_provider'
           AND d.model = 'ir.ui.menu'
           AND d.name = 'menu_auth_oidc_settings'
           AND d.res_id = m.id
           AND m.name ? 'en_US'
        """
    )
