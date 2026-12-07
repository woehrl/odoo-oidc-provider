"""Raw client secrets must not stay in the database.

- The dialog that shows a newly generated client secret used to keep it in its
  own (transient) table until Odoo's vacuum removed the row, and so in every
  backup taken in between. The field is no longer stored; the column goes,
  with whatever is still in it.
- Client secrets from before they were hashed were only hashed on their next
  use. The remaining ones are hashed now.
"""

from odoo.addons.odoo_oidc_provider.models.oauth_client import SECRET_HASH_PREFIX, _hash_secret


def migrate(cr, version):
    if not version:
        return
    cr.execute("ALTER TABLE auth_oidc_secret_reveal DROP COLUMN IF EXISTS secret")
    cr.execute(
        "SELECT id, client_secret FROM auth_oidc_client"
        " WHERE client_secret IS NOT NULL AND client_secret != '' AND left(client_secret, %s) != %s",
        [len(SECRET_HASH_PREFIX), SECRET_HASH_PREFIX],
    )
    for client_id, secret in cr.fetchall():
        cr.execute("UPDATE auth_oidc_client SET client_secret = %s WHERE id = %s", [_hash_secret(secret), client_id])
