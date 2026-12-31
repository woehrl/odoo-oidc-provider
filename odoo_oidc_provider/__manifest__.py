{
    "name": "OpenID Connect Provider",
    "summary": "Sign in to other applications with your Odoo account: Odoo as OpenID Connect (OIDC) and OAuth 2.0 identity provider for single sign-on (SSO)",
    "icon": "/odoo_oidc_provider/static/description/icon.png",
    "version": "18.0.1.11.1",
    "author": "Florian Wöhrl",
    "website": "https://github.com/woehrl/odoo-oidc-provider",
    "support": "fw@woehrl.biz",
    "license": "LGPL-3",
    "category": "Authentication",
    "depends": ["base", "web", "auth_signup"],
    "external_dependencies": {
        "python": ["PyJWT", "cryptography"],
    },
    "data": [
        "security/ir.model.access.csv",
        "data/oauth_scopes.xml",
        "views/consent_templates.xml",
        "data/cron.xml",
        "views/oidc_views.xml"
    ],
    "images": ["static/description/cover.png"],
    "installable": True,
    "application": False
}
