# Scopes and Claims

This document describes the scopes supported by this OIDC provider and the
claims they add to ID Tokens and the Userinfo response.

## How scopes are filtered

Requested scopes are filtered to the client’s Allowed Scopes. If the client
has no Allowed Scopes configured, requests are denied unless the system
parameter `odoo_oidc.allow_all_scopes_when_unset` is explicitly enabled.

## Always included claims

ID Token (when `openid` is granted):
- `iss`, `sub`, `aud`, `iat`, `exp`, `auth_time`, `azp`
- `amr`, `acr` (when the sign-in method is known, see `docs/security.md`)
- `nonce` (only if provided in the authorize request)
- `user_type` (`public`, `portal`, or `internal`)
- `at_hash` (when an access token is present during ID Token creation)

Userinfo:
- `sub`
- `user_type` (`public`, `portal`, or `internal`)

## Scope-specific claims

| Scope | ID Token claims | Userinfo claims |
| --- | --- | --- |
| `openid` | Enables ID Token issuance; no additional claims by itself. | No additional claims. |
| `profile` | `name` | `name`, `preferred_username` (the login) |
| `email` | `email` (the login), `email_verified` | Same as ID Token |
| `org` | `company_id`, `company_name`, `company_vat`, `company_registry`, `company_country`, `company_city`, `company_zip`, `company_street`, `company_street2`, `company_phone`, `partner_id`, `partner_ref` | Same as ID Token |
| `groups` | `groups` (list of group external IDs, e.g. `base.group_system`) | `groups` |
| `address` | `street`, `street2`, `city`, `zip`, `state`, `country` | Same as ID Token |
| `phone` | `phone` | Same as ID Token |
| `preferences` | `lang`, `tz` | Same as ID Token |

Changes in the Odoo 19.0 branch compared with 18.0:

- `mobile` is no longer emitted: `res.partner.mobile` was removed in Odoo 19.0, a contact has a single `phone`.
- `company_registry` is still emitted here; Odoo 20.0 removes the field, so the `20.0` branch drops the claim.
- `groups` lists external IDs (see below), so Odoo's renaming of groups in 19.0 does not affect it; the IDs themselves (for example `base.group_system`) are unchanged.

The `email` claim:

- It is the user's **login**, not the e-mail address of the contact. Users can edit
  the contact address themselves (preferences, portal), so an application that matches
  accounts by e-mail would let one user take over another user's account.
- If the login is not an e-mail address, no `email` and no `email_verified` claim is emitted.
- `email_verified` is `true` once the user has redeemed an invitation or password-reset
  link that Odoo mailed to exactly that address. It turns `false` again when the login
  changes. Users who signed up on their own, or who existed before this version and
  have not used such a link since, are `false`.

`name` (scope `profile`) and `phone` (scope `phone`), like the address claims, are
values users can edit themselves in their preferences or the portal. They are for
display. Never use them to recognise a user or to decide what a user may do; use `sub`
or the login (`email`, `preferred_username`).

The company claims (scope `org`):

- `company_id` and the other `company_*` claims are emitted only if the user's contact
  belongs to a company: the contact is a company itself, or a contact person below
  one (since 19.0.1.7.0). `partner_id` and `partner_ref` are emitted for every user.
- A person without a company has no company claims. Before 19.0.1.7.0 the person's own
  contact was reported as the company, under a name the person can change.
- An application that assigns users to tenants by `company_id` has to handle a token
  without it, and must not create a tenant from `partner_id` instead without
  deciding that a single person may be one.

The `groups` claim:

- It lists the **external IDs** (`module.name`) of the user's groups, implied groups
  included, sorted. Find a group's external ID in developer mode under
  *Settings → Technical → External Identifiers* (model `res.groups`).
- Display names are not used: they are translated, so they would depend on the language
  a token is built in, and they can be renamed.
- A group without an external ID — typically one created in the user interface — is
  **left out**. Give it one (*External Identifiers → New*, model `res.groups`, the
  group's database ID as record ID, any module name such as `__custom__`) to have it listed.

Notes:
- Organization and address fields are sourced from the user’s commercial
  partner record when available.
- Phone fields prefer commercial partner numbers and fall back to user fields.
