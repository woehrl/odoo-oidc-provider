# Example: a single-page application

The application runs at `https://example-app.test` and uses the redirect URI
`https://example-app.test/auth/callback`.

## 1. Register the client in Odoo

*Settings → OIDC Provider → Configuration → Clients*:

- Client ID: `example-web`
- Confidential: off (public client: PKCE, no client secret)
- Redirect URIs: `https://example-app.test/auth/callback`
- Allowed Scopes: `openid`, `profile`, `email`

The origin of the redirect URI (`https://example-app.test`) is also the origin
the token, userinfo, introspection and revocation endpoints accept CORS
requests from.

## 2. With a library (`openid-client` 5.x)

```ts
const issuer = await Issuer.discover('https://<your-odoo-host>/.well-known/openid-configuration');
const client = new issuer.Client({
  client_id: 'example-web',
  token_endpoint_auth_method: 'none',
});
const codeVerifier = generators.codeVerifier();
const codeChallenge = generators.codeChallenge(codeVerifier);
const authUrl = client.authorizationUrl({
  redirect_uri: 'https://example-app.test/auth/callback',
  scope: 'openid profile email',
  code_challenge: codeChallenge,
  code_challenge_method: 'S256',
  response_type: 'code',
});
// Redirect the user to authUrl
```

Token exchange in the callback:

```ts
const params = client.callbackParams(requestUrl);
const tokenSet = await client.callback('https://example-app.test/auth/callback', params, {
  code_verifier: codeVerifier,
});
// tokenSet.id_token (JWT), tokenSet.access_token, tokenSet.refresh_token
```

Userinfo:

```ts
const userinfo = await client.userinfo(tokenSet.access_token as string);
```

## 3. Without a library

1. Redirect the user to
   `/oauth/authorize?response_type=code&client_id=example-web&redirect_uri=…&scope=openid%20profile%20email&state=…&code_challenge=<S256>&code_challenge_method=S256`.
2. In the callback, POST `grant_type=authorization_code`, `code`,
   `code_verifier`, `redirect_uri` and `client_id` to `/oauth/token`.
3. Call `/oauth/userinfo` with `Authorization: Bearer <access_token>`.

Refresh tokens are rotated on every use: always keep the newest one. Presenting
an exchanged refresh token again more than 10 seconds later ends the whole
sign-in (see `docs/security.md`).
