# @arvinpaundra/sso-sdk

## 0.2.0

### Minor Changes

- f0aa372: Follow SSO v0.8.0. `sso.accounts.lookup(subjects)` returns the current name and picture of the people who use your app, from your server (FR-8). It fails with the new `InvalidClient` or `AccountLookupFailed` errors. The `/api` client gains `changeProfile({ name })`.

## 0.1.0

### Minor Changes

- 83d3950: First release: the OpenID Connect client for app backends (sign-in with PKCE, silent sign-in, sign-out,
  back-channel logout, access token verification, userinfo, sealed transactions), the SSO's `/api` client,
  and both as Effect services.
