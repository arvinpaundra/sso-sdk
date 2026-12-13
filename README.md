# @arvinpaundra/sso-sdk

TypeScript SDK for the [arvinpaundra SSO](https://github.com/arvinpaundra/sso). Your app never needs to know
the SSO's endpoints, parameters or protocol details: it calls `signIn.start`, `signIn.complete`,
`signOut.url`, and so on.

| Entry point | For | Style |
|---|---|---|
| `@arvinpaundra/sso-sdk` | App backends: sign people in with the SSO (OpenID Connect) | Promises |
| `@arvinpaundra/sso-sdk/api` | Screens served on the SSO's own host: its JSON API (`/api/*`) | Promises |
| `@arvinpaundra/sso-sdk/effect` | Both of the above as [Effect](https://effect.website) services with typed errors | Effect |

It runs on Node ≥ 20, Bun, Deno and Cloudflare Workers.

Coding agents: read [`llm.md`](llm.md) (also shipped at `node_modules/@arvinpaundra/sso-sdk/llm.md`) for the full usage guide.

The package is published to GitHub Packages. GitHub requires a token to install from it, even when the
package is public. Create a personal access token (classic) with the `read:packages` scope, then add an
`.npmrc` to your app (Bun, npm, pnpm and Yarn all read it):

```ini
@arvinpaundra:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

```sh
export GITHUB_TOKEN=ghp_…   # the read:packages token; never commit it
bun add @arvinpaundra/sso-sdk effect
```

In GitHub Actions, give the workflow `permissions: packages: read` and set
`GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}` for the install step. A repository outside `arvinpaundra` also
needs to be granted access in the package's settings (Package settings → Manage Actions access).

`effect` (4.x) is a peer dependency, so an app that already uses Effect keeps a single copy.

## Sign people in to your app

Every app sends people to the SSO to sign in, and the SSO sends them back. Your backend needs the Client
registration from the Operator: a client id, a secret, and the registered redirect URI.

```ts
import { createSsoClient, Environment, Prompt } from "@arvinpaundra/sso-sdk"

const sso = createSsoClient({
  environment: Environment.Production, // or Environment.Development, or issuer: "http://localhost:8000"
  clientId: "billing",
  clientSecret: process.env.SSO_CLIENT_SECRET!,
  redirectUri: "https://billing.arvinpaundra.xyz/auth/callback",
  postLogoutRedirectUri: "https://billing.arvinpaundra.xyz/",
  transactionSecret: process.env.SSO_TRANSACTION_SECRET!, // ≥ 32 chars; encrypts the sign-in cookie
})
```

You can also call `createSsoClientFromEnv()` with `SSO_ENVIRONMENT` (or `SSO_ISSUER`), `SSO_CLIENT_ID`,
`SSO_CLIENT_SECRET`, `SSO_REDIRECT_URI`, and optionally `SSO_POST_LOGOUT_REDIRECT_URI`,
`SSO_TRANSACTION_SECRET` and `SSO_SCOPES` set.

**1. Start.** Redirect to the SSO, and keep the transaction in an HttpOnly cookie:

```ts
const { url, transaction } = await sso.signIn.start({ returnTo: "/invoices" })
setCookie("sso_tx", await sso.transaction.seal(transaction), { httpOnly: true, maxAge: 1800 })
return redirect(url)
```

**2. Complete** on your redirect URI:

```ts
const session = await sso.signIn.complete({ callbackUrl: request.url, transaction: cookies.sso_tx })
// session.subject  "acc_…"  – the stable id: key your users on it, never on the email
// session.name, session.email, session.picture, session.sid, session.idToken, session.accessToken
```

**Silent check.** `signIn.start({ prompt: Prompt.None })` never shows a page. If the person has an SSO
session they come back signed in; otherwise `complete` rejects with `LoginRequired`.

There are no refresh tokens: when `session.expiresAt` passes, run a silent sign-in again.

**Sign out everywhere.** With the ID token, the SSO signs out without a confirmation page:

```ts
return redirect(await sso.signOut.url({ idTokenHint: session.idToken }))
```

**Back-channel logout.** When the person signs out of any app, the SSO POSTs a logout token to the
Client's registered back-channel URI. Verify it, then end your sessions for that `sid`:

```ts
const { sid, subject, jti } = await sso.backchannel.verifyRequest(request) // a Fetch API Request
```

**APIs.** If your backend receives the SSO's access tokens, verify them with
`sso.accessToken.verify(authorizationHeader)`. To read the profile, call
`sso.userInfo(accessToken)`.

**Look up people.** To show the current name and picture of people who use your app (e.g. the authors
of shared items) when they aren't signed in, call this from your server:

```ts
const people = await sso.accounts.lookup(["acc_1", "acc_2"]) // [{ subject, name, picture }]
```

Only accounts linked to your app come back, never with an email. Others are left out without a reason.

`examples/bun-server.ts` is a complete app.

### Errors

Failures reject with typed errors. Each one is an `Error` with a `_tag`:

| `_tag` | When |
|---|---|
| `ConfigError` | invalid configuration (thrown by `createSsoClient`) |
| `DiscoveryFailed` | the SSO could not be reached |
| `LoginRequired` | silent sign-in, nobody signed in |
| `AccessDenied`, `AuthorizationFailed` | the SSO returned an OAuth error |
| `StateMismatch` | the callback is not for this sign-in |
| `TransactionInvalid` | the sign-in cookie is missing, tampered with, or older than 30 minutes |
| `TokenExchangeFailed` | the SSO refused the code (`error`, `status`) |
| `InvalidToken` | a token failed signature or claim checks |
| `UserInfoFailed` | `/userinfo` refused the token |
| `InvalidClient` | `accounts.lookup`: the SSO refused the client ID or secret |
| `AccountLookupFailed` | `accounts.lookup`: SSO unreachable or failed (`status`, `reference`) |

```ts
try { … } catch (error) {
  if (isSsoError(error) && error._tag === "LoginRequired") …
}
```

## The SSO's JSON API (`/api`)

This is for screens served on the SSO's host. The SSO refuses calls from other origins, so other apps
should redirect to the SSO instead.

```ts
import { createSsoApi, Environment, readLocation, isSsoApiError } from "@arvinpaundra/sso-sdk/api"

const api = createSsoApi({ environment: Environment.Production })
const { authRequestId, token } = readLocation() // ?auth_request_id, #token, …

const { redirect } = await api.signIn({ authRequestId, email, password })
```

| Method | Does |
|---|---|
| `signIn`, `me`, `changeProfile`, `googleOutcome`, `signOut` | sign-in, the signed-in account and its name, Google results, sign-out |
| `signUp`, `confirmEmail`, `resendConfirmation` | create an account and confirm its email |
| `requestPasswordReset`, `checkResetLink`, `resetPassword` | reset a password |

Each error is the contract's own (`InvalidCredentials`, `TooManyAttempts`, `EmailNotConfirmed`,
`AccountExists`, `LinkExpired`, …). Input that breaks the contract's rules is `InvalidInput` and is
never sent. If the SSO can't be reached, the error is `Unexpected` with an empty `reference`.

## Effect

```ts
import { Sso, SsoApiClient } from "@arvinpaundra/sso-sdk/effect"

const program = Effect.gen(function* () {
  const sso = yield* Sso
  return yield* sso.signIn.complete({ callbackUrl, transaction })
}).pipe(Effect.catchTag("LoginRequired", () => …))

program.pipe(Effect.provide(Sso.layerFromEnv)) // or Sso.layer({ … })
```

`SsoApiClient.layer({ environment })` provides the API client the same way.

## Predefined values

These are `as const` objects. You can write either form: `Prompt.None` or `"none"`.

- `Environment`: `Production`, `Development`. The issuers are in `Issuers`.
- `Prompt`: `None`, `Login`
- `Scope`: `OpenId`, `Email`, `Profile` (all three by default)
- `GoogleOutcomeTag`, `AccountState`: the values the API answers with

## Development

```sh
bun install
bun run verify          # typecheck, lint, contract check, tests, build
bun run contract:sync   # re-copy the API contract at the pinned ref
bun run contract:sync --ref v1.2.0   # move the pin to another SSO tag (or commit SHA)
```

`src/contract/` is generated from the SSO repository's `contract/` and is never edited by hand.
`contract.lock.json` pins the tag or commit it came from. CI fails if the copy was edited, or if it no
longer produces the SSO's `openapi.json`.

## Versioning and releasing

The SDK follows [semantic versioning](https://semver.org). Releases are tagged `v*.*.*`.

1. Each PR that changes behaviour adds a changeset: `bun run changeset`.
2. To release, run `bun run version`. It bumps `package.json` and writes `CHANGELOG.md`. Commit the result.
3. Tag and push: `git tag v$(node -p 'require("./package.json").version') && git push --tags`.
4. The `release` workflow verifies, publishes to GitHub Packages, and creates the GitHub release.
   A pre-release tag (`v1.2.0-beta.1`) publishes under the `next` dist-tag.

The workflow publishes with the built-in `GITHUB_TOKEN`, so the repository needs no secrets. The package
is linked to the repository through `repository` in `package.json`, and its visibility follows the
repository's.
