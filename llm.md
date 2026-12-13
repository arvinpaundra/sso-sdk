# @arvinpaundra/sso-sdk: usage guide for coding agents

This file is for an AI agent writing code that uses this SDK. It tells you which entry point to use,
what each call does, its exact types and errors, and the rules you must follow. It covers the SDK only;
you never call the SSO's HTTP endpoints yourself.

## 0. Pick the entry point

| You are writing… | Import from | Style |
|---|---|---|
| An app's backend that signs people in with the SSO (most cases) | `@arvinpaundra/sso-sdk` | Promises |
| A screen served **on the SSO's own host** (login, sign-up, reset pages) | `@arvinpaundra/sso-sdk/api` | Promises |
| Either of the above in an Effect codebase | `@arvinpaundra/sso-sdk/effect` | Effect services |

Rules:

- An app that is not the SSO itself **never** uses `/api`. The SSO refuses `/api` calls from other
  origins. Such an app redirects the browser to the SSO with `signIn.start` instead.
- The OIDC client (`createSsoClient`, `Sso`) runs **server-side only**. It holds the client secret.
  Never bundle it into browser code.
- Never hard-code SSO URLs, endpoint paths, or OAuth parameter names. Use `Environment` or `issuer`,
  and the SDK's methods.

## 1. Install

The package is on GitHub Packages. The consuming project needs an `.npmrc` file:

```ini
@arvinpaundra:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

`GITHUB_TOKEN` is a personal access token (classic) with the `read:packages` scope. Never commit it.

```sh
bun add @arvinpaundra/sso-sdk effect   # effect 4.x is a peer dependency
```

The SDK runs on Node ≥ 20, Bun, Deno and Cloudflare Workers. It is ESM only.

## 2. Configuration

### Where the SSO is (`SsoTarget`)

| Field | Type | Notes |
|---|---|---|
| `environment` | `Environment.Production` \| `Environment.Development` (`"production"` \| `"development"`) | Preset issuer |
| `issuer` | `string \| URL` | Overrides `environment`, e.g. `http://localhost:8000` for a local SSO |
| `fetch` | `(input, init?) => Promise<Response>` | Replaces `globalThis.fetch` (tests, proxies) |

You must give either `environment` or `issuer`. The issuer must use https; http is allowed only for
`localhost`, `127.0.0.1` and `[::1]`.

| `Environment` | Issuer |
|---|---|
| `production` | `https://sso.arvinpaundra.xyz` |
| `development` | `https://sso-dev.arvinpaundra.xyz` |

### OIDC client (`SsoClientConfig` = `SsoTarget` plus the fields below)

| Field | Required | Default | Notes |
|---|---|---|---|
| `clientId` | yes | | From the Operator's Client registration |
| `clientSecret` | yes | | `string` or Effect `Redacted<string>` |
| `redirectUri` | yes | | Must exactly match a registered redirect URI |
| `postLogoutRedirectUri` | no | | Must be registered for the Client |
| `scopes` | no | `["openid","email","profile"]` | `openid` is always added. Allowed: `Scope.OpenId`, `Scope.Email`, `Scope.Profile` |
| `transactionSecret` | no | | ≥ 32 characters. Needed for `transaction.seal`/`unseal` and for passing a sealed string to `complete` |
| `clockTolerance` | no | `5` | Seconds |
| `timeout` | no | `10000` | Milliseconds per request to the SSO |

An invalid configuration throws `ConfigError` synchronously from `createSsoClient`. In the Effect
API, the layer fails with `ConfigError`.

### From environment variables

`createSsoClientFromEnv(overrides?)` and `Sso.layerFromEnv` read these variables:

| Variable | |
|---|---|
| `SSO_ENVIRONMENT` | `production` or `development` |
| `SSO_ISSUER` | overrides `SSO_ENVIRONMENT` |
| `SSO_CLIENT_ID`, `SSO_CLIENT_SECRET`, `SSO_REDIRECT_URI` | required |
| `SSO_POST_LOGOUT_REDIRECT_URI`, `SSO_TRANSACTION_SECRET` | optional |
| `SSO_SCOPES` | optional, space-separated |

Prefer this in apps. Generate `SSO_TRANSACTION_SECRET` with `openssl rand -hex 32`.

## 3. OIDC client (app backends): `@arvinpaundra/sso-sdk`

```ts
import { createSsoClient, createSsoClientFromEnv, Environment, Prompt, Scope, isSsoError } from "@arvinpaundra/sso-sdk"

const sso = createSsoClientFromEnv()
// or
const sso = createSsoClient({
  environment: Environment.Production,
  clientId: "billing",
  clientSecret: process.env.SSO_CLIENT_SECRET!,
  redirectUri: "https://billing.arvinpaundra.xyz/auth/callback",
  postLogoutRedirectUri: "https://billing.arvinpaundra.xyz/",
  transactionSecret: process.env.SSO_TRANSACTION_SECRET!
})
```

Create the client once per process and reuse it: it caches discovery and signing keys.

### Facts about the SSO that shape your code

- The flow is the authorization code flow with PKCE. The SDK handles state, nonce and PKCE.
- **There are no refresh tokens.** Access tokens live 10 minutes (`session.expiresAt`). After that, run
  a silent sign-in (`Prompt.None`) or keep your own app session independent of the access token.
- A pending sign-in at the SSO lives **30 minutes** (`SignInLifetimeSeconds`). An older transaction
  fails with `TransactionInvalid`.
- `subject` (`acc_…`) is the stable user id. Key your users on it, **never on email**.
- `sid` is the SSO session id. Store it with your session so back-channel logout can find it.

### API

| Call | Returns | Can reject with |
|---|---|---|
| `sso.signIn.start(options?)` | `{ url, transaction }` | `DiscoveryFailed` |
| `sso.signIn.complete({ callbackUrl, transaction })` | `Session` | `DiscoveryFailed`, `LoginRequired`, `AccessDenied`, `AuthorizationFailed`, `StateMismatch`, `TransactionInvalid`, `TokenExchangeFailed`, `InvalidToken` |
| `sso.signOut.url(options?)` | `string` | `DiscoveryFailed` |
| `sso.backchannel.verify(logoutToken)` | `LogoutNotice` | `DiscoveryFailed`, `InvalidToken` |
| `sso.backchannel.verifyRequest(request)` | `LogoutNotice` | `DiscoveryFailed`, `InvalidToken` |
| `sso.accessToken.verify(tokenOrBearerHeader, { audience? })` | `AccessTokenClaims` | `DiscoveryFailed`, `InvalidToken` |
| `sso.userInfo(accessToken, expectedSubject?)` | `UserInfo` | `DiscoveryFailed`, `UserInfoFailed` |
| `sso.accounts.lookup(subjects)` | `ReadonlyArray<ConnectedAccount>` | `InvalidClient`, `AccountLookupFailed` |
| `sso.transaction.seal(transaction)` | `string` | `TransactionInvalid` (also when `transactionSecret` is missing) |
| `sso.transaction.unseal(sealed)` | `Transaction` | `TransactionInvalid` |

#### `StartSignInOptions`

| Field | Type | Meaning |
|---|---|---|
| `prompt` | `Prompt.None` \| `Prompt.Login` | `None`: never shows a page; ends with `LoginRequired` if no SSO session exists. `Login`: always asks for credentials. Omit it for the normal flow |
| `maxAge` | `number` (seconds) | An SSO session older than this must sign in again |
| `returnTo` | `string` | A path in your app returned in `session.returnTo`. It **must** start with `/`, must not start with `//`, and must not contain `\`, or the call throws a defect (`TypeError`). Validate user-supplied values before passing them |

#### `Session`

```ts
{
  subject: string            // "acc_…"
  name: string | undefined
  email: string | undefined
  emailVerified: boolean | undefined
  picture: string | undefined
  sid: string | undefined
  idToken: string            // keep it for signOut.url({ idTokenHint })
  accessToken: string
  expiresAt: Date
  scopes: ReadonlyArray<string>
  returnTo: string | undefined
}
```

#### `SignOutUrlOptions`

`{ idTokenHint?, postLogoutRedirectUri?, state? }`. Always pass `idTokenHint: session.idToken` when you
have it; the SSO then skips its confirmation page. Signing out at the SSO signs the person out of
**every** app.

#### `LogoutNotice`

`{ subject: string | undefined, sid: string | undefined, jti: string, issuedAt: Date }`. End every
local session whose `sid` matches. If `sid` is absent, end every session of `subject`. Reject a `jti`
you have already processed.

#### `AccessTokenClaims` and `UserInfo`

- `AccessTokenClaims`: `{ subject, clientId, scopes, expiresAt, claims }`. `audience` defaults to this
  client's id.
- `UserInfo`: `{ subject, name, email, emailVerified, picture }`.

#### `accounts.lookup`: show people who aren't signed in

Use it to get the current name and picture of people who use your app, e.g. the authors of shared
items, without keeping your own copies. It runs server-side with the client secret, and needs no one
to be signed in.

```ts
const people = await sso.accounts.lookup(["acc_1", "acc_2"]) // any Iterable<string>
// [{ subject: "acc_1", name: "Ada Lovelace", picture: "https://…" | undefined }, …]
const bySubject = new Map(people.map((person) => [person.subject, person]))
```

- It returns **only** accounts that signed in to this Client and are still linked to it. Any other
  subject is left out without a reason: never linked, unlinked, deleted, or unknown. Treat a missing
  subject as "unknown person" and don't retry it.
- It **never** returns an email address. Use the `Session` at sign-in for that.
- The order is not promised. Look people up by `subject`, as above.
- Duplicates are sent once. An empty input returns `[]` without a request. More than 200 subjects
  are split into requests of 200 (at most 4 at a time).
- The values are current at call time. Cache them briefly if you need to; signing in again updates them.

`ConnectedAccount`: `{ subject: string, name: string, picture: string | undefined }`.

### Canonical backend: four routes

```ts
// GET /login: start, keep the transaction in an HttpOnly cookie, redirect.
const { url, transaction } = await sso.signIn.start({ returnTo: "/dashboard" })
setCookie("sso_tx", await sso.transaction.seal(transaction), { httpOnly: true, sameSite: "lax", secure: true, maxAge: 1800, path: "/" })
return redirect(url, 302)

// GET <redirectUri>: complete, clear the cookie, create your own session.
try {
  const session = await sso.signIn.complete({ callbackUrl: request.url, transaction: cookies.sso_tx })
  clearCookie("sso_tx")
  createAppSession(session) // store subject, sid, idToken
  return redirect(session.returnTo ?? "/")
} catch (error) {
  clearCookie("sso_tx")
  if (isSsoError(error) && error._tag === "LoginRequired") return redirect("/") // silent check: not signed in
  if (isSsoError(error) && (error._tag === "TransactionInvalid" || error._tag === "StateMismatch")) return redirect("/login")
  throw error
}

// GET /logout: drop the local session, then sign out at the SSO.
deleteAppSession()
return redirect(await sso.signOut.url({ idTokenHint: appSession?.idToken }))

// POST <back-channel logout URI registered for the Client>
try {
  const notice = await sso.backchannel.verifyRequest(request) // reads form field logout_token
  endSessions({ sid: notice.sid, subject: notice.subject })
  return new Response(null, { status: 200, headers: { "cache-control": "no-store" } })
} catch {
  return new Response(null, { status: 400, headers: { "cache-control": "no-store" } })
}
```

`callbackUrl` must be the full URL with its query (`request.url`). Behind a proxy, rebuild it from the
public host, or it won't match `redirectUri`.

If you don't use `transactionSecret`, store the plain `transaction` object server-side (e.g. keyed by
a random cookie) and pass it to `complete`. **Never** send it to the browser unencrypted: it holds the
PKCE verifier.

**Silent check** (is the person already signed in at the SSO?): `signIn.start({ prompt: Prompt.None })`
→ redirect → `complete` either returns a `Session` or rejects with `LoginRequired`.

**Protecting an API that receives SSO access tokens:**

```ts
const claims = await sso.accessToken.verify(request.headers.get("authorization") ?? "") // strips "Bearer "
```

See `examples/bun-server.ts` in the repository for a complete runnable app.

### Errors (OIDC client)

Every failure is an `Error` with a string `_tag`. Narrow it with `isSsoError(error)` and switch on
`error._tag`.

| `_tag` | Extra fields | Cause | Typical handling |
|---|---|---|---|
| `ConfigError` | `message` | Bad configuration (thrown at construction) | Fix the configuration |
| `DiscoveryFailed` | `message` | SSO unreachable, or its discovery document is unreadable | 502/503 and retry later |
| `LoginRequired` | `message` | `Prompt.None` and no SSO session | Treat as signed out, or start a normal sign-in |
| `AccessDenied` | `message` | Sign-in refused | Show "sign-in cancelled" |
| `AuthorizationFailed` | `error`, `message` | Any other OAuth error from the SSO | Log it and restart the sign-in |
| `StateMismatch` | `message` | Callback is not for this transaction (or has no code) | Restart the sign-in |
| `TransactionInvalid` | `message` | Cookie missing, tampered with, or older than 30 minutes | Restart the sign-in |
| `TokenExchangeFailed` | `message`, `error?`, `status?` | SSO refused the code (bad secret or redirect URI, code reused) | Log it; check the configuration |
| `InvalidToken` | `message` | Signature or claims check failed | 401 (API) or restart the sign-in |
| `UserInfoFailed` | `message`, `status?` | `/userinfo` refused the token | Re-authenticate |
| `InvalidClient` | `message` | `accounts.lookup`: the SSO refused the client ID or secret | Fix the configuration |
| `AccountLookupFailed` | `message`, `status?`, `reference?` | `accounts.lookup`: SSO unreachable, off-contract answer, or a server error (`reference` is the SSO's Reference code) | Retry later; log `reference` |

## 4. SSO JSON API (SSO-host screens only): `@arvinpaundra/sso-sdk/api`

```ts
import { createSsoApi, Environment, readLocation, isSsoApiError, GoogleOutcomeTag, AccountState } from "@arvinpaundra/sso-sdk/api"

const api = createSsoApi({ environment: Environment.Production }) // SsoTarget; throws ConfigError
const { authRequestId, clientId, signOutRequestId, reference, token } = readLocation() // defaults to globalThis.location
```

`readLocation(url?)` returns each field as `string | undefined`:

| Field | Comes from |
|---|---|
| `authRequestId` | `?auth_request_id` |
| `clientId` | `?client_id` |
| `signOutRequestId` | `?sign_out_request_id` |
| `reference` | `?reference` |
| `token` | `#fragment` (decoded) |

Optional request fields accept `undefined`, so you can pass `readLocation()` values straight through.

| Method | Request | Success | Errors (besides `InvalidInput`, `Unexpected`) |
|---|---|---|---|
| `signIn` | `{ authRequestId?, email, password }` | `{ redirect }` | `InvalidCredentials`, `TooManyAttempts`, `EmailNotConfirmed` (`email`), `AuthRequestExpired` |
| `me` | none | `{ name, email, pictureUrl: string \| null }` | `NotSignedIn` |
| `changeProfile` | `{ name }` (trimmed by the SDK) | the updated `{ name, email, pictureUrl }` | `NotSignedIn` |
| `googleOutcome` | `{ authRequestId? }` | `{ _tag: "Cancelled" }` \| `{ _tag: "EmailHasPassword", email }` \| `{ _tag: "EmailNotVerified", email }` | `NotFound` |
| `signUp` | `{ authRequestId?, name, email, password }` | `{ email }` | `AccountExists` (`email`, `state`: `"password"` \| `"google"` \| `"unconfirmed"`) |
| `confirmEmail` | `{ token }` | `{ redirect }` | `LinkExpired` (`email: string \| null`) |
| `resendConfirmation` | `{ authRequestId?, email }` | `{ email }` | none |
| `requestPasswordReset` | `{ authRequestId?, email }` | `{ email }` (the same whether or not the account exists) | none |
| `checkResetLink` | `{ token }` | `{ email }` | `ResetLinkExpired` |
| `resetPassword` | `{ token, password }` | `{ redirect }` | `ResetLinkExpired` |
| `signOut` | `{ signOutRequestId? }` | `{ redirect }` | `SignOutRequestExpired` |

Rules:

- After any `{ redirect }` response, navigate there with `location.assign(redirect)`. Never build that URL yourself.
- Input is validated **before** it is sent. A failure rejects with `InvalidInput` and makes no request.
  The limits:
  - email: ≤ 254 characters and shaped `x@y.z`
  - sign-in password: 1–72 bytes
  - new password: ≥ 8 characters and ≤ 72 bytes
  - name: non-blank and ≤ 100 characters
  - tokens: 1–128 characters
  - ids: 1–64 characters
- A network failure, or a response the contract doesn't describe, rejects with `Unexpected` with
  `reference: ""`. A server-side `Unexpected` carries the Reference code to show the user.
- `TooManyAttempts` means 5 wrong passwords within 15 minutes for that email.
- On `AccountExists`, branch on `error.state` with `AccountState`:
  - `Password`: offer sign-in
  - `Google`: offer Google sign-in
  - `Unconfirmed`: offer `resendConfirmation`
- On `googleOutcome`, branch on `outcome._tag` with `GoogleOutcomeTag`.

```ts
try {
  const { redirect } = await api.signIn({ authRequestId, email, password })
  location.assign(redirect)
} catch (error) {
  if (!isSsoApiError(error)) throw error
  switch (error._tag) {
    case "InvalidCredentials": /* "Wrong email or password" */ break
    case "TooManyAttempts": /* "Try again in 15 minutes" */ break
    case "EmailNotConfirmed": /* offer api.resendConfirmation({ authRequestId, email: error.email }) */ break
    case "AuthRequestExpired": /* "Go back to the app and start again" */ break
    case "InvalidInput": /* show error.message next to the form */ break
    default: /* Unexpected: show error.reference */
  }
}
```

## 5. Effect API: `@arvinpaundra/sso-sdk/effect`

It provides the same operations as Effects, with the errors in the error channel (typed per method, as
in the tables above).

```ts
import { Effect, Layer } from "effect"
import { Sso, SsoApiClient, Environment } from "@arvinpaundra/sso-sdk/effect"

const callback = (callbackUrl: string, transaction: string) =>
  Effect.gen(function* () {
    const sso = yield* Sso
    return yield* sso.signIn.complete({ callbackUrl, transaction })
  }).pipe(
    Effect.catchTag("LoginRequired", () => Effect.succeed(undefined))
  )

const SsoLive = Sso.layerFromEnv                       // Layer<Sso, ConfigError>
// or Sso.layer({ environment: Environment.Development, clientId, clientSecret, redirectUri })
const ApiLive = SsoApiClient.layer({ environment: Environment.Production }) // Layer<SsoApiClient, ConfigError>

Effect.runPromise(callback(url, tx).pipe(Effect.provide(SsoLive)))
```

- `Sso` exposes the same methods as `SsoClient` in section 3 (interface `SsoService`).
- `SsoApiClient` exposes the same methods as `SsoApi` in section 4 (interface `SsoApiService`). Its
  request types are the exact contract types, so omit optional keys rather than setting them to
  `undefined`.
- `configFromEnv` is exported as an `Effect<SsoClientConfig, ConfigError>`.

## 6. Predefined values

Each is an `as const` object with a matching union type. `Prompt.None` and `"none"` are both valid.

| Name | Values |
|---|---|
| `Environment` | `Production` = `"production"`, `Development` = `"development"` |
| `Issuers` | `Record<Environment, string>` |
| `Prompt` | `None` = `"none"`, `Login` = `"login"` |
| `Scope` | `OpenId` = `"openid"`, `Email` = `"email"`, `Profile` = `"profile"` |
| `DefaultScopes` | `[openid, email, profile]` |
| `GoogleOutcomeTag` | `Cancelled`, `EmailHasPassword`, `EmailNotVerified` |
| `AccountState` | `Password` = `"password"`, `Google` = `"google"`, `Unconfirmed` = `"unconfirmed"` |
| `SignInLifetimeSeconds` | `1800` |

## 7. Testing code that uses the SDK

Pass `fetch` in the config (or the `SsoTarget`) to intercept every request the SDK makes. This
includes discovery (`/.well-known/openid-configuration`), JWKS, the token endpoint, `/userinfo` and
`/api/*`. For a real end-to-end test, set `issuer: "http://localhost:8000"` against a local SSO.

## 8. Don'ts

- Don't call `/api/accounts/lookup` from a browser. It needs the client secret; use `sso.accounts.lookup` on the server.
- Don't call `/api/*`, `/oauth/*`, `/authorize`, `/logout` or `/keys` with raw `fetch`. Use the SDK.
- Don't use `/api` from apps on other origins. Redirect to the SSO instead.
- Don't key users on email. Use `subject`.
- Don't expect a refresh token.
- Don't log `clientSecret`, `transactionSecret`, tokens or the transaction.
- Don't put the OIDC client in browser bundles.
- Don't reuse a transaction. Each `start` gets its own, and it is single-use.
