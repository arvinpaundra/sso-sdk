import { Effect, Redacted, Schema } from "effect"
import * as jose from "jose"
import * as oauth from "oauth4webapi"
import type { ResolvedConfig } from "./config.ts"
import { type Prompt, SignInLifetimeSeconds } from "./constants.ts"
import { ConnectedAccounts, InvalidClient as InvalidClientBody, Unexpected } from "./contract/index.ts"
import {
  AccessDenied,
  AccountLookupFailed,
  AuthorizationFailed,
  DiscoveryFailed,
  InvalidClient,
  InvalidToken,
  LoginRequired,
  StateMismatch,
  TokenExchangeFailed,
  TransactionInvalid,
  UserInfoFailed
} from "./errors.ts"
import { messageOf } from "./internal/messageOf.ts"

// ───── Public types ─────

export interface StartSignInOptions {
  /** `Prompt.None` checks silently; `Prompt.Login` always asks. Omit for the normal flow. */
  readonly prompt?: Prompt | undefined
  /** Seconds: an SSO session older than this asks the person to sign in again. */
  readonly maxAge?: number | undefined
  /** A path in your app (starting with `/`) to return to; `complete` gives it back. */
  readonly returnTo?: string | undefined
}

/**
 * What `complete` needs to finish a sign-in. Keep it between `start` and `complete`, e.g. in an
 * HttpOnly cookie (`transaction.seal` encrypts it for that). It holds the PKCE verifier: never send it
 * to the browser unencrypted.
 */
export interface Transaction {
  readonly state: string
  readonly nonce: string
  readonly codeVerifier: string
  readonly returnTo?: string | undefined
  readonly maxAge?: number | undefined
  /** Seconds since the epoch. */
  readonly createdAt: number
}

export interface StartedSignIn {
  /** Redirect the browser here (302). */
  readonly url: string
  readonly transaction: Transaction
}

export interface CompleteSignInOptions {
  /** The full URL the SSO redirected to, query included (e.g. `request.url`). */
  readonly callbackUrl: string | URL
  /** The transaction from `start`, or its sealed string. */
  readonly transaction: Transaction | string
}

/** The signed-in person, and the tokens the SSO issued. */
export interface Session {
  /** The account's stable id (`acc_…`). Use it as your user key, never the email. */
  readonly subject: string
  readonly name: string | undefined
  readonly email: string | undefined
  readonly emailVerified: boolean | undefined
  /** The Google profile picture, when there is one. */
  readonly picture: string | undefined
  /** The SSO session id. A back-channel logout names it; keep it with your own session. */
  readonly sid: string | undefined
  /** Keep it for `signOut.url({ idTokenHint })`, which then needs no confirmation page. */
  readonly idToken: string
  readonly accessToken: string
  /** When the access token expires. There are no refresh tokens: sign in silently again after it. */
  readonly expiresAt: Date
  readonly scopes: ReadonlyArray<string>
  readonly returnTo: string | undefined
}

export interface SignOutUrlOptions {
  /** The ID token from the session: the SSO then signs out without a confirmation page. */
  readonly idTokenHint?: string | undefined
  /** Overrides the configured `postLogoutRedirectUri`. Must be registered. */
  readonly postLogoutRedirectUri?: string | undefined
  /** Echoed back on the post-logout redirect. */
  readonly state?: string | undefined
}

/** A verified back-channel logout: end your sessions for this SSO session (`sid`), or for `subject`. */
export interface LogoutNotice {
  readonly subject: string | undefined
  readonly sid: string | undefined
  /** The token's id. Reject a `jti` you have already seen to stop replays. */
  readonly jti: string
  readonly issuedAt: Date
}

export interface VerifyAccessTokenOptions {
  /** Accepted audiences. Defaults to this client's id. */
  readonly audience?: string | ReadonlyArray<string> | undefined
}

export interface AccessTokenClaims {
  readonly subject: string
  readonly clientId: string | undefined
  readonly scopes: ReadonlyArray<string>
  readonly expiresAt: Date
  readonly claims: jose.JWTPayload
}

export interface UserInfo {
  readonly subject: string
  readonly name: string | undefined
  readonly email: string | undefined
  readonly emailVerified: boolean | undefined
  readonly picture: string | undefined
}

/**
 * A person who uses this app, as the SSO knows them now. Never carries an email address: the app gets
 * that only when the person signs in to it.
 */
export interface ConnectedAccount {
  readonly subject: string
  readonly name: string
  readonly picture: string | undefined
}

/** The OpenID Connect client, as Effects. The Promise client has the same shape. */
export interface SsoService {
  readonly signIn: {
    readonly start: (options?: StartSignInOptions) => Effect.Effect<StartedSignIn, DiscoveryFailed>
    readonly complete: (
      options: CompleteSignInOptions
    ) => Effect.Effect<
      Session,
      | DiscoveryFailed
      | LoginRequired
      | AccessDenied
      | AuthorizationFailed
      | StateMismatch
      | TransactionInvalid
      | TokenExchangeFailed
      | InvalidToken
    >
  }
  readonly signOut: {
    readonly url: (options?: SignOutUrlOptions) => Effect.Effect<string, DiscoveryFailed>
  }
  readonly backchannel: {
    /** Verifies the `logout_token` the SSO POSTs to your back-channel logout URI. */
    readonly verify: (logoutToken: string) => Effect.Effect<LogoutNotice, DiscoveryFailed | InvalidToken>
    /** Reads `logout_token` from the form body of the SSO's POST, then verifies it. */
    readonly verifyRequest: (request: Request) => Effect.Effect<LogoutNotice, DiscoveryFailed | InvalidToken>
  }
  readonly accessToken: {
    /** Verifies a JWT access token, or an `Authorization: Bearer …` header value. */
    readonly verify: (
      token: string,
      options?: VerifyAccessTokenOptions
    ) => Effect.Effect<AccessTokenClaims, DiscoveryFailed | InvalidToken>
  }
  readonly userInfo: (
    accessToken: string,
    expectedSubject?: string
  ) => Effect.Effect<UserInfo, DiscoveryFailed | UserInfoFailed>
  readonly accounts: {
    /**
     * The current name and picture of people who use this app, by subject. Only accounts that signed
     * in to this app and are still linked to it come back; any other subject is left out, without a
     * reason. Duplicates are sent once, and any number of subjects is split into requests of 200.
     */
    readonly lookup: (
      subjects: Iterable<string>
    ) => Effect.Effect<ReadonlyArray<ConnectedAccount>, InvalidClient | AccountLookupFailed>
  }
  readonly transaction: {
    /** Encrypts a transaction into a cookie-safe string. Needs `transactionSecret`. */
    readonly seal: (transaction: Transaction) => Effect.Effect<string, TransactionInvalid>
    readonly unseal: (sealed: string) => Effect.Effect<Transaction, TransactionInvalid>
  }
}

// ───── Implementation ─────

const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

/** The ES256 key the SSO signs with (ADR 13); anything else is refused. */
const algorithms = ["ES256"]

const loginRequiredErrors = new Set([
  "login_required",
  "interaction_required",
  "consent_required",
  "account_selection_required"
])

/** The most subjects the SSO takes in one lookup. */
const lookupBatchSize = 200

/** `application/x-www-form-urlencoded`, as RFC 6749 §2.3.1 encodes the parts of `client_secret_basic`. */
const formUrlEncode = (value: string) =>
  encodeURIComponent(value).replace(/[-_.!~*'()]|%20/g, (part) =>
    part === "%20" ? "+" : `%${part.charCodeAt(0).toString(16).toUpperCase()}`
  )

const decodeAccounts = Schema.decodeUnknownOption(ConnectedAccounts)
const decodeInvalidClient = Schema.decodeUnknownOption(InvalidClientBody)
const decodeUnexpected = Schema.decodeUnknownOption(Unexpected)

const optionalString = (value: unknown) => (typeof value === "string" ? value : undefined)
const optionalBoolean = (value: unknown) => (typeof value === "boolean" ? value : undefined)

const isSafeReturnTo = (path: string) => path.startsWith("/") && !path.startsWith("//") && !path.includes("\\")

const isTransaction = (value: unknown): value is Transaction => {
  if (typeof value !== "object" || value === null) {
    return false
  }
  const t = value as Record<string, unknown>
  return (
    typeof t.state === "string" &&
    typeof t.nonce === "string" &&
    typeof t.codeVerifier === "string" &&
    typeof t.createdAt === "number" &&
    (t.returnTo === undefined || typeof t.returnTo === "string") &&
    (t.maxAge === undefined || typeof t.maxAge === "number")
  )
}

export const makeSso = (config: ResolvedConfig): SsoService => {
  const client: oauth.Client = {
    client_id: config.clientId,
    [oauth.clockTolerance]: config.clockTolerance
  }
  const clientAuth = oauth.ClientSecretBasic(Redacted.value(config.clientSecret))
  const insecure = config.issuer.protocol === "http:"
  const customFetch = (url: string, options: object) => config.fetch(url, options as RequestInit)

  /** Every request to the SSO: the configured fetch, a timeout, and the caller's interruption. */
  const requestOptions = (signal: AbortSignal) => ({
    [oauth.customFetch]: customFetch,
    [oauth.allowInsecureRequests]: insecure,
    signal: AbortSignal.any([signal, AbortSignal.timeout(config.timeout)])
  })

  // Discovery is cached for the life of the client once it succeeds; a failure is retried next call.
  let server: oauth.AuthorizationServer | undefined
  const discover = Effect.suspend(() => {
    if (server !== undefined) {
      return Effect.succeed(server)
    }

    return Effect.tryPromise({
      try: async (signal) => {
        const response = await oauth.discoveryRequest(config.issuer, {
          ...requestOptions(signal),
          algorithm: "oidc"
        })
        return oauth.processDiscoveryResponse(config.issuer, response)
      },
      catch: (cause) =>
        new DiscoveryFailed({ message: `discovery of ${config.issuer.href} failed: ${messageOf(cause)}` })
    }).pipe(
      Effect.tap((discovered) =>
        Effect.sync(() => {
          server = discovered
        })
      )
    )
  })

  // The key set is fetched lazily, cached by jose, and refetched when a token names an unknown `kid`.
  let keySet: ReturnType<typeof jose.createRemoteJWKSet> | undefined
  const keys = discover.pipe(
    Effect.flatMap((as) => {
      if (keySet !== undefined) {
        return Effect.succeed(keySet)
      }
      if (as.jwks_uri === undefined) {
        return Effect.fail(new DiscoveryFailed({ message: "the discovery document has no jwks_uri" }))
      }
      keySet = jose.createRemoteJWKSet(new URL(as.jwks_uri), {
        [jose.customFetch]: customFetch,
        timeoutDuration: config.timeout
      })
      return Effect.succeed(keySet)
    })
  )

  const verifyJwt = (token: string, options: jose.JWTVerifyOptions) =>
    Effect.flatMap(Effect.all([discover, keys]), ([as, jwks]) =>
      Effect.tryPromise({
        try: () =>
          jose.jwtVerify(token, jwks, {
            issuer: as.issuer,
            algorithms,
            clockTolerance: config.clockTolerance,
            ...options
          }),
        catch: (cause) => new InvalidToken({ message: messageOf(cause) })
      })
    )

  const secretKey = (secret: Redacted.Redacted<string>) =>
    Effect.promise(async () => {
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(Redacted.value(secret)))
      return new Uint8Array(digest)
    })

  const requireSecret = Effect.suspend(() =>
    config.transactionSecret === undefined
      ? Effect.fail(new TransactionInvalid({ message: "transactionSecret is not configured" }))
      : secretKey(config.transactionSecret)
  )

  const seal = (transaction: Transaction) =>
    Effect.flatMap(requireSecret, (key) =>
      Effect.tryPromise({
        try: () =>
          new jose.EncryptJWT({ tx: transaction })
            .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
            .setIssuedAt(transaction.createdAt)
            .setExpirationTime(transaction.createdAt + SignInLifetimeSeconds)
            .encrypt(key),
        catch: (cause) => new TransactionInvalid({ message: messageOf(cause) })
      })
    )

  const unseal = (sealed: string) =>
    Effect.flatMap(requireSecret, (key) =>
      Effect.tryPromise({
        try: () => jose.jwtDecrypt(sealed, key, { clockTolerance: config.clockTolerance }),
        catch: () => new TransactionInvalid({ message: "the sealed transaction is invalid or expired" })
      }).pipe(
        Effect.flatMap(({ payload }) =>
          isTransaction(payload.tx)
            ? Effect.succeed(payload.tx)
            : Effect.fail(new TransactionInvalid({ message: "the sealed transaction is malformed" }))
        )
      )
    )

  const start = (options: StartSignInOptions = {}) =>
    Effect.gen(function* () {
      if (options.returnTo !== undefined && !isSafeReturnTo(options.returnTo)) {
        return yield* Effect.die(new TypeError(`returnTo must be a path starting with "/", got ${options.returnTo}`))
      }

      const as = yield* discover
      if (as.authorization_endpoint === undefined) {
        return yield* new DiscoveryFailed({ message: "the discovery document has no authorization_endpoint" })
      }

      const codeVerifier = oauth.generateRandomCodeVerifier()
      const codeChallenge = yield* Effect.promise(() => oauth.calculatePKCECodeChallenge(codeVerifier))
      const state = oauth.generateRandomState()
      const nonce = oauth.generateRandomNonce()

      const url = new URL(as.authorization_endpoint)
      url.searchParams.set("client_id", config.clientId)
      url.searchParams.set("redirect_uri", config.redirectUri)
      url.searchParams.set("response_type", "code")
      url.searchParams.set("scope", config.scopes.join(" "))
      url.searchParams.set("state", state)
      url.searchParams.set("nonce", nonce)
      url.searchParams.set("code_challenge", codeChallenge)
      url.searchParams.set("code_challenge_method", "S256")
      if (options.prompt !== undefined) {
        url.searchParams.set("prompt", options.prompt)
      }
      if (options.maxAge !== undefined) {
        url.searchParams.set("max_age", String(options.maxAge))
      }

      const transaction: Transaction = {
        state,
        nonce,
        codeVerifier,
        createdAt: Math.floor(Date.now() / 1000),
        ...(options.returnTo === undefined ? {} : { returnTo: options.returnTo }),
        ...(options.maxAge === undefined ? {} : { maxAge: options.maxAge })
      }

      return { url: url.href, transaction }
    })

  const complete = (options: CompleteSignInOptions) =>
    Effect.gen(function* () {
      const transaction =
        typeof options.transaction === "string" ? yield* unseal(options.transaction) : options.transaction

      if (!isTransaction(transaction)) {
        return yield* new TransactionInvalid({ message: "the transaction is malformed" })
      }
      if (Date.now() / 1000 - transaction.createdAt > SignInLifetimeSeconds + config.clockTolerance) {
        return yield* new TransactionInvalid({ message: "the sign-in took too long; start again" })
      }

      const as = yield* discover
      const callbackUrl = new URL(options.callbackUrl)

      const parameters = yield* Effect.try({
        try: () => oauth.validateAuthResponse(as, client, callbackUrl, transaction.state),
        catch: (cause) => {
          if (cause instanceof oauth.AuthorizationResponseError) {
            const message = cause.error_description ?? cause.error
            if (loginRequiredErrors.has(cause.error)) {
              return new LoginRequired({ message })
            }
            if (cause.error === "access_denied") {
              return new AccessDenied({ message })
            }
            return new AuthorizationFailed({ error: cause.error, message })
          }
          return new StateMismatch({ message: messageOf(cause) })
        }
      })

      const tokens = yield* Effect.tryPromise({
        try: async (signal) => {
          const response = await oauth.authorizationCodeGrantRequest(
            as,
            client,
            clientAuth,
            parameters,
            config.redirectUri,
            transaction.codeVerifier,
            requestOptions(signal)
          )
          return oauth.processAuthorizationCodeResponse(as, client, response, {
            expectedNonce: transaction.nonce,
            requireIdToken: true,
            maxAge: transaction.maxAge ?? oauth.skipAuthTimeCheck
          })
        },
        catch: (cause) => {
          if (cause instanceof oauth.ResponseBodyError) {
            return new TokenExchangeFailed({
              message: cause.error_description ?? cause.error,
              error: cause.error,
              status: cause.status
            })
          }
          if (cause instanceof oauth.OperationProcessingError) {
            return new InvalidToken({ message: cause.message })
          }
          return new TokenExchangeFailed({ message: messageOf(cause) })
        }
      })

      const idToken = tokens.id_token
      const claims = oauth.getValidatedIdTokenClaims(tokens)
      if (idToken === undefined || claims === undefined) {
        return yield* new InvalidToken({ message: "the SSO returned no ID token" })
      }

      // oauth4webapi checks the claims; the signature is checked too, since apps keep the ID token.
      yield* verifyJwt(idToken, { audience: config.clientId })

      return {
        subject: claims.sub,
        name: optionalString(claims.name),
        email: optionalString(claims.email),
        emailVerified: optionalBoolean(claims.email_verified),
        picture: optionalString(claims.picture),
        sid: optionalString(claims.sid),
        idToken,
        accessToken: tokens.access_token,
        expiresAt: new Date(Date.now() + (tokens.expires_in ?? 0) * 1000),
        scopes: tokens.scope?.split(" ").filter((scope) => scope !== "") ?? config.scopes,
        returnTo: transaction.returnTo
      } satisfies Session
    })

  const signOutUrl = (options: SignOutUrlOptions = {}) =>
    Effect.map(discover, (as) => {
      const url = new URL(as.end_session_endpoint ?? `${config.issuer.href.replace(/\/$/, "")}/logout`)
      url.searchParams.set("client_id", config.clientId)
      if (options.idTokenHint !== undefined) {
        url.searchParams.set("id_token_hint", options.idTokenHint)
      }
      const postLogout = options.postLogoutRedirectUri ?? config.postLogoutRedirectUri
      if (postLogout !== undefined) {
        url.searchParams.set("post_logout_redirect_uri", postLogout)
      }
      if (options.state !== undefined) {
        url.searchParams.set("state", options.state)
      }
      return url.href
    })

  const verifyLogoutToken = (logoutToken: string) =>
    Effect.gen(function* () {
      const { payload } = yield* verifyJwt(logoutToken, {
        audience: config.clientId,
        typ: "logout+jwt",
        requiredClaims: ["iat", "exp", "jti"]
      })

      const events = payload.events
      if (
        typeof events !== "object" ||
        events === null ||
        typeof (events as Record<string, unknown>)[backchannelLogoutEvent] !== "object"
      ) {
        return yield* new InvalidToken({ message: "the logout token has no back-channel logout event" })
      }
      if ("nonce" in payload) {
        return yield* new InvalidToken({ message: "a logout token must not carry a nonce" })
      }

      const sid = optionalString(payload.sid)
      if (payload.sub === undefined && sid === undefined) {
        return yield* new InvalidToken({ message: "the logout token names neither sub nor sid" })
      }

      return {
        subject: payload.sub,
        sid,
        jti: payload.jti as string,
        issuedAt: new Date((payload.iat as number) * 1000)
      } satisfies LogoutNotice
    })

  const verifyLogoutRequest = (request: Request) =>
    Effect.tryPromise({
      try: () => request.formData(),
      catch: () => new InvalidToken({ message: "the back-channel request has no form body" })
    }).pipe(
      Effect.flatMap((form) => {
        const token = form.get("logout_token")
        return typeof token === "string" && token !== ""
          ? verifyLogoutToken(token)
          : Effect.fail(new InvalidToken({ message: "the back-channel request has no logout_token" }))
      })
    )

  const verifyAccessToken = (token: string, options: VerifyAccessTokenOptions = {}) =>
    Effect.gen(function* () {
      const bearer = token.replace(/^Bearer\s+/i, "").trim()
      const audience = options.audience ?? config.clientId
      const { payload } = yield* verifyJwt(bearer, {
        audience: typeof audience === "string" ? audience : [...audience],
        requiredClaims: ["sub", "exp"]
      })

      const scope = payload.scope
      return {
        subject: payload.sub as string,
        clientId: optionalString(payload.client_id),
        scopes: Array.isArray(scope)
          ? scope.filter((s): s is string => typeof s === "string")
          : typeof scope === "string"
            ? scope.split(" ").filter((s) => s !== "")
            : [],
        expiresAt: new Date((payload.exp as number) * 1000),
        claims: payload
      } satisfies AccessTokenClaims
    })

  const userInfo = (accessToken: string, expectedSubject?: string) =>
    Effect.flatMap(discover, (as) =>
      Effect.tryPromise({
        try: async (signal) => {
          const response = await oauth.userInfoRequest(as, client, accessToken, requestOptions(signal))
          return oauth.processUserInfoResponse(as, client, expectedSubject ?? oauth.skipSubjectCheck, response)
        },
        catch: (cause) =>
          cause instanceof oauth.ResponseBodyError || cause instanceof oauth.WWWAuthenticateChallengeError
            ? new UserInfoFailed({ message: cause.message, status: cause.status })
            : new UserInfoFailed({ message: messageOf(cause) })
      }).pipe(
        Effect.map(
          (info): UserInfo => ({
            subject: info.sub,
            name: optionalString(info.name),
            email: optionalString(info.email),
            emailVerified: optionalBoolean(info.email_verified),
            picture: optionalString(info.picture)
          })
        )
      )
    )

  const basicAuth = `Basic ${btoa(
    `${formUrlEncode(config.clientId)}:${formUrlEncode(Redacted.value(config.clientSecret))}`
  )}`
  const lookupUrl = `${config.issuer.href.replace(/\/$/, "")}/api/accounts/lookup`

  const lookupBatch = (subjects: ReadonlyArray<string>) =>
    Effect.tryPromise({
      try: async (signal) => {
        const response = await config.fetch(lookupUrl, {
          method: "POST",
          headers: { authorization: basicAuth, "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({ subjects }),
          signal: AbortSignal.any([signal, AbortSignal.timeout(config.timeout)])
        })
        const body: unknown = await response.json().catch(() => undefined)
        return { status: response.status, body }
      },
      catch: (cause) => new AccountLookupFailed({ message: `the SSO could not be reached: ${messageOf(cause)}` })
    }).pipe(
      Effect.flatMap(
        ({ status, body }): Effect.Effect<ConnectedAccounts["accounts"], InvalidClient | AccountLookupFailed> => {
          if (status === 200) {
            const answer = decodeAccounts(body)
            return answer._tag === "Some"
              ? Effect.succeed(answer.value.accounts)
              : Effect.fail(new AccountLookupFailed({ message: "the SSO answered off-contract", status }))
          }
          if (status === 401) {
            const error = decodeInvalidClient(body)
            return Effect.fail(
              new InvalidClient({
                message: error._tag === "Some" ? error.value.message : "the SSO refused the client credentials"
              })
            )
          }
          const error = decodeUnexpected(body)
          return Effect.fail(
            error._tag === "Some"
              ? new AccountLookupFailed({ message: error.value.message, status, reference: error.value.reference })
              : new AccountLookupFailed({ message: `the SSO answered ${status}`, status })
          )
        }
      )
    )

  const lookupAccounts = (subjects: Iterable<string>) =>
    Effect.suspend(() => {
      const unique = [...new Set(subjects)].filter((subject) => typeof subject === "string" && subject !== "")
      const batches: Array<ReadonlyArray<string>> = []
      for (let i = 0; i < unique.length; i += lookupBatchSize) {
        batches.push(unique.slice(i, i + lookupBatchSize))
      }
      return Effect.forEach(batches, lookupBatch, { concurrency: 4 })
    }).pipe(
      Effect.map((answers) =>
        answers.flat().map(
          (account): ConnectedAccount => ({
            subject: account.subject,
            name: account.name,
            picture: account.pictureUrl ?? undefined
          })
        )
      )
    )

  return {
    signIn: { start, complete },
    signOut: { url: signOutUrl },
    backchannel: { verify: verifyLogoutToken, verifyRequest: verifyLogoutRequest },
    accessToken: { verify: verifyAccessToken },
    userInfo,
    accounts: { lookup: lookupAccounts },
    transaction: { seal, unseal }
  }
}
