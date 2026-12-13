/**
 * The OpenID Connect client for app backends, with Promises. Failures reject with typed errors
 * (an `Error` with a `_tag`, see `SsoError`).
 *
 * ```ts
 * import { createSsoClient, Environment } from "@arvinpaundra/sso-sdk"
 *
 * const sso = createSsoClient({
 *   environment: Environment.Production,
 *   clientId: "billing",
 *   clientSecret: process.env.SSO_CLIENT_SECRET!,
 *   redirectUri: "https://billing.arvinpaundra.xyz/auth/callback",
 * })
 * ```
 */
import { Effect } from "effect"
import { configFromEnv, resolveConfig, type SsoClientConfig } from "./config.ts"
import { run } from "./internal/run.ts"
import {
  type AccessTokenClaims,
  type CompleteSignInOptions,
  type ConnectedAccount,
  type LogoutNotice,
  makeSso,
  type Session,
  type SignOutUrlOptions,
  type StartedSignIn,
  type StartSignInOptions,
  type Transaction,
  type UserInfo,
  type VerifyAccessTokenOptions
} from "./oidc.ts"

export interface SsoClient {
  readonly signIn: {
    /** Builds the SSO sign-in URL. Save the transaction, then redirect the browser to `url`. */
    readonly start: (options?: StartSignInOptions) => Promise<StartedSignIn>
    /** Finishes the sign-in on your redirect URI: checks the callback, exchanges the code, verifies the ID token. */
    readonly complete: (options: CompleteSignInOptions) => Promise<Session>
  }
  readonly signOut: {
    /** The SSO sign-out URL to redirect the browser to. It signs the person out of every app. */
    readonly url: (options?: SignOutUrlOptions) => Promise<string>
  }
  readonly backchannel: {
    /** Verifies the `logout_token` the SSO POSTs to your back-channel logout URI. */
    readonly verify: (logoutToken: string) => Promise<LogoutNotice>
    /** Reads `logout_token` from the form body of a Fetch API `Request`, then verifies it. */
    readonly verifyRequest: (request: Request) => Promise<LogoutNotice>
  }
  readonly accessToken: {
    /** Verifies a JWT access token, or an `Authorization: Bearer …` header value. */
    readonly verify: (token: string, options?: VerifyAccessTokenOptions) => Promise<AccessTokenClaims>
  }
  /** The person's profile from the SSO's `/userinfo`. */
  readonly userInfo: (accessToken: string, expectedSubject?: string) => Promise<UserInfo>
  readonly accounts: {
    /**
     * The current name and picture of people who use this app, by subject, from your server. Only
     * accounts linked to this app come back; others are left out without a reason. Never an email.
     */
    readonly lookup: (subjects: Iterable<string>) => Promise<ReadonlyArray<ConnectedAccount>>
  }
  readonly transaction: {
    /** Encrypts a transaction into a cookie-safe string (needs `transactionSecret`). */
    readonly seal: (transaction: Transaction) => Promise<string>
    readonly unseal: (sealed: string) => Promise<Transaction>
  }
}

/** Creates the client. Throws `ConfigError` when the configuration is invalid. */
export const createSsoClient = (config: SsoClientConfig): SsoClient => {
  const sso = makeSso(resolveConfig(config))

  return {
    signIn: {
      start: (options) => run(sso.signIn.start(options)),
      complete: (options) => run(sso.signIn.complete(options))
    },
    signOut: {
      url: (options) => run(sso.signOut.url(options))
    },
    backchannel: {
      verify: (logoutToken) => run(sso.backchannel.verify(logoutToken)),
      verifyRequest: (request) => run(sso.backchannel.verifyRequest(request))
    },
    accessToken: {
      verify: (token, options) => run(sso.accessToken.verify(token, options))
    },
    userInfo: (accessToken, expectedSubject) => run(sso.userInfo(accessToken, expectedSubject)),
    accounts: {
      lookup: (subjects) => run(sso.accounts.lookup(subjects))
    },
    transaction: {
      seal: (transaction) => run(sso.transaction.seal(transaction)),
      unseal: (sealed) => run(sso.transaction.unseal(sealed))
    }
  }
}

/**
 * Creates the client from `SSO_*` environment variables: `SSO_ENVIRONMENT` or `SSO_ISSUER`,
 * `SSO_CLIENT_ID`, `SSO_CLIENT_SECRET`, `SSO_REDIRECT_URI`, and optionally
 * `SSO_POST_LOGOUT_REDIRECT_URI`, `SSO_TRANSACTION_SECRET`, `SSO_SCOPES`. Throws `ConfigError`.
 */
export const createSsoClientFromEnv = (overrides: Partial<SsoClientConfig> = {}): SsoClient =>
  createSsoClient({ ...Effect.runSync(configFromEnv), ...overrides })

export type { Fetch, SsoClientConfig, SsoTarget } from "./config.ts"
export * from "./constants.ts"
export * from "./errors.ts"
export type {
  AccessTokenClaims,
  CompleteSignInOptions,
  ConnectedAccount,
  LogoutNotice,
  Session,
  SignOutUrlOptions,
  StartedSignIn,
  StartSignInOptions,
  Transaction,
  UserInfo,
  VerifyAccessTokenOptions
} from "./oidc.ts"
