/**
 * The SSO's own JSON API (`/api/*`), with Promises, for screens served on the SSO's host (the SSO
 * refuses other origins). Failures reject with the contract's tagged errors.
 *
 * ```ts
 * import { createSsoApi, Environment, readLocation } from "@arvinpaundra/sso-sdk/api"
 *
 * const api = createSsoApi({ environment: Environment.Production })
 * const { authRequestId } = readLocation()
 *
 * try {
 *   const { redirect } = await api.signIn({ authRequestId, email, password })
 *   location.assign(redirect)
 * } catch (error) {
 *   if (isSsoApiError(error) && error._tag === "InvalidCredentials") …
 * }
 * ```
 */

import type { SsoTarget } from "./config.ts"
import type {
  Account,
  AccountExists,
  AuthRequestExpired,
  CheckResetLinkRequest,
  ConfirmEmailRequest,
  EmailNotConfirmed,
  GoogleOutcome,
  InvalidCredentials,
  LinkExpired,
  LinkSent,
  NotFound,
  NotSignedIn,
  ProfileChange,
  ResetLink,
  ResetLinkExpired,
  ResetPasswordRequest,
  SendLinkRequest,
  SendResetLinkRequest,
  SignedIn,
  SignedOut,
  SignInRequest,
  SignOutRequest,
  SignOutRequestExpired,
  SignUpRequest,
  TooManyAttempts,
  Unexpected
} from "./contract/index.ts"
import { type GoogleOutcomeOptions, type InvalidInput, makeSsoApiService } from "./internal/apiClient.ts"
import { run } from "./internal/run.ts"

/** Optional request fields also accept `undefined`, so values read from a URL can be passed as they are. */
type Loose<T> = { [K in keyof T as {} extends Pick<T, K> ? K : never]?: T[K] | undefined } & {
  [K in keyof T as {} extends Pick<T, K> ? never : K]: T[K]
}

const defined = <T extends object>(request: T): T =>
  Object.fromEntries(Object.entries(request).filter(([, value]) => value !== undefined)) as T

export interface SsoApi {
  /** Signs in with email and password. Go to `redirect` next. */
  readonly signIn: (request: Loose<SignInRequest>) => Promise<SignedIn>
  /** The signed-in account. Rejects with `NotSignedIn` otherwise. */
  readonly me: () => Promise<Account>
  /** Changes the signed-in person's name (trimmed first). Answers the account as it is now. */
  readonly changeProfile: (request: ProfileChange) => Promise<Account>
  /** What a Google sign-in ended with (`GoogleOutcomeTag`). */
  readonly googleOutcome: (options?: GoogleOutcomeOptions) => Promise<GoogleOutcome>
  /** Creates an account and sends the confirmation link. */
  readonly signUp: (request: Loose<SignUpRequest>) => Promise<LinkSent>
  /** Confirms the email with the link's token (`readLocation().token`) and signs in. Go to `redirect` next. */
  readonly confirmEmail: (request: ConfirmEmailRequest) => Promise<SignedIn>
  /** Sends a new confirmation link (at most once a minute per email). */
  readonly resendConfirmation: (request: Loose<SendLinkRequest>) => Promise<LinkSent>
  /** Sends a password reset link. Always answers the same, whether or not the email has an account. */
  readonly requestPasswordReset: (request: Loose<SendResetLinkRequest>) => Promise<LinkSent>
  /** Reads a reset link without using it up: answers the account's email. */
  readonly checkResetLink: (request: CheckResetLinkRequest) => Promise<ResetLink>
  /** Saves the new password, ends every other session and signs in. Go to `redirect` next. */
  readonly resetPassword: (request: ResetPasswordRequest) => Promise<SignedIn>
  /** Signs out of every app, confirming a sign-out request when there is one. Go to `redirect` next. */
  readonly signOut: (request?: Loose<SignOutRequest>) => Promise<SignedOut>
}

/** Creates the API client. Throws `ConfigError` when the target is invalid. */
export const createSsoApi = (target: SsoTarget): SsoApi => {
  const api = makeSsoApiService(target)

  return {
    signIn: (request) => run(api.signIn(defined(request) as SignInRequest)),
    me: () => run(api.me()),
    changeProfile: (request) => run(api.changeProfile(request)),
    googleOutcome: (options) => run(api.googleOutcome(options)),
    signUp: (request) => run(api.signUp(defined(request) as SignUpRequest)),
    confirmEmail: (request) => run(api.confirmEmail(request)),
    resendConfirmation: (request) => run(api.resendConfirmation(defined(request) as SendLinkRequest)),
    requestPasswordReset: (request) => run(api.requestPasswordReset(defined(request) as SendResetLinkRequest)),
    checkResetLink: (request) => run(api.checkResetLink(request)),
    resetPassword: (request) => run(api.resetPassword(request)),
    signOut: (request = {}) => run(api.signOut(defined(request) as SignOutRequest))
  }
}

/** What the SSO puts in its pages' URLs. Every field is `undefined` when absent. */
export interface SsoLocation {
  /** `?auth_request_id`: the pending sign-in a Client started. */
  readonly authRequestId: string | undefined
  /** `?client_id`: the Client that sent the person, for its brand. */
  readonly clientId: string | undefined
  /** `?sign_out_request_id`: a sign-out to confirm. */
  readonly signOutRequestId: string | undefined
  /** `?reference`: the Reference code of an error page. */
  readonly reference: string | undefined
  /** `#…`: the token of a confirmation or reset link (kept out of the query so servers never log it). */
  readonly token: string | undefined
}

/** Reads the SSO's parameters from a URL; defaults to the current page. */
export const readLocation = (location: string | URL | Location = globalThis.location): SsoLocation => {
  const url = new URL(typeof location === "string" || location instanceof URL ? location : location.href)
  const param = (name: string) => {
    const value = url.searchParams.get(name)
    return value === null || value === "" ? undefined : value
  }
  const hash = url.hash.replace(/^#/, "")

  return {
    authRequestId: param("auth_request_id"),
    clientId: param("client_id"),
    signOutRequestId: param("sign_out_request_id"),
    reference: param("reference"),
    token: hash === "" ? undefined : decodeURIComponent(hash)
  }
}

const apiTags = new Set([
  "InvalidCredentials",
  "TooManyAttempts",
  "EmailNotConfirmed",
  "AuthRequestExpired",
  "LinkExpired",
  "ResetLinkExpired",
  "AccountExists",
  "SignOutRequestExpired",
  "NotSignedIn",
  "NotFound",
  "Unexpected",
  "InvalidInput"
])

/** Narrows a caught value to an error of the API client. */
export const isSsoApiError = (error: unknown): error is SsoApiError =>
  error instanceof Error && "_tag" in error && typeof error._tag === "string" && apiTags.has(error._tag)

export type SsoApiError =
  | InvalidCredentials
  | TooManyAttempts
  | EmailNotConfirmed
  | AuthRequestExpired
  | LinkExpired
  | ResetLinkExpired
  | AccountExists
  | SignOutRequestExpired
  | NotSignedIn
  | NotFound
  | Unexpected
  | InvalidInput

export type { Fetch, SsoTarget } from "./config.ts"
export { AccountState, Environment, GoogleOutcomeTag, Issuers } from "./constants.ts"
export {
  type Account,
  AccountExists,
  AuthRequestExpired,
  type CheckResetLinkRequest,
  type ConfirmEmailRequest,
  EmailNotConfirmed,
  type GoogleOutcome,
  InvalidCredentials,
  LinkExpired,
  type LinkSent,
  NotFound,
  NotSignedIn,
  type ProfileChange,
  type ResetLink,
  ResetLinkExpired,
  type ResetPasswordRequest,
  type SendLinkRequest,
  type SendResetLinkRequest,
  type SignedIn,
  type SignedOut,
  type SignInRequest,
  type SignOutRequest,
  SignOutRequestExpired,
  type SignUpRequest,
  TooManyAttempts,
  Unexpected
} from "./contract/index.ts"
export { ConfigError } from "./errors.ts"
export { type GoogleOutcomeOptions, InvalidInput } from "./internal/apiClient.ts"
