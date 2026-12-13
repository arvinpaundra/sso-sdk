/**
 * Predefined values. Each is a plain object plus a union type of its values, so callers can write
 * either `Prompt.None` or `"none"`, and unused values tree-shake away.
 */

/** Where the SSO runs. Each one maps to an issuer in {@link Issuers}. */
export const Environment = {
  Production: "production",
  Development: "development"
} as const
export type Environment = (typeof Environment)[keyof typeof Environment]

/** The issuer (the SSO's base URL) of each {@link Environment}. */
export const Issuers: Readonly<Record<Environment, string>> = {
  production: "https://sso.arvinpaundra.xyz",
  development: "https://sso-dev.arvinpaundra.xyz"
}

/**
 * How the sign-in behaves when it starts.
 * - `None`: never shows a page. Signs the person in if the SSO already has a session; otherwise the
 *   sign-in ends with `LoginRequired`. Use it to check silently whether someone is signed in.
 * - `Login`: always asks for the password or Google, even with a live SSO session.
 */
export const Prompt = {
  None: "none",
  Login: "login"
} as const
export type Prompt = (typeof Prompt)[keyof typeof Prompt]

/** The scopes the SSO grants. All three are requested unless a client asks for fewer. */
export const Scope = {
  OpenId: "openid",
  Email: "email",
  Profile: "profile"
} as const
export type Scope = (typeof Scope)[keyof typeof Scope]

export const DefaultScopes: ReadonlyArray<Scope> = [Scope.OpenId, Scope.Email, Scope.Profile]

/** What a Google sign-in ended with, as `googleOutcome()` answers it. */
export const GoogleOutcomeTag = {
  Cancelled: "Cancelled",
  EmailHasPassword: "EmailHasPassword",
  EmailNotVerified: "EmailNotVerified"
} as const
export type GoogleOutcomeTag = (typeof GoogleOutcomeTag)[keyof typeof GoogleOutcomeTag]

/** How a person whose email already has an account goes on, as `AccountExists.state` says it. */
export const AccountState = {
  Password: "password",
  Google: "google",
  Unconfirmed: "unconfirmed"
} as const
export type AccountState = (typeof AccountState)[keyof typeof AccountState]

/** How long the SSO keeps a pending sign-in (an Auth Request) before it must start again. */
export const SignInLifetimeSeconds = 30 * 60
