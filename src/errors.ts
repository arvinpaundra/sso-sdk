import { Schema } from "effect"

/**
 * Errors of the OpenID Connect client. Each has a `_tag` to switch on, is an `Error` (so it can be
 * thrown and caught), and in the Effect API appears in the error type of the call that can fail with it.
 */

/** The client's configuration is missing or invalid. */
export class ConfigError extends Schema.TaggedError<ConfigError>()("ConfigError", {
  message: Schema.String
}) {}

/** The SSO's discovery document (`/.well-known/openid-configuration`) could not be fetched or read. */
export class DiscoveryFailed extends Schema.TaggedError<DiscoveryFailed>()("DiscoveryFailed", {
  message: Schema.String
}) {}

/**
 * A silent sign-in (`Prompt.None`) found no SSO session: the person is not signed in. Nothing was
 * shown to them. Start a normal sign-in to ask them.
 */
export class LoginRequired extends Schema.TaggedError<LoginRequired>()("LoginRequired", {
  message: Schema.String
}) {}

/** The person, or the SSO on their behalf, refused the sign-in. */
export class AccessDenied extends Schema.TaggedError<AccessDenied>()("AccessDenied", {
  message: Schema.String
}) {}

/** The SSO sent the person back with any other OAuth error (`error` is the OAuth error code). */
export class AuthorizationFailed extends Schema.TaggedError<AuthorizationFailed>()("AuthorizationFailed", {
  error: Schema.String,
  message: Schema.String
}) {}

/** The callback does not belong to this sign-in: its `state` differs, or it carries no code. */
export class StateMismatch extends Schema.TaggedError<StateMismatch>()("StateMismatch", {
  message: Schema.String
}) {}

/** The saved sign-in (the transaction) is missing, tampered with, or older than the SSO keeps it. */
export class TransactionInvalid extends Schema.TaggedError<TransactionInvalid>()("TransactionInvalid", {
  message: Schema.String
}) {}

/** The SSO refused to exchange the code for tokens, or could not be reached. */
export class TokenExchangeFailed extends Schema.TaggedError<TokenExchangeFailed>()("TokenExchangeFailed", {
  message: Schema.String,
  error: Schema.optionalKey(Schema.String),
  status: Schema.optionalKey(Schema.Number)
}) {}

/** A token (ID, access or logout token) failed its signature or claim checks. */
export class InvalidToken extends Schema.TaggedError<InvalidToken>()("InvalidToken", {
  message: Schema.String
}) {}

/** The SSO's `/userinfo` refused the access token or could not be reached. */
export class UserInfoFailed extends Schema.TaggedError<UserInfoFailed>()("UserInfoFailed", {
  message: Schema.String,
  status: Schema.optionalKey(Schema.Number)
}) {}

/** The SSO refused this client's id and secret (wrong, missing, or not a registered Client). */
export class InvalidClient extends Schema.TaggedError<InvalidClient>()("InvalidClient", {
  message: Schema.String
}) {}

/**
 * An account lookup failed: the SSO could not be reached, answered off-contract, or failed itself.
 * `reference` is the SSO's Reference code when it reported one; quote it when asking the Operator.
 */
export class AccountLookupFailed extends Schema.TaggedError<AccountLookupFailed>()("AccountLookupFailed", {
  message: Schema.String,
  status: Schema.optionalKey(Schema.Number),
  reference: Schema.optionalKey(Schema.String)
}) {}

export type SsoError =
  | ConfigError
  | DiscoveryFailed
  | LoginRequired
  | AccessDenied
  | AuthorizationFailed
  | StateMismatch
  | TransactionInvalid
  | TokenExchangeFailed
  | InvalidToken
  | UserInfoFailed
  | InvalidClient
  | AccountLookupFailed

const tags = new Set<string>([
  "ConfigError",
  "DiscoveryFailed",
  "LoginRequired",
  "AccessDenied",
  "AuthorizationFailed",
  "StateMismatch",
  "TransactionInvalid",
  "TokenExchangeFailed",
  "InvalidToken",
  "UserInfoFailed",
  "InvalidClient",
  "AccountLookupFailed"
])

/** Narrows a caught value to an error of this client. */
export const isSsoError = (error: unknown): error is SsoError =>
  error instanceof Error && "_tag" in error && typeof error._tag === "string" && tags.has(error._tag)
