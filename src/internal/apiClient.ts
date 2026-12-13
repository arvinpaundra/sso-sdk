import { Context, Effect, Layer, Schema } from "effect"
import { FetchHttpClient, HttpClient, HttpClientError } from "effect/http"
import { HttpApiClient } from "effect/http-api"
import { type ResolvedTarget, resolveTarget, type SsoTarget } from "../config.ts"
import {
  type Account,
  type AccountExists,
  type AuthRequestExpired,
  CheckResetLinkRequest,
  ConfirmEmailRequest,
  type EmailNotConfirmed,
  type GoogleOutcome,
  type InvalidCredentials,
  type LinkExpired,
  type LinkSent,
  type NotFound,
  type NotSignedIn,
  ProfileChange,
  type ResetLink,
  type ResetLinkExpired,
  ResetPasswordRequest,
  SendLinkRequest,
  SendResetLinkRequest,
  type SignedIn,
  type SignedOut,
  SignInRequest,
  SignOutRequest,
  type SignOutRequestExpired,
  SignUpRequest,
  SsoApi,
  type TooManyAttempts,
  Unexpected
} from "../contract/index.ts"
import { ConfigError } from "../errors.ts"

/** The input broke the contract's rules (e.g. an invalid email, or a password over 72 bytes). Nothing was sent. */
export class InvalidInput extends Schema.TaggedError<InvalidInput>()("InvalidInput", {
  message: Schema.String
}) {}

export interface GoogleOutcomeOptions {
  /** The `auth_request_id` from the page's query. Without it the SSO reads its own short-lived cookie. */
  readonly authRequestId?: string | undefined
}

/**
 * The SSO's own JSON API (`/api/*`), for screens served on the SSO's host. Names are the actions,
 * not the routes; errors are the contract's tagged errors, plus {@link InvalidInput} and
 * `Unexpected` (with an empty `reference`) when the SSO could not be reached or answered off-contract.
 */
export interface SsoApiService {
  readonly signIn: (
    request: SignInRequest
  ) => Effect.Effect<
    SignedIn,
    InvalidCredentials | TooManyAttempts | EmailNotConfirmed | AuthRequestExpired | InvalidInput | Unexpected
  >
  readonly me: () => Effect.Effect<Account, NotSignedIn | Unexpected>
  /** Changes the signed-in person's name (trimmed first) and answers the account as it is now. */
  readonly changeProfile: (request: ProfileChange) => Effect.Effect<Account, NotSignedIn | InvalidInput | Unexpected>
  readonly googleOutcome: (
    options?: GoogleOutcomeOptions
  ) => Effect.Effect<GoogleOutcome, NotFound | InvalidInput | Unexpected>
  readonly signUp: (request: SignUpRequest) => Effect.Effect<LinkSent, AccountExists | InvalidInput | Unexpected>
  readonly confirmEmail: (
    request: ConfirmEmailRequest
  ) => Effect.Effect<SignedIn, LinkExpired | InvalidInput | Unexpected>
  readonly resendConfirmation: (request: SendLinkRequest) => Effect.Effect<LinkSent, InvalidInput | Unexpected>
  readonly requestPasswordReset: (request: SendResetLinkRequest) => Effect.Effect<LinkSent, InvalidInput | Unexpected>
  readonly checkResetLink: (
    request: CheckResetLinkRequest
  ) => Effect.Effect<ResetLink, ResetLinkExpired | InvalidInput | Unexpected>
  readonly resetPassword: (
    request: ResetPasswordRequest
  ) => Effect.Effect<SignedIn, ResetLinkExpired | InvalidInput | Unexpected>
  readonly signOut: (
    request?: SignOutRequest
  ) => Effect.Effect<SignedOut, SignOutRequestExpired | InvalidInput | Unexpected>
}

const validate = <S extends Schema.Constraint>(schema: S, input: unknown) =>
  (Schema.decodeUnknownEffect(schema)(input) as Effect.Effect<S["Type"], Schema.SchemaError>).pipe(
    Effect.mapError((error) => new InvalidInput({ message: error.message }))
  )

/** A transport failure or an answer the contract doesn't name becomes `Unexpected` without a Reference code. */
const unexpectedUnlessNamed = <A, E, R>(
  call: Effect.Effect<A, E | HttpClientError.HttpClientError | Schema.SchemaError, R>
): Effect.Effect<A, Exclude<E, HttpClientError.HttpClientError | Schema.SchemaError> | Unexpected, R> =>
  Effect.mapError(call, (error) =>
    HttpClientError.isHttpClientError(error) || Schema.isSchemaError(error)
      ? new Unexpected({ message: error.message, reference: "" })
      : (error as Exclude<E, HttpClientError.HttpClientError | Schema.SchemaError>)
  )

const make = (target: ResolvedTarget) =>
  Effect.gen(function* () {
    const client = yield* HttpApiClient.make(SsoApi, { baseUrl: target.issuer.href.replace(/\/$/, "") })

    return {
      signIn: (request) =>
        validate(SignInRequest, request).pipe(
          Effect.flatMap((payload) => unexpectedUnlessNamed(client.signIn.signIn({ payload })))
        ),
      me: () => unexpectedUnlessNamed(client.signIn.me()),
      changeProfile: (request) =>
        validate(ProfileChange, {
          ...request,
          name: typeof request.name === "string" ? request.name.trim() : request.name
        }).pipe(Effect.flatMap((payload) => unexpectedUnlessNamed(client.profile.changeProfile({ payload })))),
      googleOutcome: (options = {}) =>
        options.authRequestId === undefined || options.authRequestId === ""
          ? unexpectedUnlessNamed(client.signIn.googleOutcome({ query: {} }))
          : unexpectedUnlessNamed(client.signIn.googleOutcome({ query: { auth_request_id: options.authRequestId } })),
      signUp: (request) =>
        validate(SignUpRequest, request).pipe(
          Effect.flatMap((payload) => unexpectedUnlessNamed(client.signUp.signUp({ payload })))
        ),
      confirmEmail: (request) =>
        validate(ConfirmEmailRequest, request).pipe(
          Effect.flatMap((payload) => unexpectedUnlessNamed(client.signUp.confirmEmail({ payload })))
        ),
      resendConfirmation: (request) =>
        validate(SendLinkRequest, request).pipe(
          Effect.flatMap((payload) => unexpectedUnlessNamed(client.signUp.sendLink({ payload })))
        ),
      requestPasswordReset: (request) =>
        validate(SendResetLinkRequest, request).pipe(
          Effect.flatMap((payload) => unexpectedUnlessNamed(client.resetPassword.sendResetLink({ payload })))
        ),
      checkResetLink: (request) =>
        validate(CheckResetLinkRequest, request).pipe(
          Effect.flatMap((payload) => unexpectedUnlessNamed(client.resetPassword.checkResetLink({ payload })))
        ),
      resetPassword: (request) =>
        validate(ResetPasswordRequest, request).pipe(
          Effect.flatMap((payload) => unexpectedUnlessNamed(client.resetPassword.resetPassword({ payload })))
        ),
      signOut: (request = {}) =>
        validate(SignOutRequest, request).pipe(
          Effect.flatMap((payload) => unexpectedUnlessNamed(client.signOut.signOut({ payload })))
        )
    } satisfies SsoApiService
  })

/** Fetch with the configured implementation, and no tracing headers (they would force a CORS preflight). */
const httpLayer = (target: ResolvedTarget) =>
  FetchHttpClient.layer.pipe(
    Layer.provide(Layer.succeed(FetchHttpClient.Fetch)(target.fetch as typeof globalThis.fetch)),
    Layer.provide(Layer.succeed(HttpClient.TracerPropagationEnabled)(false))
  )

/** Builds the API client without a layer, for the Promise API. Throws {@link ConfigError}. */
export const makeSsoApiService = (target: SsoTarget): SsoApiService => {
  const resolved = resolveTarget(target)
  return Effect.runSync(make(resolved).pipe(Effect.provide(httpLayer(resolved))))
}

/** The SSO's JSON API as an Effect service. */
export class SsoApiClient extends Context.Service<SsoApiClient, SsoApiService>()("@arvinpaundra/sso-sdk/SsoApiClient") {
  /** Provides the client for an environment or issuer. Fails with {@link ConfigError}. */
  static readonly layer = (target: SsoTarget): Layer.Layer<SsoApiClient, ConfigError> =>
    Layer.effect(
      SsoApiClient,
      Effect.try({
        try: () => resolveTarget(target),
        catch: (error) => (error instanceof ConfigError ? error : new ConfigError({ message: String(error) }))
      }).pipe(Effect.flatMap((resolved) => make(resolved).pipe(Effect.provide(httpLayer(resolved)))))
    )
}
