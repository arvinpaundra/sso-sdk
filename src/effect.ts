/**
 * The Effect API: the OpenID Connect client (`Sso`) and the SSO's JSON API (`SsoApiClient`) as
 * services, with typed errors.
 *
 * ```ts
 * import { Sso } from "@arvinpaundra/sso-sdk/effect"
 *
 * const program = Effect.gen(function* () {
 *   const sso = yield* Sso
 *   return yield* sso.signIn.complete({ callbackUrl, transaction })
 * }).pipe(Effect.catchTag("LoginRequired", () => …))
 *
 * program.pipe(Effect.provide(Sso.layerFromEnv))
 * ```
 */
import { Context, Effect, Layer } from "effect"
import { configFromEnv, resolveConfig, type SsoClientConfig } from "./config.ts"
import { ConfigError } from "./errors.ts"
import { makeSso, type SsoService } from "./oidc.ts"

const resolve = (config: SsoClientConfig) =>
  Effect.try({
    try: () => resolveConfig(config),
    catch: (error) => (error instanceof ConfigError ? error : new ConfigError({ message: String(error) }))
  })

/** The OpenID Connect client for an app backend. */
export class Sso extends Context.Service<Sso, SsoService>()("@arvinpaundra/sso-sdk/Sso") {
  /** Provides the client from explicit configuration. */
  static readonly layer = (config: SsoClientConfig): Layer.Layer<Sso, ConfigError> =>
    Layer.effect(Sso, Effect.map(resolve(config), makeSso))

  /** Provides the client from `SSO_*` environment variables (see `configFromEnv`). */
  static readonly layerFromEnv: Layer.Layer<Sso, ConfigError> = Layer.effect(
    Sso,
    configFromEnv.pipe(Effect.flatMap(resolve), Effect.map(makeSso))
  )
}

export type { Fetch, SsoClientConfig, SsoTarget } from "./config.ts"
export { configFromEnv } from "./config.ts"
export * from "./constants.ts"
export * from "./errors.ts"
export {
  type GoogleOutcomeOptions,
  InvalidInput,
  SsoApiClient,
  type SsoApiService
} from "./internal/apiClient.ts"
export type {
  AccessTokenClaims,
  CompleteSignInOptions,
  ConnectedAccount,
  LogoutNotice,
  Session,
  SignOutUrlOptions,
  SsoService,
  StartedSignIn,
  StartSignInOptions,
  Transaction,
  UserInfo,
  VerifyAccessTokenOptions
} from "./oidc.ts"
