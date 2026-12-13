import { Config, Effect, Option, Redacted } from "effect"
import { DefaultScopes, Environment, Issuers, Scope } from "./constants.ts"
import { ConfigError } from "./errors.ts"

/** A `fetch`-compatible function. */
export type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>

/** Where the SSO is: a preset {@link Environment}, or an issuer URL that overrides it. */
export interface SsoTarget {
  /** A preset SSO. Ignored when `issuer` is given. */
  readonly environment?: Environment | undefined
  /** The SSO's base URL, e.g. `http://localhost:8000` for a local server. Wins over `environment`. */
  readonly issuer?: string | URL | undefined
  /** Replaces `globalThis.fetch`, e.g. in tests. */
  readonly fetch?: Fetch | undefined
}

/** How an app backend signs people in with the SSO. Values come from the Operator's Client registration. */
export interface SsoClientConfig extends SsoTarget {
  readonly clientId: string
  readonly clientSecret: string | Redacted.Redacted<string>
  /** Must match one of the Client's registered redirect URIs exactly. */
  readonly redirectUri: string
  /** Where the SSO sends the person after sign-out. Must be registered for the Client. */
  readonly postLogoutRedirectUri?: string | undefined
  /** Defaults to `openid email profile`. `openid` is always included. */
  readonly scopes?: ReadonlyArray<Scope> | undefined
  /**
   * Encrypts the sign-in transaction into a cookie-safe string (`transaction.seal`). At least 32
   * characters. Without it, the app stores the transaction itself.
   */
  readonly transactionSecret?: string | Redacted.Redacted<string> | undefined
  /** Seconds of clock difference to accept in token times. Defaults to 5. */
  readonly clockTolerance?: number | undefined
  /** Milliseconds before a request to the SSO is abandoned. Defaults to 10 000. */
  readonly timeout?: number | undefined
}

export interface ResolvedTarget {
  readonly issuer: URL
  readonly fetch: Fetch
}

export interface ResolvedConfig extends ResolvedTarget {
  readonly clientId: string
  readonly clientSecret: Redacted.Redacted<string>
  readonly redirectUri: string
  readonly postLogoutRedirectUri: string | undefined
  readonly scopes: ReadonlyArray<Scope>
  readonly transactionSecret: Redacted.Redacted<string> | undefined
  readonly clockTolerance: number
  readonly timeout: number
}

const environments = new Set<string>(Object.values(Environment))
const scopes = new Set<string>(Object.values(Scope))

const isLocal = (url: URL) => url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]"

const parseUrl = (value: string | URL, name: string): URL => {
  try {
    return new URL(value)
  } catch {
    throw new ConfigError({ message: `${name} is not an absolute URL: ${String(value)}` })
  }
}

const redact = (value: string | Redacted.Redacted<string>) =>
  Redacted.isRedacted(value) ? value : Redacted.make(value)

/** Resolves where the SSO is. Throws {@link ConfigError}. */
export const resolveTarget = (target: SsoTarget): ResolvedTarget => {
  let issuer: URL

  if (target.issuer !== undefined && target.issuer !== "") {
    issuer = parseUrl(target.issuer, "issuer")
  } else if (target.environment !== undefined) {
    if (!environments.has(target.environment)) {
      throw new ConfigError({
        message: `environment must be one of ${[...environments].join(", ")}, got ${target.environment}`
      })
    }
    issuer = new URL(Issuers[target.environment])
  } else {
    throw new ConfigError({ message: "give an environment or an issuer" })
  }

  if (issuer.protocol !== "https:" && !(issuer.protocol === "http:" && isLocal(issuer))) {
    throw new ConfigError({ message: `issuer must be https (http only for localhost), got ${issuer.href}` })
  }

  // The issuer identifier has no trailing slash; discovery and token `iss` compare it exactly.
  issuer = new URL(issuer.href.replace(/\/+$/, ""))

  return {
    issuer,
    fetch: target.fetch ?? ((input, init) => globalThis.fetch(input, init))
  }
}

/** Checks the configuration and fills in defaults. Throws {@link ConfigError}. */
export const resolveConfig = (config: SsoClientConfig): ResolvedConfig => {
  const target = resolveTarget(config)

  if (config.clientId === "") {
    throw new ConfigError({ message: "clientId is required" })
  }

  const clientSecret = redact(config.clientSecret)
  if (Redacted.value(clientSecret) === "") {
    throw new ConfigError({ message: "clientSecret is required" })
  }

  parseUrl(config.redirectUri, "redirectUri")
  if (config.postLogoutRedirectUri !== undefined) {
    parseUrl(config.postLogoutRedirectUri, "postLogoutRedirectUri")
  }

  for (const scope of config.scopes ?? []) {
    if (!scopes.has(scope)) {
      throw new ConfigError({ message: `unknown scope ${scope}; the SSO grants ${[...scopes].join(", ")}` })
    }
  }
  const requested = new Set<Scope>([Scope.OpenId, ...(config.scopes ?? DefaultScopes)])

  const transactionSecret = config.transactionSecret === undefined ? undefined : redact(config.transactionSecret)
  if (transactionSecret !== undefined && Redacted.value(transactionSecret).length < 32) {
    throw new ConfigError({ message: "transactionSecret must be at least 32 characters" })
  }

  return {
    ...target,
    clientId: config.clientId,
    clientSecret,
    redirectUri: config.redirectUri,
    postLogoutRedirectUri: config.postLogoutRedirectUri,
    scopes: [...requested],
    transactionSecret,
    clockTolerance: config.clockTolerance ?? 5,
    timeout: config.timeout ?? 10_000
  }
}

const optional = <A>(config: Config.Config<A>) => Config.option(config).pipe(Config.map(Option.getOrUndefined))

/**
 * Reads the client configuration from the environment:
 *
 * | Variable | |
 * |---|---|
 * | `SSO_ENVIRONMENT` | `production` or `development` |
 * | `SSO_ISSUER` | overrides `SSO_ENVIRONMENT` |
 * | `SSO_CLIENT_ID`, `SSO_CLIENT_SECRET`, `SSO_REDIRECT_URI` | required |
 * | `SSO_POST_LOGOUT_REDIRECT_URI`, `SSO_TRANSACTION_SECRET` | optional |
 * | `SSO_SCOPES` | optional, space-separated |
 */
export const configFromEnv: Effect.Effect<SsoClientConfig, ConfigError> = Config.all({
  environment: optional(Config.Literals([Environment.Production, Environment.Development], "SSO_ENVIRONMENT")),
  issuer: optional(Config.String("SSO_ISSUER")),
  clientId: Config.String("SSO_CLIENT_ID"),
  clientSecret: Config.Redacted("SSO_CLIENT_SECRET"),
  redirectUri: Config.String("SSO_REDIRECT_URI"),
  postLogoutRedirectUri: optional(Config.String("SSO_POST_LOGOUT_REDIRECT_URI")),
  transactionSecret: optional(Config.Redacted("SSO_TRANSACTION_SECRET")),
  scopes: optional(Config.String("SSO_SCOPES"))
}).pipe(
  Effect.map(
    ({ scopes, ...rest }): SsoClientConfig => ({
      ...rest,
      scopes: scopes === undefined ? undefined : (scopes.split(/\s+/).filter((scope) => scope !== "") as Array<Scope>)
    })
  ),
  Effect.mapError((error) => new ConfigError({ message: error.message }))
)
