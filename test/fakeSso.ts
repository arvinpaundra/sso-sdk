/**
 * A fake SSO behind a `fetch` function: discovery, keys, the token endpoint (with PKCE and
 * `client_secret_basic` checks), userinfo and canned `/api` answers. It signs with ES256 like the
 * real one, and `authorize` plays the browser's trip through `/authorize`.
 */
import * as jose from "jose"

export const issuer = "https://sso.test"
export const clientId = "billing"
export const clientSecret = "s3cret-s3cret-s3cret-s3cret-s3cret"
export const redirectUri = "https://billing.test/auth/callback"
export const subject = "acc_01234567890123456789012345"
export const sid = "2b1f6c1e-6a39-4c1b-9d55-1f0d7c2f0e11"

interface PendingCode {
  readonly codeChallenge: string
  readonly nonce: string | undefined
  readonly redirectUri: string
}

export interface ApiCall {
  readonly method: string
  readonly path: string
  readonly query: URLSearchParams
  readonly body: unknown
}

export const makeFakeSso = async () => {
  const { privateKey, publicKey } = await jose.generateKeyPair("ES256", { extractable: true })
  const jwk = { ...(await jose.exportJWK(publicKey)), kid: "key-1", alg: "ES256", use: "sig" }

  const codes = new Map<string, PendingCode>()
  const apiCalls: Array<ApiCall> = []
  let apiAnswer: { status: number; body: unknown } = { status: 200, body: {} }
  let signingKey: CryptoKey = privateKey
  let secret = clientSecret

  const sign = (claims: jose.JWTPayload, typ = "JWT", key: CryptoKey = signingKey) =>
    new jose.SignJWT(claims).setProtectedHeader({ alg: "ES256", kid: "key-1", typ }).sign(key)

  const now = () => Math.floor(Date.now() / 1000)

  const profile = {
    name: "Ada Lovelace",
    email: "ada@example.com",
    email_verified: true,
    picture: "https://lh3.example.com/ada.png"
  }

  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })

  // RFC 6749 §2.3.1: both halves are form-urlencoded before base64, as Go's QueryUnescape reads them.
  const authenticates = (request: Request) => {
    const [id, password] = atob((request.headers.get("authorization") ?? "").replace(/^Basic /, ""))
      .split(":")
      .map((part) => decodeURIComponent(part.replaceAll("+", " ")))
    return id === clientId && password === secret
  }

  /** Accounts linked to this Client, as `/api/accounts/lookup` answers them. */
  const linked = new Map<string, { subject: string; name: string; pictureUrl: string | null }>()
  const lookupBatches: Array<ReadonlyArray<string>> = []
  let lookupAnswer: { status: number; body: unknown } | undefined

  const lookup = async (request: Request) => {
    if (lookupAnswer !== undefined) {
      return json(lookupAnswer.body, lookupAnswer.status)
    }
    if (request.headers.has("origin") || !authenticates(request)) {
      return json({ _tag: "InvalidClient", message: "client authentication failed" }, 401)
    }
    const { subjects } = (await request.json()) as { subjects: Array<string> }
    if (!Array.isArray(subjects) || subjects.length < 1 || subjects.length > 200) {
      return new Response(null, { status: 400 })
    }
    lookupBatches.push(subjects)
    const accounts = [...new Set(subjects)].flatMap((subject) => {
      const account = linked.get(subject)
      return account === undefined ? [] : [account]
    })
    return json({ accounts })
  }

  const token = async (request: Request) => {
    if (!authenticates(request)) {
      return json({ error: "invalid_client", error_description: "client authentication failed" }, 401)
    }

    const form = new URLSearchParams(await request.text())
    const pending = codes.get(form.get("code") ?? "")
    codes.delete(form.get("code") ?? "")

    const verifier = form.get("code_verifier") ?? ""
    const challenge = jose.base64url.encode(
      new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))
    )
    if (
      pending === undefined ||
      pending.codeChallenge !== challenge ||
      pending.redirectUri !== form.get("redirect_uri")
    ) {
      return json({ error: "invalid_grant", error_description: "code or verifier is invalid" }, 400)
    }

    const base = { iss: issuer, sub: subject, aud: clientId, iat: now(), exp: now() + 600 }

    return json({
      token_type: "Bearer",
      expires_in: 600,
      scope: "openid email profile",
      access_token: await sign({ ...base, client_id: clientId, scope: ["openid", "email", "profile"] }),
      id_token: await sign({ ...base, nonce: pending.nonce, sid, auth_time: now(), ...profile })
    })
  }

  const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init)
    const url = new URL(request.url)

    if (url.origin !== issuer) {
      return new Response("unknown host", { status: 502 })
    }

    switch (url.pathname) {
      case "/.well-known/openid-configuration":
        return json({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/oauth/token`,
          userinfo_endpoint: `${issuer}/userinfo`,
          jwks_uri: `${issuer}/keys`,
          end_session_endpoint: `${issuer}/logout`,
          id_token_signing_alg_values_supported: ["ES256"],
          code_challenge_methods_supported: ["S256"],
          backchannel_logout_supported: true,
          backchannel_logout_session_supported: true
        })
      case "/keys":
        return json({ keys: [jwk] })
      case "/oauth/token":
        return token(request)
      case "/userinfo":
        return request.headers.get("authorization")?.startsWith("Bearer ")
          ? json({ sub: subject, ...profile })
          : new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } })
    }

    if (url.pathname === "/api/accounts/lookup" && request.method === "POST") {
      return lookup(request)
    }

    if (url.pathname.startsWith("/api/")) {
      const text = await request.text()
      apiCalls.push({
        method: request.method,
        path: url.pathname,
        query: url.searchParams,
        body: text === "" ? undefined : JSON.parse(text)
      })
      return json(apiAnswer.body, apiAnswer.status)
    }

    return new Response("not found", { status: 404 })
  }

  return {
    fetch,
    apiCalls,
    /** Links accounts to this Client, for `/api/accounts/lookup`. */
    link: (...accounts: Array<{ subject: string; name: string; pictureUrl: string | null }>) => {
      for (const account of accounts) {
        linked.set(account.subject, account)
      }
    },
    /** The subjects of each lookup request that got through. */
    lookupBatches,
    /** Every later lookup answers this instead. */
    answerLookup: (status: number, body: unknown) => {
      lookupAnswer = { status, body }
    },
    /** The next `/api` answer. */
    answerApi: (status: number, body: unknown) => {
      apiAnswer = { status, body }
    },
    /** Signs every later token with a key that is not in `/keys`. */
    useUnknownKey: async () => {
      signingKey = (await jose.generateKeyPair("ES256")).privateKey
    },
    rotateSecret: (next: string) => {
      secret = next
    },
    /** Plays `/authorize` for a signed-in person: the callback URL the browser comes back to. */
    authorize: (authorizeUrl: string, outcome: { error?: string; state?: string } = {}) => {
      const params = new URL(authorizeUrl).searchParams
      const callback = new URL(params.get("redirect_uri") ?? "")
      callback.searchParams.set("state", outcome.state ?? params.get("state") ?? "")

      if (outcome.error !== undefined) {
        callback.searchParams.set("error", outcome.error)
        return callback.href
      }

      const code = crypto.randomUUID()
      codes.set(code, {
        codeChallenge: params.get("code_challenge") ?? "",
        nonce: params.get("nonce") ?? undefined,
        redirectUri: params.get("redirect_uri") ?? ""
      })
      callback.searchParams.set("code", code)
      return callback.href
    },
    /** A logout token as the SSO sends it; `change` edits claims or the header type. */
    logoutToken: (change: { claims?: Record<string, unknown>; typ?: string; drop?: Array<string> } = {}) => {
      const claims: Record<string, unknown> = {
        iss: issuer,
        sub: subject,
        aud: clientId,
        iat: now(),
        exp: now() + 120,
        jti: crypto.randomUUID(),
        sid,
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
        ...change.claims
      }
      for (const name of change.drop ?? []) {
        delete claims[name]
      }
      return sign(claims as jose.JWTPayload, change.typ ?? "logout+jwt")
    },
    accessToken: (claims: Record<string, unknown> = {}) =>
      sign({ iss: issuer, sub: subject, aud: clientId, iat: now(), exp: now() + 600, client_id: clientId, ...claims })
  }
}
