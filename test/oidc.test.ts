import { describe, expect, test } from "bun:test"
import { Effect } from "effect"
import { Sso } from "../src/effect.ts"
import { createSsoClient, Environment, Prompt, type SsoClientConfig } from "../src/index.ts"
import { clientId, clientSecret, issuer, makeFakeSso, redirectUri, sid, subject } from "./fakeSso.ts"

const transactionSecret = "a-transaction-secret-of-32-chars!"

const setup = async (overrides: Partial<SsoClientConfig> = {}) => {
  const fake = await makeFakeSso()
  const sso = createSsoClient({
    issuer,
    clientId,
    clientSecret,
    redirectUri,
    postLogoutRedirectUri: "https://billing.test/",
    transactionSecret,
    fetch: fake.fetch,
    ...overrides
  })
  return { fake, sso }
}

const rejection = async (promise: Promise<unknown>) => {
  try {
    await promise
  } catch (error) {
    return error as Error & { _tag?: string }
  }
  throw new Error("expected a rejection")
}

describe("sign-in", () => {
  test("start builds an authorization code + PKCE S256 request", async () => {
    const { sso } = await setup()

    const { url, transaction } = await sso.signIn.start({ prompt: Prompt.None, maxAge: 300, returnTo: "/invoices" })
    const params = new URL(url).searchParams

    expect(url.startsWith(`${issuer}/authorize?`)).toBe(true)
    expect(params.get("client_id")).toBe(clientId)
    expect(params.get("redirect_uri")).toBe(redirectUri)
    expect(params.get("response_type")).toBe("code")
    expect(params.get("scope")).toBe("openid email profile")
    expect(params.get("code_challenge_method")).toBe("S256")
    expect(params.get("prompt")).toBe("none")
    expect(params.get("max_age")).toBe("300")
    expect(params.get("state")).toBe(transaction.state)
    expect(params.get("nonce")).toBe(transaction.nonce)
    expect(params.get("code_challenge")).not.toBe(transaction.codeVerifier)
    expect(transaction.returnTo).toBe("/invoices")
  })

  test("complete exchanges the code and returns the person", async () => {
    const { fake, sso } = await setup()
    const { url, transaction } = await sso.signIn.start({ returnTo: "/invoices" })

    const session = await sso.signIn.complete({ callbackUrl: fake.authorize(url), transaction })

    expect(session.subject).toBe(subject)
    expect(session.name).toBe("Ada Lovelace")
    expect(session.email).toBe("ada@example.com")
    expect(session.emailVerified).toBe(true)
    expect(session.picture).toBe("https://lh3.example.com/ada.png")
    expect(session.sid).toBe(sid)
    expect(session.returnTo).toBe("/invoices")
    expect(session.scopes).toEqual(["openid", "email", "profile"])
    expect(session.expiresAt.getTime()).toBeGreaterThan(Date.now() + 590_000)
  })

  test("a sealed transaction round-trips and completes the sign-in", async () => {
    const { fake, sso } = await setup()
    const { url, transaction } = await sso.signIn.start()

    const sealed = await sso.transaction.seal(transaction)
    expect(sealed).not.toContain(transaction.codeVerifier)
    expect(await sso.transaction.unseal(sealed)).toEqual(transaction)

    const session = await sso.signIn.complete({ callbackUrl: fake.authorize(url), transaction: sealed })
    expect(session.subject).toBe(subject)
  })

  test("a tampered sealed transaction is TransactionInvalid", async () => {
    const { fake, sso } = await setup()
    const { url, transaction } = await sso.signIn.start()
    const sealed = await sso.transaction.seal(transaction)

    const error = await rejection(sso.signIn.complete({ callbackUrl: fake.authorize(url), transaction: `${sealed}x` }))

    expect(error._tag).toBe("TransactionInvalid")
  })

  test("a transaction older than the SSO keeps a sign-in is TransactionInvalid", async () => {
    const { fake, sso } = await setup()
    const { url, transaction } = await sso.signIn.start()

    const error = await rejection(
      sso.signIn.complete({
        callbackUrl: fake.authorize(url),
        transaction: { ...transaction, createdAt: transaction.createdAt - 31 * 60 }
      })
    )

    expect(error._tag).toBe("TransactionInvalid")
  })

  test("a silent sign-in with no SSO session is LoginRequired", async () => {
    const { fake, sso } = await setup()
    const { url, transaction } = await sso.signIn.start({ prompt: Prompt.None })

    const error = await rejection(
      sso.signIn.complete({ callbackUrl: fake.authorize(url, { error: "login_required" }), transaction })
    )

    expect(error._tag).toBe("LoginRequired")
    expect(error).toBeInstanceOf(Error)
  })

  test("access_denied is AccessDenied, any other OAuth error AuthorizationFailed", async () => {
    const { fake, sso } = await setup()
    const first = await sso.signIn.start()
    const second = await sso.signIn.start()

    const denied = await rejection(
      sso.signIn.complete({
        callbackUrl: fake.authorize(first.url, { error: "access_denied" }),
        transaction: first.transaction
      })
    )
    const failed = await rejection(
      sso.signIn.complete({
        callbackUrl: fake.authorize(second.url, { error: "server_error" }),
        transaction: second.transaction
      })
    )

    expect(denied._tag).toBe("AccessDenied")
    expect(failed._tag).toBe("AuthorizationFailed")
  })

  test("a callback for another sign-in is StateMismatch", async () => {
    const { fake, sso } = await setup()
    const { url, transaction } = await sso.signIn.start()

    const error = await rejection(
      sso.signIn.complete({ callbackUrl: fake.authorize(url, { state: "forged" }), transaction })
    )

    expect(error._tag).toBe("StateMismatch")
  })

  test("a wrong client secret is TokenExchangeFailed with the OAuth error", async () => {
    const { fake, sso } = await setup()
    fake.rotateSecret("another-secret")
    const { url, transaction } = await sso.signIn.start()

    const error = (await rejection(sso.signIn.complete({ callbackUrl: fake.authorize(url), transaction }))) as Error & {
      _tag: string
      error?: string
      status?: number
    }

    expect(error._tag).toBe("TokenExchangeFailed")
    expect(error.error).toBe("invalid_client")
    expect(error.status).toBe(401)
  })

  test("an ID token signed with an unknown key is InvalidToken", async () => {
    const { fake, sso } = await setup()
    await fake.useUnknownKey()
    const { url, transaction } = await sso.signIn.start()

    const error = await rejection(sso.signIn.complete({ callbackUrl: fake.authorize(url), transaction }))

    expect(error._tag).toBe("InvalidToken")
  })

  test("returnTo must be a path in the app", async () => {
    const { sso } = await setup()

    await expect(sso.signIn.start({ returnTo: "https://evil.test" })).rejects.toThrow("returnTo")
    await expect(sso.signIn.start({ returnTo: "//evil.test" })).rejects.toThrow("returnTo")
  })
})

describe("sign-out", () => {
  test("the sign-out URL names the person and where to return", async () => {
    const { sso } = await setup()

    const url = new URL(await sso.signOut.url({ idTokenHint: "id.token.here", state: "xyz" }))

    expect(`${url.origin}${url.pathname}`).toBe(`${issuer}/logout`)
    expect(url.searchParams.get("client_id")).toBe(clientId)
    expect(url.searchParams.get("id_token_hint")).toBe("id.token.here")
    expect(url.searchParams.get("post_logout_redirect_uri")).toBe("https://billing.test/")
    expect(url.searchParams.get("state")).toBe("xyz")
  })

  test("a valid logout token names the subject and the SSO session", async () => {
    const { fake, sso } = await setup()

    const notice = await sso.backchannel.verify(await fake.logoutToken())

    expect(notice.subject).toBe(subject)
    expect(notice.sid).toBe(sid)
    expect(notice.jti).toBeString()
  })

  test("verifyRequest reads logout_token from the form body", async () => {
    const { fake, sso } = await setup()
    const request = new Request("https://billing.test/auth/backchannel", {
      method: "POST",
      body: new URLSearchParams({ logout_token: await fake.logoutToken() })
    })

    const notice = await sso.backchannel.verifyRequest(request)

    expect(notice.sid).toBe(sid)
  })

  test.each([
    ["without the logout event", { drop: ["events"] }],
    ["with a nonce", { claims: { nonce: "n" } }],
    ["with another typ", { typ: "JWT" }],
    ["for another client", { claims: { aud: "another-app" } }],
    ["without a jti", { drop: ["jti"] }],
    ["naming neither sub nor sid", { drop: ["sub", "sid"] }]
  ])("a logout token %s is InvalidToken", async (_, change) => {
    const { fake, sso } = await setup()

    const error = await rejection(sso.backchannel.verify(await fake.logoutToken(change)))

    expect(error._tag).toBe("InvalidToken")
  })
})

describe("tokens and profile", () => {
  test("an access token verifies, with or without the Bearer prefix", async () => {
    const { fake, sso } = await setup()
    const token = await fake.accessToken({ scope: ["openid", "email"] })

    const claims = await sso.accessToken.verify(`Bearer ${token}`)

    expect(claims.subject).toBe(subject)
    expect(claims.clientId).toBe(clientId)
    expect(claims.scopes).toEqual(["openid", "email"])
    expect((await sso.accessToken.verify(token)).subject).toBe(subject)
  })

  test("an access token for another audience is InvalidToken", async () => {
    const { fake, sso } = await setup()

    const error = await rejection(sso.accessToken.verify(await fake.accessToken({ aud: "another-app" })))

    expect(error._tag).toBe("InvalidToken")
  })

  test("userInfo reads the profile", async () => {
    const { sso } = await setup()

    const info = await sso.userInfo("an-access-token", subject)

    expect(info).toEqual({
      subject,
      name: "Ada Lovelace",
      email: "ada@example.com",
      emailVerified: true,
      picture: "https://lh3.example.com/ada.png"
    })
  })
})

describe("configuration", () => {
  const base = { clientId, clientSecret, redirectUri }

  test("an environment maps to its issuer", async () => {
    const seen: Array<string> = []
    const sso = createSsoClient({
      ...base,
      environment: Environment.Development,
      fetch: async (input) => {
        seen.push(String(input instanceof Request ? input.url : input))
        return new Response("down", { status: 503 })
      }
    })

    const error = await rejection(sso.signOut.url())

    expect(error._tag).toBe("DiscoveryFailed")
    expect(seen[0]).toBe("https://sso-dev.arvinpaundra.xyz/.well-known/openid-configuration")
  })

  test.each([
    ["no environment or issuer", {}],
    ["an http issuer that isn't local", { issuer: "http://sso.test" }],
    ["an unknown environment", { environment: "staging" }],
    ["a short transaction secret", { issuer, transactionSecret: "short" }],
    ["an unknown scope", { issuer, scopes: ["offline_access"] }]
  ])("%s is a ConfigError", (_, config) => {
    expect(() => createSsoClient({ ...base, ...(config as Partial<SsoClientConfig>) })).toThrow(
      expect.objectContaining({ _tag: "ConfigError" })
    )
  })

  test("http is allowed for a local issuer", () => {
    expect(() => createSsoClient({ ...base, issuer: "http://localhost:8000" })).not.toThrow()
  })
})

describe("Effect API", () => {
  test("Sso.layer provides the client and errors are typed", async () => {
    const fake = await makeFakeSso()

    const program = Effect.gen(function* () {
      const sso = yield* Sso
      const { url, transaction } = yield* sso.signIn.start({ prompt: Prompt.None })
      return yield* sso.signIn.complete({ callbackUrl: fake.authorize(url, { error: "login_required" }), transaction })
    }).pipe(
      Effect.map((session) => session.subject),
      Effect.catchTag("LoginRequired", () => Effect.succeed("not signed in")),
      Effect.provide(Sso.layer({ issuer, clientId, clientSecret, redirectUri, fetch: fake.fetch }))
    )

    expect(await Effect.runPromise(program)).toBe("not signed in")
  })
})
