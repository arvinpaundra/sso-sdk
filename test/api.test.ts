import { describe, expect, test } from "bun:test"
import { Effect } from "effect"
import {
  createSsoApi,
  type Environment,
  InvalidCredentials,
  isSsoApiError,
  readLocation,
  Unexpected
} from "../src/api.ts"
import { SsoApiClient } from "../src/effect.ts"
import { issuer, makeFakeSso } from "./fakeSso.ts"

const setup = async () => {
  const fake = await makeFakeSso()
  return { fake, api: createSsoApi({ issuer, fetch: fake.fetch }) }
}

const rejection = async (promise: Promise<unknown>) => {
  try {
    await promise
  } catch (error) {
    return error as Error & { _tag?: string }
  }
  throw new Error("expected a rejection")
}

describe("API client", () => {
  test("signIn posts the contract's payload to the issuer and answers where to go", async () => {
    const { fake, api } = await setup()
    fake.answerApi(200, { redirect: "/authorize/callback?id=1" })

    const signedIn = await api.signIn({ authRequestId: "ar_1", email: "ada@example.com", password: "pw" })

    expect(signedIn).toEqual({ redirect: "/authorize/callback?id=1" })
    expect(fake.apiCalls).toEqual([
      {
        method: "POST",
        path: "/api/sign-in",
        query: new URLSearchParams(),
        body: { authRequestId: "ar_1", email: "ada@example.com", password: "pw" }
      }
    ])
  })

  test("an undefined optional field is left out, so URL values pass as they are", async () => {
    const { fake, api } = await setup()
    fake.answerApi(200, { redirect: "/" })

    await api.signIn({
      authRequestId: readLocation("https://sso.test/login").authRequestId,
      email: "a@b.co",
      password: "p"
    })

    expect(fake.apiCalls[0]?.body).toEqual({ email: "a@b.co", password: "p" })
  })

  test("changeProfile trims the name and PATCHes /api/me", async () => {
    const { fake, api } = await setup()
    fake.answerApi(200, { name: "Ada King", email: "ada@example.com", pictureUrl: null })

    const account = await api.changeProfile({ name: "  Ada King  " })

    expect(account).toEqual({ name: "Ada King", email: "ada@example.com", pictureUrl: null })
    expect(fake.apiCalls).toEqual([
      { method: "PATCH", path: "/api/me", query: new URLSearchParams(), body: { name: "Ada King" } }
    ])
  })

  test("changeProfile refuses a blank name without sending it", async () => {
    const { fake, api } = await setup()

    await expect(api.changeProfile({ name: "   " })).rejects.toMatchObject({ _tag: "InvalidInput" })
    expect(fake.apiCalls).toEqual([])
  })

  test("an error the contract names rejects with that error", async () => {
    const { fake, api } = await setup()
    fake.answerApi(401, { _tag: "InvalidCredentials", message: "no match" })

    const error = await rejection(api.signIn({ email: "ada@example.com", password: "wrong" }))

    expect(error).toBeInstanceOf(InvalidCredentials)
    expect(isSsoApiError(error)).toBe(true)
  })

  test("an error with fields keeps them", async () => {
    const { fake, api } = await setup()
    fake.answerApi(409, { _tag: "AccountExists", message: "exists", email: "ada@example.com", state: "google" })

    const error = (await rejection(
      api.signUp({ name: "Ada", email: "ada@example.com", password: "correct horse battery" })
    )) as Error & { _tag: string; state: string }

    expect(error._tag).toBe("AccountExists")
    expect(error.state).toBe("google")
  })

  test("input that breaks the contract is InvalidInput and nothing is sent", async () => {
    const { fake, api } = await setup()

    const error = await rejection(api.signUp({ name: "Ada", email: "not-an-email", password: "short" }))

    expect(error._tag).toBe("InvalidInput")
    expect(fake.apiCalls).toEqual([])
  })

  test("an answer off the contract is Unexpected without a Reference code", async () => {
    const { fake, api } = await setup()
    fake.answerApi(400, { error: "bad request" })

    const error = await rejection(api.me())

    expect(error).toBeInstanceOf(Unexpected)
    expect((error as Unexpected).reference).toBe("")
  })

  test("googleOutcome sends auth_request_id only when there is one", async () => {
    const { fake, api } = await setup()
    fake.answerApi(200, { _tag: "EmailHasPassword", email: "ada@example.com" })

    expect(await api.googleOutcome({ authRequestId: "ar_1" })).toEqual({
      _tag: "EmailHasPassword",
      email: "ada@example.com"
    })
    await api.googleOutcome()

    expect(fake.apiCalls.map((call) => call.query.get("auth_request_id"))).toEqual(["ar_1", null])
  })

  test("each action calls its route", async () => {
    const { fake, api } = await setup()
    fake.answerApi(200, { email: "ada@example.com", redirect: "/" })
    const token = "tok_123"

    await api.confirmEmail({ token })
    await api.resendConfirmation({ email: "ada@example.com" })
    await api.requestPasswordReset({ email: "ada@example.com" })
    await api.checkResetLink({ token })
    await api.resetPassword({ token, password: "correct horse battery" })
    await api.signOut()

    expect(fake.apiCalls.map((call) => call.path)).toEqual([
      "/api/confirm-email",
      "/api/confirmation-links",
      "/api/reset-links",
      "/api/reset-links/check",
      "/api/reset-password",
      "/api/sign-out"
    ])
  })

  test("an unknown environment is a ConfigError", () => {
    expect(() => createSsoApi({ environment: "staging" as Environment })).toThrow(
      expect.objectContaining({ _tag: "ConfigError" })
    )
  })
})

describe("readLocation", () => {
  test("reads the SSO's query parameters and the link token from the fragment", () => {
    expect(readLocation("https://sso.test/new-password?auth_request_id=ar_1&client_id=billing#tok%2Babc")).toEqual({
      authRequestId: "ar_1",
      clientId: "billing",
      signOutRequestId: undefined,
      reference: undefined,
      token: "tok+abc"
    })
  })
})

describe("Effect API", () => {
  test("SsoApiClient.layer provides the client", async () => {
    const fake = await makeFakeSso()
    fake.answerApi(401, { _tag: "NotSignedIn", message: "not signed in" })

    const program = Effect.gen(function* () {
      const api = yield* SsoApiClient
      return yield* api.me()
    }).pipe(
      Effect.map((account) => account.email),
      Effect.catchTag("NotSignedIn", () => Effect.succeed("signed out")),
      Effect.provide(SsoApiClient.layer({ issuer, fetch: fake.fetch }))
    )

    expect(await Effect.runPromise(program)).toBe("signed out")
  })
})
