/**
 * A minimal app backend signed in through the SSO, on Bun.serve.
 *
 *   SSO_ENVIRONMENT=development SSO_CLIENT_ID=… SSO_CLIENT_SECRET=… \
 *   SSO_REDIRECT_URI=http://localhost:3000/auth/callback \
 *   SSO_POST_LOGOUT_REDIRECT_URI=http://localhost:3000/ \
 *   SSO_TRANSACTION_SECRET=$(openssl rand -hex 32) \
 *   bun examples/bun-server.ts
 *
 * Register http://localhost:3000/auth/backchannel as the Client's back-channel logout URI to see
 * sign-outs from other apps end the session here.
 */
import { createSsoClientFromEnv, isSsoError, Prompt, type Session } from "@arvinpaundra/sso-sdk"

const sso = createSsoClientFromEnv()

/** Your own sessions. A real app keeps them in a database or Redis, indexed by the SSO `sid` too. */
const sessions = new Map<string, Session>()

const cookie = (request: Request, name: string) =>
  request.headers
    .get("cookie")
    ?.split(/;\s*/)
    .find((part) => part.startsWith(`${name}=`))
    ?.slice(name.length + 1)

const setCookie = (name: string, value: string, maxAge: number) =>
  `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${
    process.env.NODE_ENV === "production" ? "; Secure" : ""
  }`

const redirect = (location: string, ...cookies: Array<string>) => {
  const headers = new Headers({ location })
  for (const value of cookies) {
    headers.append("set-cookie", value)
  }
  return new Response(null, { status: 302, headers })
}

const startSignIn = async (prompt?: Prompt, returnTo = "/") => {
  const { url, transaction } = await sso.signIn.start({ prompt, returnTo })
  return redirect(url, setCookie("sso_tx", await sso.transaction.seal(transaction), 30 * 60))
}

Bun.serve({
  port: 3000,
  routes: {
    "/": (request) => {
      const session = sessions.get(cookie(request, "app_sid") ?? "")
      return session === undefined
        ? new Response('Signed out. <a href="/login">Sign in</a> · <a href="/check">Check silently</a>', {
            headers: { "content-type": "text/html" }
          })
        : new Response(`Hello ${session.name} (${session.subject}). <a href="/logout">Sign out everywhere</a>`, {
            headers: { "content-type": "text/html" }
          })
    },

    "/login": () => startSignIn(),

    // No page is shown: either the SSO already has a session, or the callback gets LoginRequired.
    "/check": () => startSignIn(Prompt.None),

    "/auth/callback": async (request) => {
      const transaction = cookie(request, "sso_tx")
      const clearTx = setCookie("sso_tx", "", 0)

      if (transaction === undefined) {
        return redirect("/", clearTx)
      }

      try {
        const session = await sso.signIn.complete({ callbackUrl: request.url, transaction })
        const id = crypto.randomUUID()
        sessions.set(id, session)
        return redirect(session.returnTo ?? "/", clearTx, setCookie("app_sid", id, 7 * 24 * 3600))
      } catch (error) {
        if (isSsoError(error) && error._tag === "LoginRequired") {
          return redirect("/", clearTx)
        }
        throw error
      }
    },

    "/logout": async (request) => {
      const id = cookie(request, "app_sid") ?? ""
      const session = sessions.get(id)
      sessions.delete(id)

      // With the ID token the SSO signs out without a confirmation page.
      const url = await sso.signOut.url({ idTokenHint: session?.idToken })
      return redirect(url, setCookie("app_sid", "", 0))
    },

    // The SSO POSTs here when the person signs out anywhere: end every session of that SSO session.
    "/auth/backchannel": {
      POST: async (request) => {
        try {
          const notice = await sso.backchannel.verifyRequest(request)
          for (const [id, session] of sessions) {
            if (session.sid === notice.sid || (notice.sid === undefined && session.subject === notice.subject)) {
              sessions.delete(id)
            }
          }
          return new Response(null, { status: 200, headers: { "cache-control": "no-store" } })
        } catch {
          return new Response(null, { status: 400, headers: { "cache-control": "no-store" } })
        }
      }
    }
  }
})

console.log("listening on http://localhost:3000")
