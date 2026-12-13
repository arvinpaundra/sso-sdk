import { Cause, Effect, Exit, Option } from "effect"

/**
 * Runs an Effect for the Promise API: resolves with its value, or rejects with the typed error itself
 * (an `Error` with a `_tag`), so callers can `catch (e) { switch (e._tag) … }`.
 */
export const run = async <A, E>(effect: Effect.Effect<A, E>): Promise<A> => {
  const exit = await Effect.runPromiseExit(effect)

  if (Exit.isSuccess(exit)) {
    return exit.value
  }

  const error = Cause.findErrorOption(exit.cause)
  if (Option.isSome(error)) {
    throw error.value
  }

  throw Cause.squash(exit.cause)
}
