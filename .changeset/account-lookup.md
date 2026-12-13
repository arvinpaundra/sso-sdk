---
"@arvinpaundra/sso-sdk": minor
---

Follow SSO v0.8.0. `sso.accounts.lookup(subjects)` returns the current name and picture of the people who use your app, from your server (FR-8). It fails with the new `InvalidClient` or `AccountLookupFailed` errors. The `/api` client gains `changeProfile({ name })`.
