# Redmine #43881 — Personal Access Tokens (Pillar #1): Initial Context

Source tickets:
- https://www.redmine.org/issues/43881 (primary — "Strengthen API authentication: API tokens with expiration, scopes, rate limiting and audit logging")
- https://www.redmine.org/issues/35439 (related — require 2FA for admins, closed)
- https://www.redmine.org/issues/24808 (related — OAuth2 support via Doorkeeper, closed)
- https://www.redmine.org/issues/35001 (related — disable username/password API auth when 2FA enabled, closed)

## What needs to be done and why

Redmine's REST API currently authenticates with a single, static, non-expiring
API key per user. Ticket #43881 identifies this as a security gap:

1. **2FA bypass** — the API key grants full account access without any
   second-factor check, even for users whose accounts otherwise require 2FA.
2. **No expiration** — a leaked key is valid forever until the user manually
   resets it.
3. **Excessive privilege** — the key inherits every permission of the account;
   there is no way to issue a read-only or project/endpoint-restricted key.
4. **No rate limiting** — nothing throttles brute-force or bulk-extraction use
   of the API.
5. **Insufficient traceability** — API calls aren't logged in a
   structured/queryable way beyond generic application logs.

The ticket proposes six improvements to close these gaps: (1) Personal Access
Tokens (PATs) with a hybrid self-service + admin-governed model, (2) scoped
permissions per token, (3) rate limiting, (4) structured audit logging, (5)
granular per-endpoint control, and (6) CORS configuration.

This task implements **pillar #1 only — working Personal Access Tokens**
(multiple, named, expiring, hashed tokens managed by the user and overseen by
admins). Pillars #2–#6 (scopes, rate limiting, audit logging, endpoint
control, CORS) are explicitly out of scope for implementation, but the ticket
directs that the PAT design must not preclude them — e.g. the data model and
auth code path should be able to accommodate scopes, per-token rate limits,
per-token audit trails, etc. being layered on later without a redesign.

## What is already implemented (current codebase state)

- **Single static API key per user** (`app/models/token.rb`, `action: 'api'`,
  `max_instances: 1`, `validity_time: nil`). Generated via
  `User#api_key`/`User#create_api_token`, reset (not rotated to multiple)
  via `MyController#reset_api_key`. Never expires, stored as a 40-char
  plaintext-comparable value (not hashed), and only one can exist at a time —
  this is exactly the mechanism #43881 wants to replace.
- **Global REST API on/off switch** (`Setting.rest_api_enabled`) — all four
  API auth paths (API key header, Basic-auth-as-key, Basic-auth
  username/password, OAuth2) are gated by this single flag in
  `ApplicationController#find_current_user`. There is no per-endpoint or
  per-endpoint-group control (pillar #5, not implemented).
- **OAuth2 provider support via Doorkeeper** (#24808, closed/shipped):
  external applications can authenticate on a user's behalf and receive
  scoped, short-lived access tokens (Redmine permissions reused as OAuth2
  scopes), with admin-managed application registration and a user-facing
  "authorized applications" list in My Account. This addresses third-party
  *app* authorization, not personal/self-issued API tokens — it's a distinct
  mechanism from what #43881 pillar #1 asks for, though it demonstrates the
  scope-reuse pattern pillar #2 wants to reuse for PATs.
- **Partial 2FA-bypass mitigation** (#35001, #35439, both closed): HTTP Basic
  authentication with username/password is rejected for users with active
  2FA (`ApplicationController#find_current_user`, "Don't allow using
  username/password when two-factor auth is active"), and administrators can
  be required to enable 2FA. However, this does **not** close the core gap
  #43881 raises: authenticating via the `X-Redmine-API-Key` header or
  Basic-auth-as-key still fully bypasses 2FA, since it doesn't touch
  password verification at all.
- **Not implemented anywhere in the codebase**: multiple tokens per user,
  token expiration, hashed token storage, last-used tracking, an admin
  token-overview panel, token scopes, rate limiting (`grep` for
  `rest_api_rate_limit` / `rate_limit` returns nothing — the fixed-window
  rate-limiter discussed in ticket comments #7–10 is a patch proposed on the
  ticket, not merged into this codebase), structured API audit logging, and
  CORS configuration.

## Acceptance Criteria

### Explicit (stated in ticket #43881, Phase 1 / "Personal Access Tokens with Hybrid Management Model")

1. A user can create more than one personal access token for their own
   account (the one-token-per-user limitation is removed).
2. Each personal access token is user-named/labeled at creation time, so a
   user can distinguish multiple tokens in their token list.
3. Creating a personal access token requires setting an expiration date; a
   token cannot be created without one (no permanently-valid PATs).
4. An expired personal access token is rejected by API authentication (the
   request is treated as unauthenticated/401), i.e. expiration is enforced,
   not just stored.
5. Personal access token values are stored hashed (SHA256) in the database,
   not in a directly reversible/plaintext form.
6. The plaintext value of a newly created personal access token is displayed
   to the user exactly once, at creation time, and cannot be redisplayed
   afterward (only re-derivable by revoking and creating a new token).
7. A user can view and revoke (delete) their own personal access tokens via
   a self-service UI under "My account".
8. Each personal access token records and exposes when it was last used to
   authenticate an API request ("last-used tracking capability").
9. An administrator can view and manage (at minimum, revoke) personal access
   tokens belonging to any user, via an admin panel.
10. An administrator can configure a maximum allowed lifetime (a cap on the
    expiration date) that applies to personal access tokens created by
    users.
11. The existing legacy single API key mechanism continues to function
    unchanged for users/integrations that have not migrated to personal
    access tokens (backward compatibility during the transition).

### Augmented (not explicitly stated in the ticket; reasonable design-time considerations so the PAT implementation doesn't block pillars #2–#6, which remain out of scope for this task)

12. The personal access token data model/auth code path is structured so
    that a scope/permission restriction (pillar #2) could be attached to a
    token later without requiring a schema redesign (e.g., an extensible
    association or column rather than a hardcoded all-permissions grant).
13. The personal access token authentication path is identifiable as its own
    distinct auth method (separate from the legacy API key and from OAuth2)
    in a way that a future per-token rate limiter (pillar #3) or per-token
    audit log entry (pillar #4) could key off of it.
14. Personal access token creation and revocation are recorded through
    Redmine's standard logging so there is a minimal trail of who
    created/revoked which token and when, without building the full
    structured/queryable audit log described in pillar #4.
15. Introducing personal access tokens does not require any change to the
    global `rest_api_enabled` all-or-nothing switch or add any per-endpoint
    control — granular endpoint control (pillar #5) remains unimplemented
    and out of scope.
16. Introducing personal access tokens does not implement CORS handling —
    CORS configuration (pillar #6) remains unimplemented and out of scope.

## Notes & Ambiguities

- **No formal acceptance criteria in the source ticket.** #43881 is a feature
  proposal/discussion, not a spec with a checklist. The "Explicit" ACs above
  are derived from the Phase 1 bullet list and the "Personal Access Tokens
  with Hybrid Management Model" section; wording/testability was added by
  us, but no requirement was added that isn't traceable to that text.
- **Legacy key deprecation is an open question, not a requirement.** The
  ticket explicitly asks the core team "whether legacy API key deprecation
  is desirable and reasonable transition period" — it does not mandate
  removing or deprecating the old API key. AC #11 only requires it keep
  working; whether/when it should eventually be deprecated is unresolved and
  should not be implemented as a hard cutover.
- **"Admin max-lifetime policy" granularity is unspecified.** The ticket
  doesn't say whether this is a single global max-lifetime setting, per-role,
  or per-user — needs a design decision.
- **Scope mechanism reuse (pillar #2) says "reuse existing OAuth2 scope
  mechanism via Doorkeeper"** — since Doorkeeper is already integrated
  (#24808) for OAuth2 *applications*, a future scopes implementation would
  presumably reuse Doorkeeper's scope infrastructure for PATs too. This
  isn't being built now, but it's the direction implied for AC #12 and
  should inform how extensible the token model is kept.
  Related: [Doorkeeper OAuth2 integration](../../../config/initializers/doorkeeper.rb).
- **Rate limiting has a real but unmerged patch.** Ticket comments #7–10
  describe a working implementation (fixed-window, `rest_api_rate_limit`
  setting, Rails 7.2 native `rate_limiting`) by a third-party contributor.
  It is not present in this codebase and is out of scope here, but if it
  lands later it will likely want to be keyed per-PAT — relevant to AC #13.
- **"Last-used tracking" overlaps with a separate related ticket** (#43938,
  "Track last usage of API and Atom access keys", mentioned in #43881's
  Related Issues but not fetched/analyzed here). We've kept AC #8 since it's
  listed directly in #43881's own Phase 1 bullets, but if #43938 is being
  tracked/implemented separately, the two efforts should be reconciled to
  avoid duplicate work.
- **2FA bypass is only closed for the login-time (username/password) path,
  not for API-key-based auth itself.** #43881's core problem statement is
  that *any* form of API key access — old or new — still skips 2FA entirely
  once issued. Nothing in the ticket proposes requiring a second factor at
  PAT creation/use beyond normal session login to create the token; this is
  worth flagging during review since it's the ticket's lead motivating
  problem but isn't turned into an explicit PAT requirement anywhere in the
  text.
