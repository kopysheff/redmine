# Personal Access Tokens (#43881, pillar #1)

## Summary

Implements Personal Access Tokens (PATs): multiple, named, expiring,
hashed-at-rest API tokens that users manage themselves and admins can
oversee — replacing the current single, non-expiring, plaintext-comparable
API key as the primary way to authenticate against the REST API, while
leaving that legacy key fully functional for backward compatibility.

Only pillar #1 of #43881 (Personal Access Tokens) is implemented here.
Pillars #2–#6 (scopes, rate limiting, audit logging, per-endpoint control,
CORS) are out of scope, but two small hooks are included so they can be
layered on later without a redesign (see "Forward compatibility" below).

Design background, options considered, and the full implementation plan are
in `docs/tasks/43881_PAT/00-initial-context.md`, `01-adr.md`,
`02-scopes-and-rate-limiting-forward-compatibility-check.md`, and
`03-implementation-plan.md`.

## What changed

**Data model**
- New `personal_access_tokens` table (`db/migrate/..._create_personal_access_tokens.rb`),
  separate from the existing generic `Token` model (session/autologin/
  recovery/2FA-backup-code tokens) and from Doorkeeper's OAuth2 tables.
- `app/models/personal_access_token.rb`: SHA256-hashed storage (plaintext
  is generated once, returned to the caller, and never persisted), mandatory
  `expires_on` (validated against an optional admin-configured max
  lifetime), soft-revoke (`revoked_on`/`revoked_by`), `active`/`expired`/
  `revoked` scopes, throttled `last_used_on` tracking, and a
  `destroy_stale` cleanup method.

**Authentication**
- `ApplicationController#find_current_user` gains a dispatch branch: a
  presented `X-Redmine-API-Key`/`key` value starting with the
  `redmine_pat_` prefix is looked up as a PAT (active, non-expired,
  non-revoked, owned by an active user); anything else falls through to
  the existing legacy API key lookup unchanged. No other auth path
  (session, Basic auth, OAuth2, Switch-User) is touched.
- `User` gains `has_many :personal_access_tokens` and a transient
  `current_personal_access_token` accessor set during PAT authentication.

**Self-service UI** (`My account`)
- New `PersonalAccessTokensController` + views under `/my/access_tokens`:
  list, create (name + expiration date, capped by the admin setting;
  plaintext value shown exactly once at creation), and revoke. Scoped
  strictly to the current user; creation/revocation require sudo mode.
- Linked from the My Account sidebar, next to the existing API/Atom key
  section (which is left untouched).

**Admin UI**
- New `AccessTokensController` + view, registered in the Administration
  menu: a global, paginated, cross-user list of all personal access
  tokens, filterable by login (partial match, can return multiple users'
  tokens), sorted by login then by creation date. Admin-initiated revoke
  uses the same soft-revoke path as self-service and requires sudo mode.

**Settings**
- New `pat_max_lifetime_days` setting (0 = no cap), exposed on the API
  settings tab.

**Security notifications**
- Token creation and revocation send a security notification email to the
  token owner (mirroring the existing pattern used for email address
  changes), correctly attributing an admin-initiated revoke to the admin
  as actor while still notifying the owner.

**Scheduled cleanup**
- `rake redmine:personal_access_tokens:prune` hard-deletes tokens that
  have been expired or revoked for more than 90 days.

**Forward compatibility (no behavior change yet)**
- A reserved `scopes` column exists on the table but is unused/unvalidated
  — for pillar #2 later.
- `User#current_personal_access_token` is set but has no reader yet — for
  a future per-token rate limiter/audit logger (pillars #3/#4).

## Backward compatibility

The legacy single API key (`Token` model, `action: 'api'`) is completely
unchanged — same generation, same reset flow, same auth path. Existing
integrations keep working with no migration required.

## Testing

Unit, functional, and integration tests were added for every piece above
(model validations/generation/scopes, auth integration incl. legacy-key
regression coverage, both controllers, settings, mailer notifications,
and the cleanup task). Full existing test suite re-run clean after this
change: 5216 runs (unit + functional + integration), 0 failures, 0 errors.
Rubocop clean on all new/modified Ruby files.

## Out of scope

Scope enforcement/UI, rate limiting, structured audit logging,
per-endpoint control, and CORS (#43881 pillars #2–#6) are not part of this
PR.
