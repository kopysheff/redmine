# Personal Access Tokens — Redmine #43881 (pillar #1)

This branch implements Personal Access Tokens (PATs) for Redmine's REST
API: multiple, named, expiring, hashed-at-rest tokens managed by the user
and overseen by admins — replacing the single, non-expiring, plaintext
API key as the primary auth mechanism, while keeping that legacy key
fully working.

Full planning trail (ticket analysis, design options, forward-compat
check, detailed implementation plan, PR description, QA notes) lives in
[`docs/tasks/43881_PAT/`](docs/tasks/43881_PAT/). This file is the short
version.

## Approach

Work was planned before it was coded: ticket #43881 and three related
tickets were analyzed into an explicit acceptance-criteria list, three
implementation options were drafted and compared against the codebase,
the chosen option was checked against the two other pillars most likely
to land next (scopes, rate limiting) to avoid a later redesign, and only
then was a numbered implementation plan written and built out block by
block — each block landing with its own tests before moving to the next.

PATs are a new, dedicated `PersonalAccessToken` model/table, kept
separate from Redmine's existing generic `Token` model (which backs
sessions, autologin, password recovery, 2FA backup codes) and separate
from Doorkeeper's OAuth2 application tables. That isolation was the main
design decision: it avoids overloading a security-sensitive shared table
and avoids Doorkeeper's third-party-application schema, which doesn't fit
a "user's own token" model well.

## What's done

- **Data model**: `personal_access_tokens` table; SHA256-hashed storage;
  plaintext shown exactly once at creation and never persisted; mandatory
  expiration with an optional admin-wide max-lifetime cap; soft-revoke
  (row kept, `revoked_on`/`revoked_by` set); throttled `last_used_on`.
- **Auth integration**: `X-Redmine-API-Key` header / `key` param reused
  as-is — a constant prefix on the plaintext (`redmine_pat_`) lets
  `ApplicationController#find_current_user` tell a PAT from the legacy
  key before touching the DB. No other auth path changed.
- **Self-service UI**: My account → Access tokens (list, create with
  one-time reveal, revoke), sudo-mode gated on create/revoke.
- **Admin UI**: Administration → Access tokens — a global, paginated,
  cross-user list, filterable by login (partial match, can return several
  users), admin-initiated revoke.
- **Settings**: `pat_max_lifetime_days` (0 = no cap).
- **Security notifications**: email to the token owner on create and on
  revoke (admin-initiated revoke correctly attributes the admin as actor
  while still notifying the owner).
- **Cleanup**: `rake redmine:personal_access_tokens:prune` purges tokens
  revoked/expired for more than 90 days.
- **Tests**: unit, functional, and integration coverage for all of the
  above. Full existing suite re-run clean: 5216 runs, 0 failures/errors
  across unit + functional + integration.

## What's deferred

Everything outside pillar #1: token **scopes** (pillar #2 — a `scopes`
column exists and is reserved but unvalidated/unenforced), **rate
limiting** (#3), structured **audit logging** (#4), per-endpoint
**access control** (#5), and **CORS** (#6). Two small hooks are already
in place so these can be added later without a schema/design change: the
reserved `scopes` column, and a transient `User#current_personal_access_token`
accessor set during PAT auth (currently unread by anything).

Legacy API key **deprecation** is also deferred — the ticket leaves this
as an open question, not a requirement, so the old key is left fully
functional indefinitely.

## Assumptions made

- The ticket has no formal acceptance-criteria list; the criteria this
  work was built against were derived from its Phase 1 description (see
  `docs/tasks/43881_PAT/00-initial-context.md` for the explicit vs.
  augmented breakdown).
- Admin max-lifetime is a single global setting, not per-role or
  per-user — the ticket didn't specify granularity.
- The 90-day purge retention window is a hardcoded default, not exposed
  as a setting.
- The admin login filter does a case-insensitive substring match and
  intentionally returns tokens for every matching user rather than
  narrowing to one exact user.
- "Last-used tracking" here is the simple `last_used_on` timestamp asked
  for by #43881 directly; it doesn't attempt to reconcile with the
  separate #43938 ticket also covering key-usage tracking.

## How PAT authentication works, and its limits

A token's plaintext is `redmine_pat_` + 20 random bytes (hex-encoded),
generated once at creation. Only its SHA256 digest is stored, in a column
with a unique index; authentication hashes the presented value and does
an exact-match lookup against `active` tokens (not revoked, not expired,
owning user active). A non-secret prefix of the plaintext is stored
separately purely for display in listings, so a user can tell tokens
apart without ever seeing the secret again.

Known limits of this approach, carried over from the design docs:

- **No scope enforcement yet** — an active PAT currently grants the same
  full account access as the legacy API key. Scoping is designed for
  (reserved column) but not built.
- **No rate limiting on repeated invalid attempts** — same exposure the
  legacy key already has today; an independent rate-limiting patch
  exists for the ticket but isn't part of this PR (see
  `02-scopes-and-rate-limiting-forward-compatibility-check.md` for the
  compatibility analysis).
- **Single fast hash (SHA256), no per-token salt/pepper** — acceptable
  given the token's own entropy (20 random bytes), but it's not a
  slow/adaptive hash; this mirrors how the codebase already hashes
  Doorkeeper secrets, not a stronger scheme.
- **`last_used_on` is throttled** to a 15-minute resolution to bound
  write amplification on hot API paths — it's an approximate "last seen
  around", not an exact audit trail.
- **No structured, queryable audit trail** beyond `last_used_on` and the
  security-notification emails — full audit logging is pillar #4, not
  built here.

## How to run and verify

```
RAILS_ENV=test bin/rails db:migrate   # pick up personal_access_tokens table
RAILS_ENV=test bin/rails test \
  test/unit/personal_access_token_test.rb test/unit/user_test.rb \
  test/integration/api_test/personal_access_tokens_test.rb \
  test/functional/personal_access_tokens_controller_test.rb \
  test/functional/access_tokens_controller_test.rb \
  test/integration/sudo_mode_test.rb test/functional/settings_controller_test.rb
```

For the full regression run and a step-by-step manual QA walkthrough
(create/use/revoke a token via `curl`, expiration, legacy-key regression,
admin overview, sudo mode, settings, cleanup task), see
[`docs/tasks/43881_PAT/05-QA-notes.md`](docs/tasks/43881_PAT/05-QA-notes.md).
