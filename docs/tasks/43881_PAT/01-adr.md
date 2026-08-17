# Redmine #43881 — Personal Access Tokens: Implementation Plan Options

Companion to [00-initial-context.md](00-initial-context.md). This document
compares concrete architectures for implementing pillar #1 (Personal Access
Tokens) against the actual state of this codebase (branch
`redmine-43881-pta`, current HEAD is stock 6.1.2 — no PAT work exists yet).

## Codebase findings that shape these options

- **`app/models/token.rb`** is a single polymorphic `tokens` table shared by
  seven unrelated concerns (`api`, `autologin`, `feeds`, `recovery`,
  `register`, `session`, `twofa_backup_code`), each registered via
  `Token.add_action(name, max_instances:, validity_time:)`. Lookup
  (`Token.find_token`) compares the presented value against a **plaintext**
  `value` column (40 chars) with `ActiveSupport::SecurityUtils.secure_compare`
  — there is no hashing today. `delete_previous_tokens` silently deletes the
  oldest token(s) of an action once `max_instances` is exceeded.
- **`db/schema.rb`**: `tokens` table has `user_id, action, value, created_on,
  updated_on` only — no name/label, no expiry-per-row (expiry is a
  class-level setting per `action`, not stored per record), no last-used
  timestamp.
- **`app/models/user.rb`**: `api_key`/`create_api_token`/`find_by_api_key`
  hard-code the "exactly one API token per user" assumption the ticket wants
  removed.
- **`app/controllers/application_controller.rb#find_current_user`** (~line
  112) is the single dispatch point for all API auth: header key →
  `User.find_by_api_key(key)`; else `Doorkeeper.authenticate(request)` for
  OAuth2 Bearer tokens; else HTTP Basic (blocked for 2FA users per
  #35001/#35439). Any new PAT mechanism must plug into this method.
- **`app/controllers/my_controller.rb`** + `config/routes.rb` (`my/api_key`,
  `my/atom_key`) is the existing self-service pattern:
  `require_sudo_mode :reset_atom_key, :reset_api_key, :show_api_key, :destroy`
  gates key operations behind re-authentication
  (`lib/redmine/sudo_mode.rb`).
- **Doorkeeper is already integrated** (#24808, shipped):
  `config/initializers/doorkeeper.rb`, `oauth_access_tokens` /
  `oauth_applications` tables (`db/schema.rb:396-422`) already give hashed
  secrets (Doorkeeper 5.4+), a `scopes` text column, `expires_in`, and
  `revoked_at`, plus working admin views at `app/views/doorkeeper/applications/*`
  and a user-facing "authorized apps" list at
  `app/views/doorkeeper/authorized_applications/index.html.erb`. Redmine
  permissions are already reused as Doorkeeper scopes.
- **`config/settings.yml`**: `rest_api_enabled` / `jsonp_enabled` both set
  `security_notifications: 1`, consumed in `app/models/setting.rb:151` to
  auto-email admins when the setting changes — an existing hook for
  security-relevant config changes.
- **Security-notification-on-credential-change is an established pattern**:
  `app/models/email_address.rb` uses
  `after_create_commit`/`after_update_commit`/`after_destroy_commit` →
  `Mailer.deliver_security_notification` whenever a login credential changes.
  This is the idiomatic place to hook "you created/revoked a personal access
  token" emails.
- **`app/controllers/admin_controller.rb`** shows the admin layout/menu_item
  convention (`layout 'admin'`, `before_action :require_admin`) that an
  admin-facing token-overview panel would follow.

---

## Option 1: Extend the existing `Token` model in place

**Summary** — Add a new `pat` action to the existing generic `Token`
model/table, reusing its infrastructure with new per-row columns for name,
expiry, digest, and last-used.

### Architecture changes

- **Components modified**: `app/models/token.rb`, `app/models/user.rb`,
  `app/controllers/application_controller.rb`, `app/controllers/my_controller.rb`,
  `config/routes.rb`, `config/settings.yml`, `app/views/settings/_api.html.erb`,
  `config/locales/en.yml`.
- **Components added**: new admin view/action for listing `pat`-action
  tokens across users (e.g. `AdminController#access_tokens` +
  `app/views/admin/access_tokens.html.erb`, modeled on
  `app/views/doorkeeper/applications/index.html.erb`); new My Account
  views/partials for listing/creating/revoking PATs.
- **Data model changes**: migration adds to `tokens`:
  `name` (string, nullable — only used by `pat` rows), `value_digest`
  (string, indexed, unique — SHA256 hex digest, used instead of `value` for
  hashed actions), `expires_on` (datetime, nullable), `last_used_on`
  (datetime, nullable). Existing `value` column stays for the six legacy
  action types that don't hash.
- **New service boundaries**: none — logic stays inside `Token`/`User`.
- **External dependencies**: none new (SHA256 via Ruby's `Digest` stdlib).

### Implementation steps

1. Migration: add `name`, `value_digest`, `expires_on`, `last_used_on` to
   `tokens`; add unique index on `value_digest`.
2. `Token.add_action :pat, max_instances: <configurable, e.g. 50>,
   validity_time: nil` (per-row `expires_on` replaces the class-level
   validity mechanism for this action only — requires branching
   `Token#expired?` on `action == 'pat'`).
3. `Token`: on create for `pat`, generate plaintext value, store only
   `Digest::SHA256.hexdigest(value)` in `value_digest`, return plaintext once
   to the caller (not persisted anywhere else); add
   `Token.find_by_pat_digest(raw_value)`.
4. `User`: replace the single-token assumption — add
   `personal_access_tokens` scope (`tokens.where(action: 'pat')`), keep
   `api_key`/`create_api_token`/legacy `find_by_api_key` untouched for
   backward compatibility (AC #11 in `00-initial-context.md`).
5. `ApplicationController#find_current_user` (line ~131): when
   `api_key_from_request` is present, first try PAT digest lookup, update
   `last_used_on`, then fall back to legacy `User.find_by_api_key(key)` if no
   PAT matches, then to Basic/Doorkeeper as today.
6. `MyController`: add `access_tokens` (index), `new`, `create`, `destroy`
   actions, `require_sudo_mode`-gated like `reset_api_key`; routes under
   `my/access_tokens`.
7. New admin view listing all `pat` tokens (user, name, created, expires,
   last used) with a revoke action, reusing `doorkeeper/applications/index`
   table styling.
8. `config/settings.yml` + `_api.html.erb`: add `pat_max_lifetime_days`
   setting enforced as a ceiling on `expires_on` at creation.
9. Locale strings mirroring `label_api_access_key*` in `config/locales/en.yml`.
10. Tests: extend `test/unit/token_test.rb`, `test/functional/my_controller_test.rb`,
    add integration coverage for the new API-auth branch.

### Trade-offs

- **Fastest to build** — no new model/table, reuses `Token`'s validation,
  expiry-purge (`Token.destroy_expired`), and routing conventions already
  proven in production.
- **Overloads an already-multi-purpose, security-critical table.** `tokens`
  backs session management, password recovery, and 2FA backup codes.
  Adding PAT-only columns (`name`, `expires_on`, `last_used_on`,
  `value_digest`) that are `NULL` for six of seven action types, and
  branching `expired?`/lookup logic by `action`, makes the model harder to
  reason about and raises regression risk in unrelated, security-sensitive
  flows (session/2FA) for changes that are only about API tokens.
- **`delete_previous_tokens` silently deletes the oldest token past
  `max_instances`.** For PATs this is a foot-gun: a user (or integration)
  could have a working token silently revoked with no warning the moment
  they create one more than the cap — needs an explicit "limit reached"
  error instead of silent deletion, which means overriding existing shared
  behavior specifically for one action.
- **No natural home for future scopes/rate-limits/audit rows.** Pillars #2–#4
  would need to FK against `token_id` in a table whose primary key is shared
  by unrelated token kinds, or add yet more nullable columns to `tokens`.

---

## Option 2: Dedicated `PersonalAccessToken` model and table

**Summary** — Introduce a new, single-purpose `personal_access_tokens` table
and model, independent of the generic `Token` model, following the
GitHub/GitLab pattern the ticket explicitly references.

### Architecture changes

- **Components added**: `app/models/personal_access_token.rb`; a new
  controller for self-service management (either a new
  `MyAccessTokensController` or new actions on `MyController` — new file
  recommended to keep `MyController` from growing further); a new admin
  controller/view for the cross-user overview (e.g.
  `AdminController#access_tokens` or a dedicated
  `AccessTokensController` under `admin/`), modeled directly on
  `app/views/doorkeeper/applications/index.html.erb`.
- **Components modified**: `app/controllers/application_controller.rb`
  (`find_current_user`), `app/models/user.rb` (new `has_many
  :personal_access_tokens`), `config/routes.rb`, `config/settings.yml` +
  `_api.html.erb`, `config/locales/en.yml`.
- **Data model changes**: new table `personal_access_tokens`:
  `id, user_id (FK, indexed), name (string, not null), token_digest (string,
  not null, unique indexed — SHA256), token_prefix (string — short
  non-secret identifier shown in lists, e.g. first 8 chars, so a token can be
  recognized without ever re-revealing the secret), expires_on (datetime,
  not null), last_used_on (datetime, nullable), scopes (text, nullable —
  unused placeholder column reserved for pillar #2), created_on, updated_on,
  revoked_on (datetime, nullable — soft revoke for audit trail vs. hard
  delete)`. This mirrors the shape of Doorkeeper's `oauth_access_tokens`
  (`db/schema.rb:396`) but is scoped only to self-issued personal tokens.
- **New service boundaries**: `PersonalAccessToken` becomes its own
  bounded concern with its own validations (name presence/uniqueness per
  user, `expires_on` presence and ≤ admin-configured max lifetime), separate
  from session/autologin/recovery/2FA token logic in `Token`.
- **External dependencies**: none new.

### Implementation steps

1. Migration: create `personal_access_tokens` table as above with indexes on
   `user_id` and `token_digest` (unique).
2. `PersonalAccessToken` model: generation (`SecureRandom`-based value,
   SHA256 digest at rest, plaintext returned once from `create`),
   `expired?`, `revoke!`, `touch_last_used!`, validations including the
   admin max-lifetime ceiling read from `Setting`.
3. `User#personal_access_tokens` association; leave `api_key`/`Token`
   completely untouched (zero risk to session/2FA/recovery code paths).
4. `ApplicationController#find_current_user`: add a lookup branch — hash the
   presented key, try `PersonalAccessToken.active.find_by(token_digest:)`
   before falling back to the legacy `User.find_by_api_key(key)`; on match,
   set `User.current` and call `touch_last_used!`. (A token prefix, e.g.
   `redmine_pat_`, is a cheap way to short-circuit legacy-key lookups when a
   PAT-shaped key is presented, avoiding an extra query on every legacy-key
   request.)
5. New self-service controller + routes (`my/access_tokens`:
   index/new/create/destroy), `require_sudo_mode`-gated like
   `reset_api_key`/`reset_atom_key`; one-time plaintext reveal on `create`
   only.
6. New admin controller/view listing all tokens (user, name, prefix,
   created, expires, last used, revoke action) — direct structural reuse of
   `doorkeeper/applications/index.html.erb`.
7. `config/settings.yml` + `_api.html.erb`: `pat_max_lifetime_days` setting
   (with `security_notifications: 1`, consistent with `rest_api_enabled`).
8. `after_create_commit`/`after_destroy_commit` hooks on
   `PersonalAccessToken` → `Mailer.deliver_security_notification`, following
   the exact pattern in `app/models/email_address.rb:87-131`.
9. Scheduled purge: add `PersonalAccessToken.destroy_expired` (or simply
   rely on the `expires_on` check at auth time plus a periodic cleanup job,
   matching how `Token.destroy_expired` is invoked today).
10. Locale strings; tests: new `test/unit/personal_access_token_test.rb`,
    new functional tests for the self-service and admin controllers,
    integration tests for the new API-auth branch in
    `application_controller_test.rb`/`api_test`.

### Trade-offs

- **Clean, single-purpose table** that pillars #2–#4 can extend or reference
  by `personal_access_token_id` foreign key without touching the sensitive
  shared `tokens` table (session, recovery, 2FA backup codes stay
  completely unaffected — lowest regression risk).
- **Matches the pattern the ticket explicitly asks for** ("following
  GitHub/GitLab patterns" — dedicated, hashed, expiring, named tokens table).
- **More upfront boilerplate** than Option 1: new model, new
  controller(s), new views, new migration, rather than extending existing
  ones — more files to review, but each is small and each concern is
  independently testable.
- Requires a second lookup query path in `find_current_user` alongside the
  legacy one during the transition period (mitigated by the token-prefix
  short-circuit in step 4).

---

## Option 3: Build PATs on top of Doorkeeper OAuth2 access tokens

**Summary** — Reuse the already-integrated Doorkeeper gem's
`oauth_access_tokens`/scopes infrastructure to mint self-issued, first-party
access tokens instead of building new storage.

### Architecture changes

- **Components modified**: `app/controllers/my_controller.rb` (or a new
  controller) to directly call Doorkeeper's token-issuing API
  (`Doorkeeper::AccessToken.create!`) instead of going through the
  authorization-code/consent flow; possibly one migration to extend
  `oauth_access_tokens` with `name`/`last_used_at` columns Doorkeeper
  doesn't ship natively; a seeded/synthetic `Doorkeeper::Application` record
  that all self-issued personal tokens attach to (Doorkeeper's schema
  requires `application_id`).
- **Components added**: minimal — an admin filter/view on top of the
  existing `doorkeeper/applications` admin pages to browse tokens by
  `resource_owner_id`; a My Account section that calls the Doorkeeper token
  API directly.
- **Data model changes**: migration adding `name` (string) and
  `last_used_at` (datetime) to `oauth_access_tokens`
  (`db/schema.rb:396-410`); no new table.
- **New service boundaries**: none — `Doorkeeper.authenticate(request)` is
  already wired into `find_current_user` (line 134) and requires **zero**
  changes to the auth dispatch code, since it already accepts Bearer tokens.
- **External dependencies**: none new beyond the already-present
  `doorkeeper` gem; optionally the companion `doorkeeper-personal_access_tokens`
  gem (not currently in `Gemfile`/`Gemfile.lock`) which exists precisely to
  formalize this pattern instead of hand-rolling it.

### Implementation steps

1. Decide and implement the "personal token" issuance path: either add the
   `doorkeeper-personal_access_tokens` gem, or hand-roll a controller action
   that calls `Doorkeeper::AccessToken.create!(resource_owner_id:,
   application_id: <synthetic PAT app>, expires_in:, scopes:)` directly,
   bypassing the redirect/consent UI (self-issuance, not third-party auth).
2. Seed/migrate a single system `Doorkeeper::Application` record that all
   personal tokens nominally belong to (needed because
   `oauth_access_tokens.application_id` is effectively required by
   Doorkeeper's model conventions).
3. Migration: add `name`, `last_used_at` to `oauth_access_tokens`.
4. My Account UI: "Personal Access Tokens" section that creates/lists/revokes
   tokens via the above, reusing Doorkeeper's existing scope-checkbox
   partial from the admin application form (`doorkeeper/applications/_form.html.erb`)
   for scope selection (pillar #2 groundwork, not implemented behaviorally
   yet).
5. Admin UI: extend `doorkeeper/applications` views (or add a sibling
   "Personal Access Tokens" admin page) filtered to tokens under the
   synthetic PAT application, grouped by `resource_owner_id`.
6. `config/settings.yml`: `pat_max_lifetime_days`, enforced as a ceiling on
   `expires_in` at issuance.
7. Security-notification hooks and locale strings as in Option 2.
8. Tests: cover the new issuance path, the synthetic-application wiring, and
   confirm no regression to the existing OAuth2 app-authorization flow
   (#24808) that already relies on this same table.

### Trade-offs

- **Maximum reuse of shipped infrastructure** — hashed secrets (Doorkeeper
  5.4+), scopes column, `expires_in`, `revoked_at`, and admin view
  scaffolding already exist and are tested. Most directly satisfies the
  ticket's own stated direction for pillar #2 ("reuse existing OAuth2 scope
  mechanism via Doorkeeper").
- **Doorkeeper's schema is architected around third-party client
  applications** (`client_id`/`secret`, `redirect_uri`, consent flow), not
  self-issued first-party tokens. Forcing personal tokens through it means
  either (a) a synthetic "fake application" every user's tokens attach to —
  semantically confusing in admin views/audit trails ("which app issued
  this?" → a placeholder that isn't a real app), or (b) forking Doorkeeper's
  grant internals, which fights the gem's assumptions and risks breaking on
  gem upgrades.
- **Highest coupling / blast radius.** Any bug in the new issuance path
  touches the same table and gem internals the already-shipped, working
  OAuth2 application flow (#24808) depends on — a regression here risks a
  feature that already works today, which is a materially different risk
  profile than Options 1/2.
- `name`/`last_used_at` still require a migration on `oauth_access_tokens`
  either way — Doorkeeper doesn't ship them — so this option doesn't
  actually avoid schema changes, it just changes which table they land on.

---

## Recommendation

**Option 2 (dedicated `PersonalAccessToken` model/table).**

The ticket explicitly frames PATs as following "GitHub/GitLab patterns,"
which means a dedicated, purpose-built token table — Option 2 is the direct
implementation of that ask, while Option 1 overloads the existing `tokens`
table that also backs session management, password recovery, and 2FA backup
codes (three flows this codebase has recently had dedicated security tickets
for — #35439, #35001 — making them a poor place to introduce new
branching logic and regression risk). Option 3's reuse of Doorkeeper is
appealing for pillar #2 later, but Doorkeeper's schema is built around
third-party OAuth applications, not self-issued personal tokens, so adopting
it now forces an awkward synthetic-application workaround and couples PAT
bugs to the already-shipped, working OAuth2 flow from #24808 — a cost not
justified when pillar #2 (scopes) is explicitly out of scope for this task
per `00-initial-context.md`. Option 2 keeps the blast radius contained to
new code, matches the requested pattern, and leaves a clean `personal_access_token_id`
foreign-key target for scopes/rate-limiting/audit-logging to attach to
whenever those pillars are picked up.
