# Redmine #43881 — Forward-Compatibility Check for Option 2

Follow-up to [01-adr.md](01-adr.md), which recommended Option 2 (dedicated
`PersonalAccessToken` model/table). Before committing, this checks Option 2
against two of the deferred pillars to make sure neither forces a redesign
later: **pillar #2 (scopes)** and **pillar #3 (rate limiting)**, the latter
analyzed against the concrete patch
`0001-Add-rate-limiting-for-the-REST-API-43881.patch` (found alongside this
repo, authored 2026-07-11 by a third-party contributor — this is the same
patch referenced in the ticket's comments #7–10 per `00-initial-context.md`).

## 1. Pillar #2 — Scopes

### How scope enforcement already works in this codebase

The OAuth2 work from #24808 didn't just add third-party app auth — it built
a **generic, reusable scope-intersection mechanism** on top of Redmine's
existing permission system, and it's already fully wired end-to-end:

- `config/initializers/30-redmine.rb:51-52`: Doorkeeper's scopes are
  literally Redmine's own permission names —
  `optional_scopes(*(Redmine::AccessControl.permissions.map(&:name) << :admin))`.
  There is no separate "OAuth scope" vocabulary; it's the same permission
  symbols used everywhere else in Redmine (`:view_issues`, `:edit_issues`,
  etc.), plus a synthetic `:admin` scope.
- `app/controllers/application_controller.rb:138`: on successful OAuth2
  auth, `user.oauth_scope = access_token.scopes.all.map(&:to_sym)` stashes
  the token's granted permission symbols on the (transient, in-memory)
  `User.current` object — `attr_writer :oauth_scope` in `app/models/user.rb:115`.
- `app/models/user.rb:759-795` (`allowed_to?`) and `770`/`789` pass
  `@oauth_scope` straight into `Role#allowed_to?(action, @oauth_scope)`.
- `app/models/role.rb:204-210` (`allowed_to?`) and `304-311`
  (`allowed_permissions`): `unscoped & scope` — the role's normal permission
  set is **intersected** with the token's scope set. If `scope` is `nil`
  (no OAuth token involved), the intersection is skipped and the role's full
  permission set applies as usual.

In other words: scope enforcement is not OAuth-specific machinery bolted
onto authorization — it's a generic "optionally restrict this request to a
subset of the role's permissions" hook that OAuth2 happens to be the only
current caller of.

### What this means for PAT scopes under Option 2

Because the enforcement mechanism is already generic, implementing pillar #2
for PATs later needs **no new authorization plumbing at all** — only:

1. A `scopes` column on `personal_access_tokens` (already placeholder-listed
   in `01-adr.md`'s Option 2 schema) storing an array/serialized list of
   permission-name strings, validated against the same vocabulary Doorkeeper
   already uses: `Redmine::AccessControl.permissions.map(&:name)` (+`:admin`).
   Using the same vocabulary (rather than inventing a second scope taxonomy)
   means the scope-picker UI can be a near-literal reuse of
   `doorkeeper/applications/_form.html.erb`'s existing scope checkboxes.
2. One line added to the PAT branch of `find_current_user` once scopes ship:
   `user.oauth_scope = pat.scopes.presence&.map(&:to_sym)` — reusing the
   exact same `Role#allowed_to?`/`allowed_permissions` intersection code
   Doorkeeper tokens already exercise, unchanged.

This confirms Option 2 does **not** need to be redesigned for pillar #2: the
placeholder `scopes` column already planned is sufficient, and the
enforcement side is a one-line hook into existing code, not new code.

### One naming caveat worth flagging for later (not now)

Reusing `@oauth_scope`/`authorized_by_oauth?` verbatim for PAT scopes is
functionally fine but semantically leaky: `authorized_by_oauth?`
(`app/models/user.rb:746`) is also read at
`app/views/users/show.api.rsb:14` to decide whether to expose a user's raw
legacy API key in `GET /users/:id` API responses — `!authorized_by_oauth?`
gates it. If PATs set the same `@oauth_scope` attribute, a
scope-restricted-PAT caller would (correctly, as a side effect) also be
denied the legacy API key — but the method name would no longer describe
"signed in via oauth" accurately for a caller who actually authenticated
with a PAT. When pillar #2 is implemented, rename `@oauth_scope`/
`authorized_by_oauth?` to something auth-mechanism-neutral (e.g.
`@restricted_scope`/`restricted_scope?`) — a small, mechanical, ~5-call-site
rename, not a structural change, and doesn't need to happen as part of this
PAT task.

### Project-restriction is a separate mechanism — not covered by scopes

Pillar #2 also lists "optional restriction to specific projects only." This
is **not** the same thing as the scope intersection above — `@oauth_scope`
only restricts *permissions*, not *project context*; `Role#allowed_to?`'s
`Project` branch (`app/models/user.rb:760-772`) doesn't consult it for
project selection at all. Project-restriction would need its own
mechanism — most naturally a join table (e.g.
`personal_access_token_projects`) plus a check layered wherever
project-scoped access is resolved. This is new work whenever that half of
pillar #2 is picked up, but it's purely additive to Option 2's dedicated
table (a new join table referencing `personal_access_tokens.id`) — no
change to anything already built.

---

## 2. Pillar #3 — Rate limiting, checked against the existing patch

### What the patch does

`0001-Add-rate-limiting-for-the-REST-API-43881.patch` (Rails 7.2+ native
`rate_limiting`, per the discussion in ticket comments #7-10):

- Adds one `before_action :check_api_rate_limit` inserted into
  `ApplicationController`'s existing chain, immediately after `user_setup`:
  `session_expiration, user_setup, check_api_rate_limit, check_if_login_required, ...`.
  **Verified this hunk's context matches current HEAD's
  `application_controller.rb:64` exactly** — the before_action chain hasn't
  drifted since the patch was authored.
- Guards with `return unless api_request? && limit > 0` — only throttles
  `.json`/`.xml` API requests (`api_request?` at
  `application_controller.rb:723-725`, unmodified by the patch), never the
  web UI.
- Bucketing key: `:by => lambda {User.current.logged? ? "user/#{User.current.id}" : "ip/#{request.remote_ip}"}`.
  **This keys purely off the resolved `User.current`, not off which
  credential authenticated the request.** It doesn't inspect headers, doesn't
  call `api_key_from_request`, doesn't know about PATs, legacy keys,
  Doorkeeper, or Basic auth — it only checks `.logged?`.
- New setting `rest_api_rate_limit` (`config/settings.yml`, `format: int,
  default: 0, security_notifications: 1`) and a text field added next to
  `rest_api_enabled`/`jsonp_enabled` in `app/views/settings/_api.html.erb`.
- New locale key `error_api_rate_limit_exceeded` in `config/locales/en.yml`.
- New integration test file only — no model/schema changes anywhere.

### Compatibility with Option 2: works out of the box, no PAT-side changes required

Because `check_api_rate_limit` runs strictly *after* `user_setup` (the same
method that calls `find_current_user`, where Option 2's new PAT-lookup
branch would live) and keys only on `User.current.logged?`/`.id`, **any
authentication mechanism that correctly sets `User.current` — legacy API
key, PAT, Basic auth, or OAuth2 — is automatically covered by this
rate-limiter with zero integration code.** A PAT-authenticated request and a
legacy-key-authenticated request from the same user share the same
`"user/#{id}"` bucket today; that matches the ticket's Phase-1-level ask
("per-token request limits, **optionally** per IP/endpoint" — the patch
implements the non-optional baseline: per-authenticated-user-or-IP).

No file the patch touches (`application_controller.rb`'s auth/rate-limit
methods, `settings.yml`, `_api.html.erb`, `en.yml`, the new test file)
overlaps with anything Option 2 adds structurally (`personal_access_token.rb`,
its migration, its controllers/views). The only literal file overlap is
`config/settings.yml` / `app/views/settings/_api.html.erb` / `config/locales/en.yml`,
where Option 2 was already planning to add its own `pat_max_lifetime_days`
setting next to `rest_api_enabled`/`jsonp_enabled` — this is a same-file,
different-lines textual merge, not a design conflict.

(Aside, not a conflict: `git apply --check` shows the patch's
`application_controller.rb` hunk applies cleanly against current HEAD, but
its `_api.html.erb`/`settings.yml` hunks don't — they assume a
`webhooks_enabled` setting already exists after `jsonp_enabled`, which isn't
present in this branch. That's an unrelated pre-existing drift between the
branch the patch was generated from and this repo, not something Option 2
causes or needs to fix.)

### The one gap: today's patch cannot do *per-token* limits, and neither can Option 2 without one small addition

Ticket pillar #3 explicitly says "Per-token request limits (**optionally**
per IP address and/or endpoint)." The merged patch only implements the
per-user/per-IP baseline — it has no notion of "which token" authenticated a
request, because nothing in `find_current_user` currently exposes that once
`User.current` is resolved. If/when true per-token limits are wanted later,
the `:by` lambda would need to become something like
`user.current_personal_access_token ? "pat/#{user.current_personal_access_token.id}" : "user/#{user.id}"`
— which requires that identity to already be sitting on `User.current` at
that point.

This is the exact same gap noted independently for pillar #4 (audit
logging wants "token used" per log entry) and is solvable with the same
fix `01-adr.md` already anticipated for pillar #2's scope hookup: **the
codebase already has a precedent for exactly this** —
`user.oauth_scope = access_token.scopes...` at
`application_controller.rb:138` stashes OAuth-token-derived state on
`User.current` inside the same `find_current_user` method. Option 2's PAT
branch should do the analogous thing: stash a reference to the matched
`PersonalAccessToken` on `User.current` (e.g. a new
`attr_accessor :current_personal_access_token` on `User`, set once, right
where the PAT digest match succeeds).

Adding this now costs one attr_accessor and one assignment line — it's not
building rate limiting or audit logging, just leaving the same kind of hook
already used for OAuth scopes. Not adding it now means pillar #3's
per-token upgrade and pillar #4's audit logger would each independently
have to go back and modify `find_current_user` a second time (or worse,
re-derive the token from the raw header downstream, duplicating the digest
lookup) — precisely the "redesign later" risk being checked for here.

---

## Conclusion: Option 2 holds, with two small additive hooks worth building in now

Neither pillar #2 nor pillar #3 requires changing the Option 2 architecture
from `01-adr.md`. Both confirm the dedicated-table approach was correct: the
scope mechanism is already generic and permission-vocabulary-based (not tied
to any particular token table), and the rate-limiting patch is keyed on
`User.current` rather than on any specific token model, so it's naturally
decoupled from however PATs are stored.

Two small, purely additive refinements to Option 2's implementation plan
(no new files beyond what `01-adr.md` already scoped, no schema change
beyond the already-planned placeholder column):

1. **Keep the `scopes` column placeholder on `personal_access_tokens`**
   (already in the ADR), but constrain its values to
   `Redmine::AccessControl.permissions.map(&:name)` (+`:admin`) — the same
   vocabulary Doorkeeper already uses — so the future scope-picker UI and
   enforcement hookup (`user.oauth_scope = pat.scopes...`) are a one-line
   integration, not new authorization code.
2. **Add a transient `current_personal_access_token` accessor on `User`**,
   set in the PAT branch of `find_current_user` on every successful PAT
   match — mirroring the existing `oauth_scope` precedent. This single hook
   is what both a future per-token rate limiter (pillar #3) and the
   structured audit logger (pillar #4) will need, and it's cheap to include
   alongside the initial PAT implementation rather than retrofitted later.

Nothing here changes the recommendation in `01-adr.md`.
