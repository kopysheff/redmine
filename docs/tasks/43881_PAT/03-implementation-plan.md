# Redmine #43881 — Personal Access Tokens: Implementation Plan (Option 2)

Builds on [00-initial-context.md](00-initial-context.md),
[01-adr.md](01-adr.md) (Option 2 selected), and
[02-scopes-and-rate-limiting-forward-compatibility-check.md](02-scopes-and-rate-limiting-forward-compatibility-check.md).

Decisions confirmed with the user before drafting this plan:

- **Transport**: PATs are presented via the existing `X-Redmine-API-Key`
  header / `key` param — no new auth scheme. A constant prefix on the
  plaintext token value lets the code cheaply tell a PAT apart from a
  legacy key before doing any DB lookup.
- **Revocation**: soft-revoke (`revoked_on` timestamp kept on the row, not
  hard-deleted), so a token's history remains answerable — this also
  directly seeds pillar #4 (audit logging) without extra schema work later.
- **Token count**: no cap on the number of active PATs per user (only the
  mandatory per-token expiration and an admin-configurable max lifetime).
- **Admin UI**: a new, dedicated, global "Access Tokens" admin page listing
  every user's tokens (not embedded per-user in the existing Users admin
  page).

## Summary of the approach

Implement Personal Access Tokens as a new, single-purpose
`PersonalAccessToken` model backed by a new `personal_access_tokens` table —
completely separate from the generic `Token` model that backs
session/autologin/recovery/2FA-backup-code tokens, and separate from
Doorkeeper's OAuth2 application tables. A PAT is: user-named, SHA256-hashed
at rest (plaintext shown once at creation), mandatorily expiring (with an
admin-configurable max lifetime), last-used-tracked, and soft-revocable.
Authentication continues to use the existing `X-Redmine-API-Key` header/`key`
param — `ApplicationController#find_current_user` gains one new lookup
branch, disambiguated from the legacy single API key by a constant token
prefix, so the existing legacy key keeps working unchanged (backward
compatibility). Users manage their own PATs from a new My Account section;
admins get a new global cross-user token list. Two small, purely additive
hooks are built in now per the forward-compatibility check (02): a reserved,
inert `scopes` column, and a transient `current_personal_access_token`
accessor on `User.current`, so pillars #2/#3/#4 can be layered on later
without revisiting this design. Rate limiting (pillar #3) is confirmed to
need zero changes here — it keys off `User.current`, which this plan
resolves the same way every other auth path does.

Out of scope for this plan (confirmed non-goals, tracked for later): scope
*enforcement* and its UI (pillar #2), rate limiting itself (pillar #3, an
independent patch already exists), structured audit logging (pillar #4),
per-endpoint control (pillar #5), CORS (pillar #6).

---

## 1. Data model & migration

**1.1.** Create migration `db/migrate/<timestamp>_create_personal_access_tokens.rb`
adding table `personal_access_tokens`:

| column | type | notes |
|---|---|---|
| `id` | primary key | |
| `user_id` | integer/bigint, not null | FK to `users`, indexed |
| `name` | string, not null | user-supplied label |
| `token_digest` | string, not null | SHA256 hex digest (64 chars), **unique indexed** |
| `token_prefix` | string, not null | short, non-secret slice of the plaintext, shown in lists so a user can recognize a token without re-revealing it |
| `scopes` | text, nullable | **reserved, unused placeholder for pillar #2** — no validation or enforcement wired up in this plan (see block 12) |
| `expires_on` | datetime, not null | mandatory expiration |
| `last_used_on` | datetime, nullable | updated on successful auth (throttled, see 3.4) |
| `revoked_on` | datetime, nullable | soft-revoke marker |
| `revoked_by_id` | integer, nullable | FK to `users`; who revoked it (self or an admin) — added beyond the ADR's original column list as a direct, low-cost consequence of the soft-revoke decision; flagging it explicitly since it's a small addition to what `01-adr.md` originally listed |
| `created_on` | datetime, not null | Redmine's own domain-model convention (matches `Token`, `User`), not Rails' `created_at`/`updated_at` (those are Doorkeeper-gem convention, not used elsewhere in core models) |
| `updated_on` | datetime, not null | |

**1.2.** Indexes: unique on `token_digest`; index on `user_id`; index on
`expires_on` and on `revoked_on` (both read by the purge job in block 10 and
by the "active tokens" scope).

**1.3.** No partial/conditional indexes (Redmine supports both MySQL and
PostgreSQL; keep the migration portable).

---

## 2. `PersonalAccessToken` model

**2.1.** New file `app/models/personal_access_token.rb`:
`belongs_to :user`, `belongs_to :revoked_by, class_name: 'User', optional: true`.

**2.2.** Validations: `name` presence (and reasonable length cap, e.g. 255);
`expires_on` presence; `expires_on` must be in the future at creation and
must not exceed `Setting.pat_max_lifetime_days` (see block 8) when that
setting is set to a nonzero value.

**2.3.** Generation: on create, build the plaintext value as
`"redmine_pat_" + Redmine::Utils.random_hex(20)` (mirrors the legacy API
key's `random_hex(20)` length, just with the added prefix), compute
`token_digest = Digest::SHA256.hexdigest(plaintext)`, store `token_prefix`
as a short leading slice of the plaintext (e.g. `plaintext[0, 16]` — enough
to be visually recognizable, not enough to help reconstruct the digest).
The plaintext itself is **never persisted** — return it from the creation
call so the controller can display it exactly once.

**2.4.** Scopes: `active` (`revoked_on: nil` AND `expires_on > Time.current`),
`expired` (`expires_on <= Time.current`), `revoked` (`revoked_on` present).

**2.5.** Instance methods: `expired?`, `revoked?`, `active?`,
`revoke!(by:)` (sets `revoked_on`/`revoked_by`), `touch_last_used!`
(throttled — see 3.4), `to_s`/display helpers returning `name`
+ `token_prefix`, never the digest.

**2.6.** Class method `find_active_by_plaintext(raw_value)`: hashes
`raw_value` with SHA256 and looks up `active.find_by(token_digest: ...)` —
the single method the auth integration in block 3 calls.

---

## 3. Authentication integration

**3.1.** `app/models/user.rb`: add `has_many :personal_access_tokens,
dependent: :destroy`. Add `attr_accessor :current_personal_access_token`
(transient, in-memory only — mirrors the existing `attr_writer :oauth_scope`
pattern at `user.rb:115`, per the forward-compatibility check's
recommendation so a future per-token rate limiter or audit logger has
something to key off without touching this code again). Leave
`api_key`/`create_api_token`/`find_by_api_key` completely untouched (AC #11,
zero risk to the legacy path).

**3.2.** `app/controllers/application_controller.rb#find_current_user`
(~line 130-134): before the existing `key = api_key_from_request` /
`User.find_by_api_key(key)` branch, add a dispatch on the presented key's
prefix:

```
if (key = api_key_from_request)
  if key.start_with?('redmine_pat_')
    pat = PersonalAccessToken.find_active_by_plaintext(key)
    if pat
      user = pat.user
      user.current_personal_access_token = pat
      pat.touch_last_used!
    end
    # no fallback to legacy lookup: the prefix already disambiguates
  else
    user = User.find_by_api_key(key)
  end
elsif access_token = Doorkeeper.authenticate(request)
  ...
```

A request presenting an expired/revoked/unknown PAT-shaped key is treated
as unauthenticated (falls through exactly like an invalid legacy key does
today) — it does **not** fall back to legacy-key lookup, since the prefix
already tells us which table to check; this avoids a redundant query on the
common path.

**3.3.** No change needed to `Setting.rest_api_enabled` gating,
`accept_api_auth?`, `api_key_from_request`, the Basic-auth branch, or the
`X-Redmine-Switch-User` admin-impersonation branch — all continue to work
unchanged, since `find_current_user` still ends up with a plain `User`
instance in `user`, exactly as before.

**3.4.** `touch_last_used!` throttling: only issue an `UPDATE` when
`last_used_on` is `nil` or older than a fixed threshold (proposed: 15
minutes), using `update_column(:last_used_on, Time.current)` to skip
validations/callbacks and avoid bumping `updated_on` on every single API
call. This bounds write amplification on hot API paths (noted as a
performance footnote in the forward-compatibility check).

---

## 4. Self-service UI (My Account)

**4.1.** New controller `app/controllers/personal_access_tokens_controller.rb`
(top-level, not nested under `MyController`, per `01-adr.md`'s
recommendation to avoid growing `MyController` further):
`before_action :require_login`; scopes all actions to
`User.current.personal_access_tokens` (never another user's tokens);
`require_sudo_mode :new, :create, :destroy` (creation reveals a live secret,
destroy is a security-sensitive action — mirrors `MyController`'s existing
`require_sudo_mode :reset_atom_key, :reset_api_key, :show_api_key, :destroy`
at `my_controller.rb:29`). `index` is **not** sudo-gated — it only ever
displays metadata (name, prefix, expiry, last-used), never a secret.

**4.2.** Actions: `index` (list, most-recent-first), `new`/`create`
(form: name + expiration date, capped by `Setting.pat_max_lifetime_days`;
on success, render the plaintext value exactly once with a explicit
"copy it now, it won't be shown again" notice), `destroy` (revoke — calls
`revoke!(by: User.current)`, confirmation prompt).

**4.3.** Routes in `config/routes.rb`, next to the existing `my/api_key`
lines (~line 97-99):
```
resources :personal_access_tokens, :path => 'my/access_tokens',
          :only => [:index, :new, :create, :destroy]
```

**4.4.** Views: `app/views/personal_access_tokens/index.html.erb` (table:
name, prefix, created, expires, last used, revoke button),
`new.html.erb` (create form), a `_created.html.erb`-style one-time reveal
partial. Add a link/section to `app/views/my/_sidebar.html.erb` (where the
existing "API access key" / "Reset" link already lives) pointing to
`my/access_tokens`, so the self-service entry point sits next to the legacy
key UI rather than replacing it (legacy key stays visible/functional per AC
#11).

**4.5.** Legacy API key UI (`show_api_key`/`reset_api_key` in
`MyController`) is left exactly as-is — no visual deprecation notice is in
scope for this plan (not requested; the ticket leaves legacy-key
deprecation as an open question per the "Notes & Ambiguities" section of
`00-initial-context.md`).

---

## 5. Admin UI (cross-user token overview)

**5.1.** New controller `app/controllers/access_tokens_controller.rb`,
modeled directly on `app/controllers/roles_controller.rb`'s structure:
`layout 'admin'`, `self.main_menu = false`, `before_action :require_admin`,
`require_sudo_mode :destroy`.

**5.2.** Actions: `index` (all `PersonalAccessToken`s across all users,
paginated, with user/name/prefix/created/expires/last-used/status columns
and a filter by user login — reuses `app/views/doorkeeper/applications/index.html.erb`'s
table styling as the closest existing precedent), `destroy` (admin-initiated
revoke — same `revoke!(by: User.current)` call as the self-service path,
so the `revoked_by_id` correctly reflects "an admin revoked this on the
user's behalf").

**5.3.** Route: `resources :access_tokens, :only => [:index, :destroy]` in
`config/routes.rb`, near the other admin `resources` blocks (e.g. next to
`resources :roles`, ~line 363).

**5.4.** Register the admin menu entry in
`lib/redmine/preparation.rb`, inside the existing
`MenuManager.map :admin_menu do |menu| ... end` block (~line 242), following
the exact pattern used for `:roles`/`:groups`:
```
menu.push :access_tokens, {:controller => 'access_tokens'},
          :caption => :label_access_token_plural,
          :icon => 'issue', # placeholder — confirm final icon during implementation
          :html => {:class => 'icon icon-access-tokens'}
```

---

## 6. Settings

**6.1.** `config/settings.yml`: add
```
pat_max_lifetime_days:
  format: int
  default: 0
  security_notifications: 1
```
(`0` = no cap, consistent with the `rest_api_rate_limit` setting's `0 =
disabled` convention from the rate-limiting patch analyzed in block 02).

**6.2.** `app/views/settings/_api.html.erb`: add
`<p><%= setting_text_field :pat_max_lifetime_days, :size => 6 %></p>` next
to `rest_api_enabled`/`jsonp_enabled`. Note (per the forward-compatibility
check): this file is also touched by the independent rate-limiting patch
(`rest_api_rate_limit`) — both additions land on adjacent lines in the same
small file; a normal rebase, not a structural conflict.

**6.3.** `config/locales/en.yml`: add `setting_pat_max_lifetime_days`
string, next to `setting_rest_api_enabled`.

---

## 7. Security notifications

**7.1.** `app/models/personal_access_token.rb`: add
`after_create_commit :deliver_security_notification_create` and
`after_update_commit :deliver_security_notification_revoke` (guarded on
`saved_change_to_revoked_on?`), following the exact pattern in
`app/models/email_address.rb:87-131` — `Mailer.deliver_security_notification(user,
User.current, message: ..., field: ..., value: name)`. This means an
admin-initiated revoke correctly notifies the *token owner* (`user`) with
the *actor* (`User.current`, the admin) recorded, matching the existing
`EmailAddress` convention exactly.

**7.2.** `config/locales/en.yml`: add
`mail_body_security_notification_pat_add` / `..._pat_revoke` message keys
and a `field_personal_access_token` label, alongside the existing
`mail_body_security_notification_add`/`field_mail` keys (~line 274/291).

---

## 8. Scheduled cleanup

**8.1.** Extend `lib/tasks/redmine.rake`'s existing `namespace :tokens`
block (~line 36-41, which today only runs `Token.destroy_expired` via
`rake redmine:tokens:prune`) with a sibling task, or add a new
`namespace :personal_access_tokens do task :prune => :environment do ... end end`,
calling `PersonalAccessToken.destroy_stale`.

**8.2.** `PersonalAccessToken.destroy_stale`: hard-deletes rows where
`revoked_on` is older than a fixed retention window (proposed: 90 days) OR
`expires_on` is older than the same window — i.e., soft-revoked/expired
tokens are kept around long enough to answer "when was this revoked / did
it get used after expiry" for a reasonable audit window (serving pillar #4
groundwork), then purged so the table doesn't grow unbounded. Flagging the
90-day figure as a proposed default, not a hard requirement — easy to
adjust or make configurable later if desired.

---

## 9. Localization

**9.1.** `config/locales/en.yml`: add all new strings needed by blocks 4/5/6/7
— `label_access_token`/`label_access_token_plural`, field labels (name,
expires on, last used on, created on, prefix), button/flash strings
(`notice_access_token_created`, `notice_access_token_revoked`,
`button_revoke`), the one-time-reveal warning copy, and the settings/mailer
strings from blocks 6.3/7.2. (Only `en.yml` in this plan — translating to
other locales is ongoing project maintenance, not part of this feature.)

---

## 10. Testing

**10.1.** `test/unit/personal_access_token_test.rb`: validations (name
required, expiry required/future/within max-lifetime), digest generation
and uniqueness, `find_active_by_plaintext` (matches active, rejects
expired/revoked/unknown), `revoke!`, `touch_last_used!` throttling.

**10.2.** `test/functional/personal_access_tokens_controller_test.rb`:
index/new/create/destroy scoped to `User.current`; sudo-mode gating on
new/create/destroy; one-time plaintext reveal only appears on `create`.

**10.3.** `test/functional/access_tokens_controller_test.rb`: admin-only
access, cross-user listing, admin destroy sets `revoked_by`.

**10.4.** `test/integration/api_test/personal_access_tokens_test.rb`
(mirroring the structure of the rate-limiting patch's own
`test/integration/api_test/rate_limiting_test.rb`): a valid PAT
authenticates successfully; an expired PAT is rejected (401); a revoked PAT
is rejected; a PAT-shaped-but-unknown key is rejected without falling back
to legacy-key lookup; the legacy API key still authenticates unchanged
(regression coverage for AC #11); `last_used_on` updates on successful auth.

**10.5.** `test/unit/user_test.rb`: `current_personal_access_token` is set
on successful PAT auth and remains `nil` for legacy-key/Basic/OAuth2 auth.

---

## 11. Documentation

**11.1.** Update relevant end-user docs referenced by the "My account" page
(if any exist in this repo) to mention the new Access Tokens section
alongside the existing API/Atom key docs. (To be scoped precisely during
implementation — flagging here rather than guessing at doc file paths that
weren't verified during this analysis.)

---

## 12. Explicit non-goals for this plan (forward-compatibility placeholders only)

**12.1.** The `scopes` column (block 1.1) is created but **not** validated,
**not** exposed in any UI, and **not** read anywhere in the auth path — it
exists purely so pillar #2 doesn't require a migration later. No
`user.oauth_scope = ...` wiring is added in this plan.

**12.2.** The `current_personal_access_token` accessor (block 3.1) is set
but has **no current reader** anywhere in this plan (no rate limiter, no
audit logger) — it exists purely as the hook pillars #3/#4 will need.

**12.3.** No changes are made to `@oauth_scope`/`authorized_by_oauth?`
naming (flagged as a future rename in the forward-compatibility check) —
out of scope here since no PAT code touches that attribute in this plan.

**12.4.** No project-restriction join table is created (pillar #2's
project-scoping half) — confirmed additive/deferrable, not built now.

---

## Open items to confirm during implementation (not architectural, but worth a second look)

- **12.5.** Exact admin-menu icon for the new "Access Tokens" entry (5.4) —
  placeholder `icon` chosen for now, should be reviewed against Redmine's
  icon set during implementation.
- **12.6.** Purge retention window (90 days, 8.2) — confirm this default is
  acceptable or should be sourced from a setting instead of hardcoded.
