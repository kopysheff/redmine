# Personal Access Tokens (#43881, pillar #1): QA Notes

Companion to `04-PR-description.md`. Covers how to run the automated tests
added for this feature and how to manually verify the feature end to end.

## 1. Automated tests

### Prerequisites

The test database schema must include the new `personal_access_tokens`
table. If you haven't run the migration yet:

```
RAILS_ENV=test bin/rails db:migrate
```

### Run just the PAT-related tests

```
RAILS_ENV=test bin/rails test \
  test/unit/personal_access_token_test.rb \
  test/unit/user_test.rb \
  test/integration/api_test/personal_access_tokens_test.rb \
  test/functional/personal_access_tokens_controller_test.rb \
  test/functional/access_tokens_controller_test.rb \
  test/integration/sudo_mode_test.rb \
  test/functional/settings_controller_test.rb
```

Expected: all green (230 runs as of this feature's last full run).

### Run the full suite (regression check)

```
RAILS_ENV=test bin/rails test test/unit
RAILS_ENV=test bin/rails test test/functional
RAILS_ENV=test bin/rails test test/integration
```

Expected: 0 failures, 0 errors (a handful of pre-existing skips are normal
in an environment without SCM/LDAP/ImageMagick test fixtures configured).

## 2. Manual verification

Run the app locally (`bin/rails server`) with `RAILS_ENV=development` and
a migrated development DB. Log in as a regular user for the self-service
steps and as an admin for the admin steps.

### 2.1 Self-service: create, use, and revoke a token

1. Log in, go to **My account**, and open the new **Access tokens**
   section (link next to the API access key section).
2. Click **New access token** (`/my/access_tokens/new`), give it a name,
   and pick an expiration date. Submit.
   - You should be shown the plaintext token value **exactly once**, with
     a "won't be shown again" warning.
   - Reload or navigate back to the list — the plaintext must **not**
     reappear anywhere; only the token's name and a short non-secret
     prefix are shown.
3. Verify the token authenticates against the API:
   ```
   curl -i -H "X-Redmine-API-Key: <the plaintext value>" http://localhost:3000/users/current.json
   ```
   Expect `200 OK` with the logged-in user's data. Also try it as a query
   param: `?key=<value>` instead of the header.
4. Check your inbox / the dev SMTP log — a security notification email
   should have been sent for the creation.
5. Back on `/my/access_tokens`, click **Revoke** on the token (confirm the
   prompt). The row should now show status "Revoked".
6. Re-run the same `curl` request from step 3 — it must now return `401
   Unauthorized`.
7. Check for a second security notification email for the revocation.

### 2.2 Expiration

1. Create a token with an expiration date in the near future (or, faster,
   create one via the Rails console and back-date `expires_on`:
   `PersonalAccessToken.last.update_column(:expires_on, 1.minute.ago)`).
2. Confirm API auth with that token now returns `401`, and the self-service
   list shows it as "Expired" (no revoke button).

### 2.3 Legacy API key regression

1. On **My account**, confirm the existing **API access key** section is
   still present and unchanged (show/reset still work).
2. `curl` against `/users/current.json` using that legacy key exactly as
   before — must still return `200 OK`. This must keep working
   unconditionally, regardless of anything done with PATs.
3. Try an unknown, PAT-shaped key (`X-Redmine-API-Key: redmine_pat_bogus`)
   — must return `401`, and must not be treated as a legacy key.

### 2.4 Admin: cross-user token overview

1. Log in as an admin, go to **Administration → Access tokens**.
2. Confirm you see tokens from multiple users, sorted by login then by
   creation date (most recent first within each user).
3. Type a partial login into the filter box and apply — confirm it can
   match (and show tokens for) more than one user, not just an exact
   single match.
4. Revoke a token belonging to another user; confirm it now shows as
   revoked in both the admin list and that user's own self-service list.

### 2.5 Sudo mode

If `sudo_mode` is enabled in `config/configuration.yml`:
1. Log in, wait for sudo mode to expire (or just wait ~15 minutes /
   configured timeout after login).
2. Attempt to create or revoke a token — you should be prompted to
   re-enter your password before the action completes.
3. Listing tokens (`index`) should **not** require this prompt.

### 2.6 Settings

1. Go to **Administration → Settings → API**.
2. Confirm a new **Maximum lifetime of personal access tokens (in days)**
   field is present, next to "Enable REST web service" / "Enable JSONP
   support".
3. Set it to a small number (e.g. `1`), save, then try creating a token
   with an expiration date further out than that — creation should fail
   with a validation error. An expiration within the limit should succeed.
   Reset to `0` to remove the cap.

### 2.7 Scheduled cleanup task

```
RAILS_ENV=development bin/rails redmine:personal_access_tokens:prune
```

Should run without error. To verify it actually purges old rows, in the
Rails console back-date a revoked or expired token's `revoked_on`/
`expires_on` by more than 90 days, run the task, and confirm the row is
gone (`PersonalAccessToken.exists?(id)` → `false`), while a recently
revoked/expired token and any active token are left untouched.

## 3. Things NOT in scope for this PR (don't file as bugs)

- Token **scopes** — the `scopes` column exists but is not enforced or
  exposed in any UI yet.
- Per-token **rate limiting** or **audit logging** — not implemented.
- Per-endpoint access control and CORS — not implemented.
- Legacy API key deprecation/removal — the legacy key is intentionally
  left fully functional.
