# Authentication & 2FA

Huginn supports several sign-in methods, all resolving to the same
admin / operator / read-only RBAC and the same JWT session.

| Method | First factor | Notes |
|---|---|---|
| Local password | Argon2id | Bootstrap admin + any local users. |
| LDAP / LDAPS | directory bind | Admin-configured. Local password tried first. |
| OIDC / SSO | external IdP | Tested with Authentik. MFA delegated to the IdP. |
| Passkey (WebAuthn) | authenticator | **Passwordless** — possession + user verification. |

Second factors (for **local** accounts) layer on top:

| Second factor | How |
|---|---|
| TOTP | Authenticator app (Google Authenticator, Aegis, 1Password…) + single-use backup codes. |
| Passkey | Also usable as a standalone passwordless login. |

> OIDC/LDAP users get their MFA from the identity provider. Huginn's TOTP/passkey
> 2FA applies to local password accounts.

A local account that has a passkey is always challenged for it, or for TOTP if
it has both, after a correct password. The password alone never yields an access
token for such an account. A passkey counts toward `HUGINN_REQUIRE_ADMIN_MFA`
only because it is required at login.

## The login flow

```
POST /api/auth/login {username, password}
   │
   ├─ password disabled (SSO-first)      → 403  (use SSO / passkey)
   ├─ ok, no 2FA                         → { access_token }
   ├─ ok, TOTP enabled                   → { mfa_required, challenge_token }
   └─ ok, admin without a factor         → { mfa_setup_required, challenge_token }
```

The `challenge_token` is a **short-lived, scoped** JWT (`scope=mfa` /
`mfa_setup`, ~5 min), carrying a unique `jti`. `get_principal` **rejects it on
every business endpoint** so it is only accepted by the `/api/auth/mfa/*`
routes. A successful exchange consumes the challenge. A failed code attempt
leaves the token usable for a retry, while replaying a token that already
succeeded answers 401. The client exchanges it:

```
POST /api/auth/mfa/verify   (Authorization: Bearer <challenge_token>)
     { "code": "123456" }      # TOTP
     { "backup_code": "…" }     # or a backup code
   → { access_token }
```

Passwordless passkey login is independent and returns an access token directly:

```
POST /api/auth/mfa/webauthn/login/begin   → options
POST /api/auth/mfa/webauthn/login/finish  → { access_token }
```

## Managing your factors

The dashboard **Account › Security** page (any role — reachable from the profile
button in the top-right header) lets a user:

- update their email,
- change their password,
- enable/disable **TOTP** (QR + manual key, backup codes shown once),
- regenerate backup codes,
- register/remove **passkeys**.

Admins can clear a locked-out user's factors from **Users → Reset 2FA**
(`POST /api/users/{id}/mfa/reset`). This only ever *removes* factors, so it
can't brick an account.

Adding a passkey or enabling TOTP requires a recent proof of identity. The
dashboard asks for the account password or a current authenticator code, and
also accepts an assertion from an existing passkey. A passwordless SSO-only
account with no factor yet can still enrol its first factor. Forced first-time
setup tokens work as before.

Changing another user's password requires an admin. A non-admin receives the
same 403 whether the target account exists or not, so the endpoint cannot be
used to guess account ids.

## Admin-MFA enforcement

When `HUGINN_REQUIRE_ADMIN_MFA=true` (default), a local **admin** with no factor
is handed an `mfa_setup` token at login and must enrol TOTP or a passkey before
receiving a real access token. The setup token cannot reach the business API.

## SSO-first

When OIDC is enabled, the password form is **disabled by default** and re-enabled
only by `HUGINN_ALLOW_PASSWORD_LOGIN=true` (env, the "unsafe" opt-in) or the
admin-set DB settings row. When OIDC is **off**, password login is always
available — you can never be locked out by this flag. The SPA reads
`GET /api/auth/config` (`password_login_enabled`, `webauthn_enabled`,
`oidc_enabled`) to decide which controls to render.

OIDC is configured from **Settings → SSO / OIDC** in the dashboard. The
`HUGINN_OIDC_*` variables only seed the settings on the very first boot. After
that they are ignored, so they never re-enable OIDC once it is disabled.

The OIDC callback URL stays `/api/auth/oidc/callback`. Existing provider
registrations keep working and no provider setting needs to change.

### OIDC flow hardening

- The login flow uses PKCE with the S256 method. The verifier lives in an
  HttpOnly SameSite=Lax cookie, like the nonce, and is sent to the token
  endpoint with the authorization code.
- The callback no longer places the access token in the URL. When a dashboard
  redirect URL is configured, the hub redirects with a single-use code that
  expires after 60 seconds and is bound to the browser that started the login.
  The dashboard removes the code from the URL immediately and exchanges it on
  `POST /api/auth/oidc/exchange`. The exchange requires the HttpOnly binding
  cookie and returns the token response with `Cache-Control: no-store`.
- In production the configured issuer and the discovered endpoints must use
  HTTPS. Plain HTTP is accepted only for a loopback host in development.
- The discovery issuer must match the configured issuer, ignoring a trailing
  slash. ID tokens are verified against the provider JWKS, including the nonce,
  the audience rules with `azp`, `nbf`, and key type or use or algorithm
  matching. A token without `kid` is accepted only when exactly one key fits.
- A `preferred_username` that is empty after trimming falls back to the
  subject. Control characters in a username are refused. An email with
  `email_verified` set to false is ignored.
- Automatic account linking only applies to a bare read-only account with no
  password and no existing OIDC or LDAP identity. A new identity never relinks
  an account that already has a subject or a distinguished name.

### LDAP flow hardening

- The user search must return exactly one entry. A missing entry or more than
  one entry is refused and logged without the entry names, and the server is
  asked for at most two entries.
- The search filter must contain `{username}`. Saving settings with a filter
  that lacks the placeholder returns 422 unless the filter is empty and LDAP
  is disabled. A login attempt with an invalid stored filter is refused and
  logged.
- Every LDAP operation has a timeout. The whole connection attempt is also
  bounded by a total timeout, so a silent server cannot block a login thread.
- The URL scheme is compared without regard to case. Only `ldap://` and
  `ldaps://` are accepted.
- The stored username comes from the directory attribute used in the search
  filter when that attribute has a single value equal to the typed username
  without regard to case. Otherwise the typed username is stored in lowercase.
  Accounts already linked by `ldap_dn` keep their username. With Authentik the
  `cn` attribute continues to supply the username.
- An empty distinguished name or an empty password is refused before the user
  bind.

## WebAuthn / passkey constraints

- `HUGINN_WEBAUTHN_RP_ID` **must be a registrable domain, not a bare IP** — the
  hub fails closed otherwise. So passkeys only work over the configured domain
  (e.g. `huginn.example.com`), not the LAN IP. TOTP works everywhere.
- User verification is configurable via `HUGINN_WEBAUTHN_USER_VERIFICATION`:
  `preferred` (default — works with the widest range of authenticators, e.g. a
  YubiKey with no PIN) or `required` (enforces a PIN/biometric, making the
  passkey a genuine multi-factor rather than mere possession).
- Challenges are server-generated, single-use, and expiring. The signature
  counter is persisted with a conditional update, so two concurrent logins
  cannot both accept the same counter. A zero counter is still accepted for
  synchronized passkeys.

## Session revocation

Access tokens are JWTs (HS256) with a 60-minute lifetime. Because they are
stateless, the hub re-reads the account on **every** request and compares:

- `is_active` — a deactivated account is locked out immediately;
- the **session epoch** (`users.session_epoch`), carried by every user-bound
  token: access, `mfa` challenge, `mfa_setup`, and the passkey enrollment routes.
  A logout, a password change, an MFA reset or the removal of a factor bumps it
  and invalidates every such token issued before that moment, immediately, with
  no denylist.

**Sign out** in the dashboard calls `POST /api/auth/logout` before clearing the
local session, so it revokes server-side. Per-user MCP tokens follow a separate
counter, described in [mcp.md](mcp.md#authentication-model).

The trade-off is explicit: signing out of one device ends that account's
sessions everywhere.

## Security properties

- **TOTP secrets are encrypted at rest** with Fernet, keyed by a dedicated
  `HUGINN_MFA_ENCRYPTION_KEY` (distinct from the JWT and HMAC keys). Backup codes
  are stored only as keyed HMACs and are single-use.
- TOTP verification is replay-guarded (a code can't be reused within its window),
  rate-limited per IP and per user, and constant-time compared. A TOTP code is
  accepted once, everywhere: login, enrollment, disable and backup-code
  regeneration share the same replay guard.
- Every MFA event (enrol, verify success/failure, disable, passkey add/remove,
  passwordless login, admin reset) is written to the hash-chained audit log.

## Relevant settings

| Env var | Default | Meaning |
|---|---|---|
| `HUGINN_MFA_ENCRYPTION_KEY` | — (required in prod) | Encrypts TOTP secrets. `openssl rand -hex 32`. |
| `HUGINN_REQUIRE_ADMIN_MFA` | `true` | Force local admins to enrol a factor. |
| `HUGINN_ALLOW_PASSWORD_LOGIN` | `false` | Re-enable password login when OIDC is on. |
| `HUGINN_WEBAUTHN_RP_ID` | `HUGINN_DOMAIN` | Passkey relying-party id (registrable domain). |
| `HUGINN_WEBAUTHN_RP_NAME` | `Huginn` | Display name shown by the authenticator. |
| `HUGINN_WEBAUTHN_ORIGIN` | `https://<domain>` | Expected origin for passkey ceremonies. |
| `HUGINN_WEBAUTHN_USER_VERIFICATION` | `preferred` | `preferred` (widest compatibility) or `required` (enforce PIN/biometric). |

OIDC and LDAP have their own settings (admin-editable in **Settings**). See
[security.md](security.md).
