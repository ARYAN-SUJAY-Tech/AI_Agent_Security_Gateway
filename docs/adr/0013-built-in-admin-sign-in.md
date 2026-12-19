# ADR 0013: Built-in administrator sign-in

- Status: Accepted
- Date: 19 December 2026
- Release: 1.1.0

## Context

Up to release 1.0, administrators could sign in only through an OIDC identity
provider. Registering two applications in a provider is the hardest part of
the setup, and small teams often have no provider at all. Developers gave up
before seeing the product work.

## Decision

- **`ADMIN_LOGIN` selects exactly one method.** `oidc` stays the default;
  `local` enables built-in email and password accounts. The gateway never
  accepts both, so there is no forgotten second way in.
- **Only authentication changes.** A built-in account is an `admin_users` row
  with the subject `local|<email>`. Tenancy and roles still come from
  memberships, checked on every request (I-1, I-2).
- **Passwords:** scrypt (N=2^15, r=8, p=1) with a random salt, 12 to 128
  characters. Administrators never choose a password for someone else: the
  gateway generates a temporary one, shows it once, and it must be changed
  within 7 days.
- **Sessions:** an opaque random token sent as a bearer header, as with OIDC.
  No cookies, so no CSRF. The database holds only its SHA-256 digest. Sessions
  can be revoked and last 8 hours by default.
- **Guessing:** from the fifth failure an account is locked for 1 minute,
  doubling up to 15. Unknown, locked and wrong-password attempts give the same
  answer. At most 4 hashes run at once and 16 attempts wait, so a login flood
  cannot use up memory or database connections.
- **Invitations can't take over accounts.** An organization owner can create a
  new account, but can't attach or reset one that already exists in another
  organization. An operator with shell access does that, with
  `app.cli.local_admin`.
- **No email is sent.** Resets go through the CLI, so there is no mail server
  to configure and no reset link to steal.

## The demo

`app.demo` ships in the release image so that `compose.demo.yaml` needs no
checkout. Its login is public, so it refuses to run unless `ASG_DEMO=1`,
`APP_ENV=local` and `ADMIN_LOGIN=local` are all set, and refuses a database
that holds any other organization. The Compose file publishes the console on
loopback only. Apart from the first login, the demo uses the public API and
weakens no control, but it has no egress proxy.

## Consequences

- A team can install the gateway with one script and no other service.
- Built-in accounts have no MFA or central offboarding. The documentation
  recommends SSO for larger teams.
- Anyone who knows an administrator's email can keep that account locked. This
  blocks new sign-ins only: open sessions, agents and the CLI keep working.

## Alternatives considered

- **Bundle an identity provider (Keycloak, Dex):** another service to run,
  patch and support.
- **A static admin token:** no individual accountability in the audit trail
  and no roles.
- **TOTP now:** useful, but it needs recovery flows. It can be added without
  changing this design.
