# ADR 0003: The Edge Session Store

- Status: Accepted
- Date: 2026-12-10

## Context

Autumn ADR-0058 lets an edge Worker give `needs(identity)` routes the
claims of the request's session (`autumn edge bundle --identity session`).
The Worker reads `session:<hex SHA-256 of the session id>` from the
tenant's Durable Object. The record holds `user_id`, `roles` and
`expires_at`. Something at the origin must publish a record at sign-in and
a tombstone at sign-out.

`autumn-web` 0.11 has no hook for these events. Its rotation hooks run
only for a rotation, and not for a destroy. It does let an app install its
own `SessionStore`, and every sign-in, sign-out and rotation goes through
the store's `save` and `destroy`.

## Decision

Add `EdgeSessionStore<S>`: a `SessionStore` that wraps the app's store and
publishes through `EdgePublisher`.

- **Sign-in.** A save of a session with a user publishes its record after
  the inner save. Only the user id, the roles and `expires_at` go to the
  edge. If the publish fails, the store logs it and the save succeeds. The
  edge then has no record, so it sends the session's requests to the
  origin. That is safe, and a failed edge must not stop a sign-in.
- **Sign-out.** A destroy, and a save that removes the user, publish a
  tombstone before the inner write. A rotation destroys the old id, so it
  is covered. If the tombstone fails, the store returns an error and keeps
  the session. Autumn answers `503`. The session is then live at the
  origin and at the edge, and they do not disagree. A sign-out that
  succeeded at the origin but not at the edge would leave a session that
  the user thinks is closed.
- **Tenant.** The session layer runs outside tenancy, so the store cannot
  read the request's tenant. It reads the tenant id from the session data
  (`tenancy.session_key`). A session with no valid tenant id is not
  published, and its requests go to the origin. Without a tenant key, the
  shard is `default` (`--shard single`).
- **Version.** Unix milliseconds. A later write wins. Two origin hosts
  whose clocks differ by more than the time between a sign-in and a
  sign-out could order them wrong. `expires_at` limits the damage.
- **Expiry.** `expires_at` is the save time plus `ttl` (default 24 hours,
  the default `session.max_age_secs`). A save refreshes it.

## Consequences

- An app replaces `[session] backend` with `with_session_store`, and
  builds the inner store itself.
- A save of an anonymous session reads the inner store once more, to know
  whether a tombstone is due. A save of a signed-in session publishes once.
- A session whose tenant changes leaves its old record until `expires_at`.

## Alternatives

1. **A hook in `autumn-web`.** It would also run outside tenancy, so it
   has the same tenant problem, and it would need a release of the
   framework. The store wrapper works with `autumn-web` 0.11 today.
2. **A tombstone that never fails the sign-out.** Simpler, but a lost
   tombstone keeps a closed session live at the edge until `expires_at`.
