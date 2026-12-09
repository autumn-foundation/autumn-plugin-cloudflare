# ADR 0002: The Edge Publisher

- Status: Accepted
- Date: 2026-12-09

## Context

Autumn ADR-0058 adds a store for the edge lane on Cloudflare: one
SQLite-backed Durable Object per tenant, inside the Worker that
`autumn edge bundle --store durable-object` makes. The capsule only reads.
The Worker takes writes on `POST /__autumn/edge/publish`, signed with a
shared secret. The origin needs a client for this route.

This plugin runs at the origin and already sends requests to Cloudflare
(the purge client). The Worker half cannot be here: it runs in the
Worker, and it ships in Autumn's tested JS host.

## Decision

Add `EdgePublisher` to this crate.

- **Contract.** The body is `{ shard, version, entries: [{ key,
  value_b64 }] }`. `x-autumn-edge-timestamp` is unix seconds.
  `x-autumn-edge-signature` is `v1=` and the hex HMAC-SHA256 of
  `<timestamp>.<body>`. Fixed test vectors are in this crate's tests and in
  Autumn's `crates/autumn-edge/js/test/store.test.mjs`.
- **Retries.** The store writes a batch all or nothing, writes an equal
  version again, and skips an older one. So a retry is safe. The client
  sends again after a `503` or a transport error, three times at most by
  default, and signs each attempt with a new timestamp. It does not retry
  another status. It does not follow a redirect.
- **Checks before a request.** Shard (the Autumn fleet tenant id rule),
  version (2^53 - 1 or less, a JavaScript number), at most 1,000 entries,
  keys of 1 to 512 bytes, a body of 32 MiB or less. The Worker checks the
  same limits. The client checks them so a bad batch fails at once.
- **No new dependency.** HMAC comes from `autumn_web::webhook`.
  Base64 is a short local function.
- **Wiring.** `CloudflarePlugin::publisher` puts the client in the app
  state, as `cache` does. Handlers extract `EdgePublisher`.

## Consequences

- An app can publish per-tenant edge data with no Cloudflare API token.
  The Worker secret is the only credential.
- The signature format is a contract between two repositories. The shared
  vectors fail on a change to either side.
- A publish larger than one batch is the app's job: two batches are two
  versions, and each is atomic alone.
