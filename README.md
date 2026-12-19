# openstack-keystone-rs

Rust client for the OpenStack **Identity (Keystone) v3** API.

This repository combines:

- a hand-written Keystone v3 authenticator that returns tokens and service
  catalogs and implements `openstack_core::TokenProvider`,
- a `Client` facade that turns a session into an OpenAPI Generator
  `Configuration`, and
- generated, low-level access to every Keystone operation and model in
  [`src/apis`](src/apis) and [`src/models`](src/models).

## Dependency

This release targets OpenStack **2026.2 (Hibiscus)** and mirrors the upstream **keystone** service version `30.0.0`: crate version `30.0.0`, tag `v30.0.0`.

Distributed through GitHub tags, not crates.io:

```toml
[dependencies]
openstack-keystone = { git = "https://github.com/tikloud/openstack-keystone-rs", tag = "v30.0.0" }
openstack-core = { git = "https://github.com/tikloud/openstack-rust", tag = "v2026.2.0" }
```

## Authentication

```rust
use std::sync::Arc;

use openstack_core::Session;
use openstack_keystone::auth::{KeystoneAuth, PasswordAuth};
use openstack_keystone::Client;

async fn authenticate() -> Result<(), Box<dyn std::error::Error>> {
let credentials = PasswordAuth::new("alice", "secret")
    .user_domain_name("Default")
    .project("demo", "Default");
let auth = Arc::new(KeystoneAuth::password(
    "https://keystone.example.com",
    credentials,
)?);
let session = Session::new(auth)?;

// The token comes from X-Subject-Token, never from the response body.
let token = session.token().await?;
assert!(!token.expose_secret().is_empty());

let client = Client::new(session);
let configuration = client.configuration().await?;
Ok(())
}
```

`KeystoneAuth` also supports:

- `PasswordAuth::with_user_id(user_id, password)` — authenticate by user ID.
- `.domain_id(id)` / `.domain_name(name)` — domain-scoped tokens.
- `.unscoped()` — an unscoped token without catalog access.
- `ApplicationCredentialAuth::new(id, secret)` via
  `KeystoneAuth::application_credential`.
- TTL-based caching with a 60-second refresh margin. Concurrent requests share
  one authentication attempt.
- `Session::invalidate_token` to drop a rejected cached token.

The auth URL may be either `https://keystone:5000` or
`https://keystone:5000/v3`. Tokens are held in `secrecy` wrappers and omitted
from `Debug` output.

## Using generated operations

```rust
let catalog =
    openstack_keystone::apis::auth_api::auth_slash_catalog_get(&configuration).await?;
```

`Client::configuration()`:

1. takes the current token and exposes it as the `X-Auth-Token` default header,
2. resolves the `identity` endpoint from the service catalog (or a session
   endpoint override), and
3. removes a trailing `/v3` from the base URL because generated paths already
   begin with `/v3`.

The generated `api_key` field is intentionally not set. OpenAPI Generator
collapses Keystone's several `apiKey` security schemes into one field, which
would send the token under unrelated headers such as `X-Domain-Id`.

See [`examples/keystone.rs`](examples/keystone.rs) for a runnable example using
`OS_AUTH_URL`, `OS_USERNAME`, `OS_PASSWORD`, `OS_PROJECT_NAME` and the usual
domain variables.

## Generated surface

- Spec: `spec/openapi.yaml` from `gtema/openstack`'s generated Keystone v3.14
  specification (provenance in `spec/upstream.json`).
- Generator: OpenAPI Generator **7.28.0**, Rust target, `reqwest` and `rustls`.
- The toolkit normalizes type arrays and flattens OpenStack's `oneOf`/`anyOf`
  trees into merged models before generation. All operations and fields are
  kept, but discriminated union typing is not preserved.
- CI regenerates and fails if `src/apis` or `src/models` differ from the
  committed output. Never hand-edit generated files.

## Automation

- `ci.yml` — regeneration drift, `cargo fmt`, Clippy, tests and docs.
- `spec-update.yml` — weekly upstream spec refresh; opens a tested PR.
- `core-update.yml` — opens a tested PR when `openstack-core` is released.
- `release.yml` — manual, tag-driven GitHub Release.
- Dependabot — weekly grouped Cargo and Actions updates.

## License

Apache-2.0. OpenStack is a registered trademark of the OpenInfra Foundation.
