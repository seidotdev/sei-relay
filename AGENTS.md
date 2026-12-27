# Sei Relay

This repository owns the relay server, also as a Cloudflare Worker, the sign-in service of the official relay, and the format of
the grants that both use. The [Sei repository](https://github.com/seidotdev/sei) owns the daemon, the
clients and the user guide for relays.

## Boundaries

- **Dependencies go one way.** Sei uses `sei-relay-grant` at a fixed version. Nothing here depends on
  a crate of the Sei repository.
- **`sei-relay-grant` stays small.** It builds natively and for `wasm32-unknown-unknown`. It reads no
  clock, file or network: the caller passes the time.
- **The grant format is a promise.** Space certificates and device grants never end, so version 1
  must stay readable. Never edit `tests/vectors.json` to make a test pass. A change needs a new
  version, and relays must know it before a Space uses it.
- **`sei-relay` builds on parts of `iroh-relay` that may change in any release**, so its version is
  exact. Before you raise it, compare `iroh-relay/tests/relay_axum.rs`, the numbers of the frame types
  that `may_send` in `sei-relay-rules` reads, and what a connection does after its stream ends.
  `sei-relay-worker` has the login and the frames of that protocol a second time, in `src/space.rs`.
- **Both relays refuse with the same words and let the same frames through.** What decides that is in
  `sei-relay-rules`, once. It reads no clock, file or network.
- **`/ping` of the Worker stays a file** in `public`, and never becomes code. Every idle endpoint asks
  for it about once a minute, and only files are free.
- **The sign-in service keeps four facts about an account.** Anything else ends by itself, and in the
  tables it is an HMAC wherever that is enough. How a digest is made is a promise too: change it, and
  nobody finds their account again, and blocked people can come back.
- **Only the tables decide what is on the block list.** Every account that is blocked or deleted gets
  there by a trigger. Keep it so.
- **A relay learns as little as it can.** Never log an address, an endpoint, a URL or a grant. Log
  totals.

## Public text

- Write code, comments, documentation and commit messages in plain English and in Sei's own voice.
- Compare Sei with no other product. Leave out private labels, hosts and paths.
- No secret and no real host goes into this repository. Keys in tests are made up.

## Copied files

Another project's name appears only in `NOTICE`, in `LICENSE-APACHE` and in the header of a file
copied from it. Such a file keeps its original license header. Add these lines to the same comment,
without a blank line in between:

```text
 * Source: <URL of the original file, with the full commit>
 * Modified by Sei.
```

A file that `NOTICE` names has these lines too, also when it is under the MIT License.
A crate with a copied file has `license = "MIT AND Apache-2.0"` and links `NOTICE`, `LICENSE` and
`LICENSE-APACHE` into its own directory, so that its package holds them. Copy what applies from the
`NOTICE` of the other project into ours.

## Checks

Run these before you finish. CI runs them too.

```sh
python3 scripts/check-public.py
bash scripts/check-dependencies.sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
npm ci --ignore-scripts --prefix crates/sei-sign-in
cargo test --locked --workspace
cargo build --locked -p sei-relay-grant --target wasm32-unknown-unknown
```

In `crates/sei-sign-in` and `crates/sei-relay-worker`, the version of `worker` in `Cargo.toml` and
that of `worker-build` in `wrangler.toml` must be the same.

Test what can break at a real boundary: grants, admission, limits, signing in. Do not weaken a test to make it
pass.
