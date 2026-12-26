# Sei Relay

A relay helps your devices reach your computer when they are not on the same network. It introduces
the two sides, so that they can talk directly. When that does not work, it passes the encrypted
traffic between them. It cannot read what it passes on.

This repository is for the relay behind [Sei](https://sei.dev) and for the sign-in service of the
official one.

**Nothing here runs yet.** What exists is one library:

| Crate | What it does |
|---|---|
| [`sei-relay-grant`](crates/sei-relay-grant/src/lib.rs) | Makes and checks the signed texts that a relay lets a Space and its devices in with. Its documentation has the exact format |

Running a relay of your own is planned. It will be the same program as the official relay, and it
will need no Sei account. The [Sei documentation](https://github.com/seidotdev/sei/blob/main/docs/index.md)
will say how.

## Build and test

You need Rust 1.91 or newer.

```sh
cargo test --workspace
```

## License

Sei's own code is under the [MIT License](LICENSE). A file that was copied from another project says
so in its header and stays under the [Apache License 2.0](LICENSE-APACHE). See [NOTICE](NOTICE).
