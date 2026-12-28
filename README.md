# Sei Relay

A relay helps your devices reach your computer when they are not on the same network. It introduces
the two sides, so that they can talk directly. When that does not work, it passes the encrypted
traffic between them. It cannot read what it passes on.

This repository is for the relay behind [Sei](https://sei.dev) and for the sign-in service of the
official one.

| Crate | What it does |
|---|---|
| [`sei-relay`](crates/sei-relay/src/main.rs) | The relay. You can run one of your own. It is the same program as the official one, and it needs no Sei account |
| [`sei-relay-worker`](crates/sei-relay-worker/src/lib.rs) | The same relay as a Cloudflare Worker. It is not complete yet |
| [`sei-sign-in`](crates/sei-sign-in/src/lib.rs) | The sign-in service of the official relay. A relay of your own does not need it |
| [`sei-relay-grant`](crates/sei-relay-grant/src/lib.rs) | Makes and checks the signed texts that a relay lets a Space and its devices in with. Its documentation has the exact format |
| [`sei-relay-rules`](crates/sei-relay-rules/src/lib.rs) | What both relays do alike: the words of a refusal, and who may send to whom |

Nothing is released yet: build it yourself, as below.

## Run your own

You need a computer that your devices reach from wherever they are, a name for it, and a certificate
that browsers and phones trust, for example from Let's Encrypt.

1. Build the program, or an image for Docker. Both hold one static file and need nothing else.

   ```sh
   docker buildx build --platform linux/amd64,linux/arm64 --target program --output dist .
   docker build --tag sei-relay .
   ```

2. Open TCP 443 and UDP 7842. The UDP port tells devices their public address. Without it they can
   seldom talk directly, and everything goes through the relay.

3. Start it. Replace the name, and give the endpoint of your Space: 64 hexadecimal digits.

   ```sh
   sei-relay --url https://relay.example.com --https '[::]:443' \
     --tls-cert fullchain.pem --tls-key privkey.pem --allow-space <ENDPOINT>
   ```

   ```sh
   docker run --detach --restart unless-stopped --publish 443:443 --publish 7842:7842/udp \
     --volume /etc/relay:/etc/relay:ro sei-relay \
     --url https://relay.example.com --https '[::]:443' \
     --tls-cert /etc/relay/fullchain.pem --tls-key /etc/relay/privkey.pem --allow-space <ENDPOINT>
   ```

   It writes one line when it is ready. In Docker it runs as user 65532, who must be able to read
   the key.

Good to know:

- **Give every address with `--url`**, as your devices write it, for example one for your home network
  and one for outside. `localhost` and `127.0.0.1` are two addresses, and so are two ports. A login
  for an address that is not listed is refused.
- **Without `--allow-space` every Space may use your relay.** List only Spaces. Their devices need no
  entry, also when they pair for the first time. A Space that moved to another computer has a new
  endpoint.
- **In a trusted network** you can leave TLS out: `--url http://192.168.1.5:3340 --http 0.0.0.0:3340`.
- **Behind a proxy that does TLS**, listen with `--http` and name the address or the network of the
  proxy with `--trusted-proxy`. The proxy must pass WebSockets on and add the address of the client to
  `X-Forwarded-For`. It cannot pass the UDP port on: give the relay the certificate for `--quic`.
- **After you renew the certificate**, start the relay again. That takes about a second, and open
  sessions go on.
- **As a service**, let it have many open files (`LimitNOFILE=65536` in systemd).

`sei-relay --help` lists every option. [What others rely on](docs/interfaces.md) has the reasons for
a refusal, the totals for monitoring and the format of the block list.

## Limits

The relay sees which endpoints talk to each other, from which addresses, when and how much. It keeps
that in memory only. Its log and totals name nobody.

A relay for accounts (`--account-key`) serves strangers, so it has all limits by default. One without
accounts limits only connections. An option changes each limit, and 0 turns it off.

| Option | With accounts | Without | |
|---|---|---|---|
| `--account-egress` | 512 KiB/s | none | Sent for one account, or for one Space without accounts |
| `--account-messages` | none | none | Sent by one account in a day (UTC), with all its Spaces and devices. It needs `--state` |
| `--ip-egress` | 2 MiB/s | none | Sent to one source address. An IPv6 /64 counts as one |
| `--month-egress` | 9 TB | none | Sent by the computer in a calendar month (UTC). Then the relay closes until the next one |
| `--ip-connections` | 1000 | 1000 | Open connections from one source address |
| `--ip-logins` | 10/s | 10/s | New connections from one source address, after 300 at once |
| `--login-seconds` | 10 | 10 | Time to log in |

The numbers are for a small computer (12 GB of memory) that may send 10 TB a month. That is only
about 30 Mbit/s on average, so traffic runs out long before anything else: on two processors the
relay passed on between 0.8 and 7 Gbit/s with TLS.

- **What counts.** Every frame, and 112 bytes for what is around it: 4 of WebSocket, 22 of TLS and 86
  of TCP, IPv6 and Ethernet. A large frame takes several packets, and their headers come on top: at
  most 6%. Before a login a connection gets one answer, so the limit for logins holds it.
- **One account.** 524,288 bytes/s × 2,678,400 s (31 days) × 1.06 = 1.49 TB, 17% of the month. So one
  account cannot use it up, but seven that never stop can. That is what the line for the month is for. An
  hour of steady work took about 38 MB, so four hours a day are 4.7 GB a month, 300 times less than
  the limit. While an account is at its limit, its own small requests take about 0.25 s, and
  those of others take 3 ms.
- **An account at two relays.** They do not ask each other. So give each relay a fixed part of what the
  account may send in a day, with `--account-messages` here and `ACCOUNT_MESSAGES` at the Worker: both
  count the messages that arrive. The computer writes down 2000 ahead for each account, so a crash can
  only count too many. What it cannot write down, nobody may send.
- **One address.** Four times that, because a home or an office shares one: 2,097,152 × 2,678,400
  × 1.06 = 6.0 TB, 66% of the month. Many accounts at one address cannot use it up either.
- **Logins.** A refused login sends about 8 KB, most of it the certificates. 10/s × 8 KB ×
  2,678,400 s = 214 GB, 2.4% of the month. Two processors refuse about 2,300 a second. An office with
  300 devices is back at once after a restart.
- **Connections.** A quiet one takes about 28 KB, so 1000 take 28 MB. A receiver that does not read
  takes about 1.3 MB, because only 16 frames wait for it: 1.3 GB for 1000.
- **The month.** The relay reads the counter of the network interface (`--month-interface`), because
  that is what is billed: with headers and everything else on the computer. 1 TB stays for what goes
  on after the line, mostly devices that try again, about 2.4 times a minute: 3,000 of them for ten
  days are 0.8 TB.

The total of the month is in `month.json` in the directory of `--state`. When that is lost, stop the
relay, set `bytes` to what your provider shows, and start it again.

## The sign-in service

It is a Cloudflare Worker with a D1 database, and it serves the official relay at `id.sei.dev`. An
owner signs in once for each Space. The Space then gets a certificate that the relay checks by
itself, so the relay goes on when this service does not.

It keeps four facts about an account: a random number, a digest of who signed in, when the account
began, and when it was blocked. It keeps no log of requests. See [the privacy
policy](docs/privacy-policy.md).

### Set it up

1. Register an application at each provider. Ask for no scope beyond what is here, and give exactly
   this address:

   | Where | Address to return to | Goes to `[vars]` | Secret |
   |---|---|---|---|
   | Google: OAuth client, web application, scope `openid` | `https://id.sei.dev/callback/google` | `GOOGLE_CLIENT_ID` | `GOOGLE_CLIENT_SECRET` |
   | GitHub: OAuth app, no scope | `https://id.sei.dev/callback/github` | `GITHUB_CLIENT_ID` | `GITHUB_CLIENT_SECRET` |
   | Apple: Services ID, and a key for Sign in with Apple | `https://id.sei.dev/callback/apple` | `APPLE_CLIENT_ID` (the Services ID), `APPLE_TEAM_ID`, `APPLE_KEY_ID` | `APPLE_PRIVATE_KEY` (the text of the `.p8` file) |
   | A mail service | none | `MAIL_URL`, `MAIL_FROM` | `MAIL_TOKEN` |

   The mail service gets `POST MAIL_URL` with `Authorization: Bearer <MAIL_TOKEN>` and the JSON
   `{"from", "to", "subject", "text"}`. Turn off its archive of messages and its tracking.

2. Make three keys, and keep them where you keep passwords.

   | Secret | Value | If you lose it | If somebody else has it |
   |---|---|---|---|
   | `CERTIFICATE_KEY` | `1:` and `openssl rand -hex 32` | Make another with number 2, and give relays both public keys | They can make certificates. Take this key from the relays: then everybody must sign in again |
   | `DIGEST_KEY` | `1:` and `openssl rand -hex 32` | Nobody finds their account again, and who is blocked can come back. **There is no way to repair that** | With a copy of the database they can test whether a certain address has an account |
   | `SESSION_KEY` | `openssl rand -hex 32` | Make another. Who is signing in at that moment starts again | The same |

3. In `crates/sei-sign-in`:

   ```sh
   npm ci --ignore-scripts
   npx wrangler d1 create sei-sign-in     # put its number into wrangler.toml
   npx wrangler d1 migrations apply sei-sign-in --remote
   npx wrangler deploy --secrets-file <FILE>   # NAME=VALUE for each secret; delete it afterwards
   ```

4. Give the relay the public key, with the same number in front, and the list:
   `--account-key 1:<PUBLIC> --block-list https://id.sei.dev/v1/blocked`. This prints `<PUBLIC>`:

   ```sh
   (printf 302e020100300506032b657004220420; printf %s "$SEED") | xxd -r -p |
     openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 32
   ```

### The relay at Oracle Cloud

[`deploy/deploy.sh`](deploy/deploy.sh) makes the computer, its network, the certificate and the
service. Run it again when the computer is gone: its address stays. It asks for a file of settings,
which [`oracle.sh`](deploy/oracle.sh) and [`setup.sh`](deploy/setup.sh) name. On another Ubuntu
computer, `setup.sh` alone does.

### The relay as a Cloudflare Worker

`crates/sei-relay-worker` is the same relay without a computer. Each Space has an object of its own
there, which sleeps while nobody sends anything. It takes the same grants and refuses with the same
words. A Space needs an account there. It does not tell devices their public address, and it has no
totals: the platform counts requests and errors.

In `crates/sei-relay-worker/wrangler.toml`, set `RELAY_URL` to the address that devices dial and
`ACCOUNT_KEYS` to the public keys of the sign-in service. Then add the route for that address:

```sh
npm ci --ignore-scripts --prefix crates/sei-sign-in      # it has the tool for both Workers
cd crates/sei-relay-worker
../sei-sign-in/node_modules/.bin/wrangler deploy --route 'relay.example/*'
```

- `SPACE_EGRESS` is what one Space may send, in bytes a second. It counts like `--account-egress`, but
  what is beyond it is lost and does not wait. After the object slept, it starts with a full second.
- A receiver that does not read loses packets when 2 MiB wait for it, or 16 MiB for its whole Space.
- Two things are stored for a Space: the time of the next alarm, which ends whatever has lasted too
  long, and while the Space is away, until when, why and which account it had last. So a block of another
  account does not reach its devices. That is deleted after ten minutes. When the Space is blocked it
  takes an hour, in which its devices hear that, and when nothing is left for the day, until midnight
  (UTC). Once the Space is back, it is deleted at once.
- One more object, the ledger, stores what each account took on a day, for a week, and who is blocked.
  While a Space is here or its devices wait for it, it also has the number of its object and each account
  that it uses. An account that the Space used before, until it came back with another one while its
  devices waited, stays until the second midnight (UTC) after it was last used. So does one of a Space
  of which the ledger did not hear that it left. The ledger looks once a minute for as long as it has
  such an entry, so that needs no new connection. What an account took can stay longer than a week: until
  somebody uses the relay again.
- `RELAY_MESSAGES` and `ACCOUNT_MESSAGES` are what all accounts and one account may take on a day (UTC).
  Spaces take 250 at first and then 2000 each time, so the ledger shows more than was used. Whoever has
  nothing left is told `share-used-up` with the next day, or `relay-used-up` when all have. A login, an alarm and a question to the
  ledger cost requests of their own, which these numbers do not have in them.
- `BLOCK_LIST` is where the sign-in service has its block list. The ledger asks once a minute while
  somebody is here, and before the first Space gets in. When it gets no answer, who is blocked stays so.
- Anybody can make up a Space and sign grants for it. That wakes an object, which refuses. So limit
  the requests from one address before they reach the Worker, with a rate limiting rule of the zone.

`OPERATOR_KEY` is a secret of at least 32 characters. Whoever has it can ask what each account took, and
send everybody off, for example after the address leads to another relay:

```sh
curl -X POST -H "Authorization: Bearer $OPERATOR_KEY" https://relay.example/operator/accounts
curl -X POST -H "Authorization: Bearer $OPERATOR_KEY" https://relay.example/operator/end
```

To change to a relay on a computer behind the same address, keep a route for `/operator/*` on this
Worker, delete that for `/*`, and then send everybody off twice, ten seconds apart. A route takes some
seconds to be gone everywhere, and who comes back before that comes back here. A Space and its devices
only meet at the same relay. To change back, add the route and stop the other relay.

This measures any relay. `ACCOUNT_KEY` is a private key that the relay knows, so make one for the test
and never use that of the sign-in service. The tool prints the public key:

```sh
ACCOUNT_KEY=1:$(openssl rand -hex 32) cargo run --release -p sei-relay --example load -- \
  https://relay.example --senders 4 --seconds 30 --size 1200 --rate 524288
```

### Run it

- **Find an account that harms the others.** On the computer of the relay,
  `curl http://127.0.0.1:9090/accounts` lists who is here and how much was sent for each. Do not keep
  that list.

- **Block an account.** The relay ends its connections in about a minute. It cannot be taken back.

  ```sh
  npx wrangler d1 execute sei-sign-in --remote --command \
    "UPDATE accounts SET blocked_at = unixepoch() WHERE account = '<32 DIGITS>'"
  ```

- **After you restore the database** to an earlier time, block again who was blocked since, and move
  the numbers of the block list on. Relays skip a number that they have seen already:
  `UPDATE sqlite_sequence SET seq = seq + 100000 WHERE name = 'blocked'`.
- **Do not keep the output of `wrangler tail`.** It has addresses and codes. The service itself logs
  only that something failed.

## Build and test

You need Rust 1.91 or newer. The tests run both real Workers on your computer, and the sign-in service
with made-up providers. They need Node.js 22.19 or newer too, and no account anywhere.

```sh
rustup target add wasm32-unknown-unknown
npm ci --ignore-scripts --prefix crates/sei-sign-in
cargo test --workspace
```

## License

Sei's own code is under the [MIT License](LICENSE). A file that was copied from another project says
so in its header, with its license: that one or the [Apache License 2.0](LICENSE-APACHE). See
[NOTICE](NOTICE).
