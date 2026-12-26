# Sei Relay

A relay helps your devices reach your computer when they are not on the same network. It introduces
the two sides, so that they can talk directly. When that does not work, it passes the encrypted
traffic between them. It cannot read what it passes on.

This repository is for the relay behind [Sei](https://sei.dev) and for the sign-in service of the
official one.

| Crate | What it does |
|---|---|
| [`sei-relay`](crates/sei-relay/src/main.rs) | The relay. You can run one of your own. It is the same program as the official one, and it needs no Sei account |
| [`sei-relay-grant`](crates/sei-relay-grant/src/lib.rs) | Makes and checks the signed texts that a relay lets a Space and its devices in with. Its documentation has the exact format |

The sign-in service is not here yet, and nothing is released yet: build it yourself, as below.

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
- **Behind a proxy that does TLS**, listen with `--http` and name the address of the proxy with
  `--trusted-proxy`. The proxy must pass WebSockets on and add the address of the client to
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
| `--ip-egress` | 2 MiB/s | none | Sent to one source address. An IPv6 /64 counts as one |
| `--month-egress` | 9 TB | none | Sent by the computer in a calendar month (UTC). Then the relay closes until the next one |
| `--ip-connections` | 1000 | 1000 | Open connections from one source address |
| `--ip-logins` | 10/s | 10/s | New connections from one source address, after 300 at once |
| `--login-seconds` | 10 | 10 | Time to log in |

The numbers are for a small computer (12 GB of memory) that may send 10 TB a month. That is only
about 30 Mbit/s on average, so traffic runs out long before anything else: on two processors the
relay passed on between 0.8 and 7 Gbit/s with TLS.

- **One account.** 524,288 bytes/s × 2,678,400 s (31 days) = 1.40 TB, 16% of the month. So one account
  cannot use it up, but seven that never stop can. That is what the line for the month is for. An
  hour of steady work took about 38 MB, so four hours a day are 4.7 GB a month, 300 times less than
  the limit. While an account is at its limit, its own small requests take about 0.25 s, and
  those of others take 3 ms.
- **One address.** Four times that, because a home or an office shares one: 2,097,152 × 2,678,400 =
  5.6 TB, 62% of the month. Many accounts at one address cannot use it up either.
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

## Build and test

You need Rust 1.91 or newer.

```sh
cargo test --workspace
```

## License

Sei's own code is under the [MIT License](LICENSE). A file that was copied from another project says
so in its header and stays under the [Apache License 2.0](LICENSE-APACHE). See [NOTICE](NOTICE).
