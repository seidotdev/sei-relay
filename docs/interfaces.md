# What others rely on

## Signing in

This is how a Space gets the certificate that the official relay wants. The sign-in service is at
`https://id.sei.dev`. A Space asks for a code and shows it to its owner. The owner enters the code on
that website in any browser, and the Space collects its certificate. It needs no browser of its own.

Both requests are `POST` with a JSON body of at most 4096 bytes. All keys, numbers and signatures
are lower-case hexadecimal digits.

| Field | |
|---|---|
| `space` | The endpoint of the Space, 32 bytes |
| `login` | 16 random bytes. New ones for every new request for a code. The same ones to collect |
| `time` | Seconds since 1970, as a number. Only to ask for a code |
| `signature` | Ed25519 by the key of the Space, 64 bytes, over the bytes below |

What is signed is the purpose in ASCII, one zero byte, and then the rest with nothing in between:

```text
to ask for a code   sei-relay-login-request-v1  00  login (16 bytes)  time (8 bytes, big-endian)  service
to collect          sei-relay-login-collect-v1  00  login (16 bytes)  service
```

`service` is `https://id.sei.dev` in ASCII: the address of the service that is asked, without a slash
at the end. So nobody can use at one service what a Space signed for another.

### 1. Ask for a code

```text
POST https://id.sei.dev/v1/login
{"space": "29ac…", "login": "6061…", "time": 1800000000, "signature": "4af4…"}

200 OK
{"code": "BCDF-GHJK", "expires_in": 600, "interval": 5}
```

Show the owner three things, and tell them to go on only on a page that shows the same ones:

- the address `https://id.sei.dev`. Never put the code into an address: whoever sent the owner
  such a link could make them confirm the Space of somebody else;
- the code, as it is here;
- the fingerprint: `space` in groups of four digits, separated by spaces.

### 2. Collect the certificate

Ask every `interval` seconds, until there is an answer or `expires_in` seconds are over:

```text
POST https://id.sei.dev/v1/certificate
{"space": "29ac…", "login": "6061…", "signature": "f011…"}

202 Accepted                nobody has confirmed the code yet: ask again
{"waiting": true}

200 OK                      done
{"certificate": "AQeg…"}
```

`certificate` is the text that the Space shows to the relay. It never ends, so keep it. When this
answer gets lost, ask again: until the code expires, the answer stays the same. To leave the official
relay, delete the certificate. That needs no request.

### When it does not work

The body is then `{"error": "…"}`. Look at the word. When a request gets no answer, or the status is
500 or more, `/v1/certificate` can be asked again after `interval`. For a new code, start again with
a new `login`.

| Status | `error` | What to do |
|---|---|---|
| 401 | `wrong-clock` | The clock of the computer is wrong by five minutes or more. Say so |
| 429 | `too-many` | More than 20 codes in ten minutes from one address. Say that it takes ten minutes |
| 403 | `blocked` | The account is blocked. Stop, and say so |
| 404 | `unknown` | The code has expired, or the account was deleted meanwhile. Start again |
| 409 | `used` | This `login` was used before. Start again with a new one |
| 400, 401, 413 | `bad-request`, `bad-signature` | An error in the program that asks |
| 500 | `failed` | An error in the service |

New words may be added. A program that does not know one should stop and show it.

An example for a test, with the key `202122…3f` of a Space (32 bytes that count up), the login
`606162…6f` and the time 1800000000:

```text
space            29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7
to ask           4af4094b852a18e13e8e7aa1d1823967e6ec3302fce46eae0249df4449add958
                 aa613f9027f842f3a7503ccf3b745084a325503cc0069b497ba7c91f54fca802
to collect       f011055789cd6e19e8dad24dbfa26d8e48b61bf2031d47f2b85bae5c498c89cc
                 f013f240dbc47b485e12da0f06322d1841e36e1be85e980edb922b4b4fe1750d
```

## Block list

The relay asks `--block-list` for new entries when it starts and then every minute. The sign-in
service has its list at `https://id.sei.dev/v1/blocked`. Anybody may read it: it has only random
numbers.

```text
GET <URL>?after=41

200 OK
Content-Type: application/json

{"blocked": [{"number": 42, "account": "0123456789abcdef0123456789abcdef"}]}
```

- `account` is the 16 bytes from the Space certificate, as 32 lower-case hexadecimal digits.
- `number` counts up from 1. Give out entries in that order, each greater than `after`. Never use a
  number twice, and never add an entry below a number that has been given out.
- An answer may hold only the first of the new entries. The relay asks again at once until it gets
  `{"blocked": []}`.
- The list only grows. An entry cannot be taken back.
- The URL may have a query of its own. It must be `https`, except on the same computer.

The relay keeps the list in `blocked.json` in its state directory. On any other answer it keeps the
old list, writes a line with `ALARM` to its log and lets `sei_relay_block_list_age_seconds` grow.

## Refusals

A relay that refuses a login says why. The reason starts with one of these words. Text may follow
after a colon.

| Reason | What it means |
|---|---|
| `space-offline` | The Space has not been here for ten minutes, or not since the relay started |
| `expired` | The provisional grant has ended. A new one that is refused like this comes from a computer with a wrong clock |
| `bad-grant` | The grant is damaged, forged or for another endpoint |
| `sign-in-needed` | This relay wants a Space certificate |
| `blocked` | The account of this Space is blocked. Its devices hear that too for an hour, or until a relay on a computer starts again. After that they hear `space-offline` |
| `not-allowed` | This relay serves only certain Spaces, and this is not one |
| `share-used-up: open again on 2027-01-01` | This account has used its share of this relay until that day (UTC). It says nothing about another relay |
| `relay-used-up: open again on 2027-01-01` | The relay is closed for everybody until that day (UTC). When the share is used up too, the reason is `share-used-up` |
| `signature invalid` | The login is for another address: add the one that was dialed with `--url` |

A connection beyond a limit for its source address is closed without a reason, or gets the HTTP
status 429 behind a proxy.

## Totals

`--metrics` serves these at `/metrics`. `/healthz` on the ports of the relay says `ok` while it runs.

| Name | |
|---|---|
| `sei_relay_open` | 0 while it is closed for the month |
| `sei_relay_connections`, `sei_relay_spaces` | Now |
| `sei_relay_month_sent_bytes` | What counts toward `--month-egress` |
| `sei_relay_relayed_bytes_total` | Packets passed on, without headers |
| `sei_relay_dropped_packets_total` | Packets for a receiver that was too slow |
| `sei_relay_block_list_age_seconds` | Since the last good answer, also when that was before a restart |
| `sei_relay_refused_total{reason="…"}` | By reason: the words above, and those below |

`/accounts`, beside `/metrics`, is for the operator who has to find an account that harms the others.
Each line has an account that is here now, the bytes sent for it since it came, the most first, and the
messages that it sent today (UTC). It is the one place that names accounts, so let nobody else reach that
address, and keep no copy.

These end a connection before anybody has logged in, so a client does not get them as a word:

| Reason in the totals | |
|---|---|
| `wrong-key-or-url` | The client heard `signature invalid`: the login is for another address, or by another key |
| `login-failed` | It ended or made no sense before the login was complete |
| `old-protocol` | A client that knows only older versions of the protocol. It gets the HTTP status 400 |
| `too-many-connections` | Beyond a limit for its source address |
