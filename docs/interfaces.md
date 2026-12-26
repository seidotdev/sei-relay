# What others rely on

## Block list

The relay asks `--block-list` for new entries when it starts and then every minute.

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
| `blocked` | The account of this Space is blocked. Its devices get `space-offline` |
| `not-allowed` | This relay serves only certain Spaces, and this is not one |
| `month-used-up: open again on 2027-01-01` | The relay is closed until that day (UTC) |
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
| `sei_relay_block_list_age_seconds` | Since the last good answer |
| `sei_relay_refused_total{reason="…"}` | By reason |
