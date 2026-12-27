# Privacy policy for the official Sei relay

In force from 27 December 2026.

This is about the two services that we run for Sei: the relay at `relay.sei.dev` and the sign-in at
`id.sei.dev`. You need neither at home, over a private network such as Tailscale, or with a relay of
your own. Then nothing here applies to you.

Responsible: Frank Dai, California, United States, <support@sei.dev>.

## In short

- We cannot read what goes through the relay. It is encrypted from your device to your computer.
- We do not keep your name or your mail address.
- We do see that you use the relay, from where and how much. We cannot promise that you are
  anonymous.
- We sell nothing, show no advertisements and use no analytics.

## When you sign in

You sign in with Google, GitHub or Apple, or with a code that we send to you by mail.

**What we get.** From Google and Apple, a number that stands for you there. From GitHub, your
number and with it your public profile. We use only the number. If you choose mail, we get your
address, and pass it to our mail service to send the code.

**What we keep about an account.** Four facts, for as long as the account exists:

1. a random number for the account;
2. a digest of your number at the provider, or of your mail address. It is made with a secret key.
   Nobody can read your address from it, but we can recognize you when you come back;
3. when the account was made;
4. if we blocked it, when.

We have no list of your Spaces and none of your devices.

**What we keep for a short time.** While you sign in, for about 15 minutes: which Space waits for
your confirmation, with your account once you have confirmed. For up to about an hour: how often
somebody tried, under a digest of the source address, the mail address or the account. A cookie keeps
you signed in for 15 minutes. If you choose mail, another one keeps your address in your browser for
ten minutes, until you have entered the code. Cookies are only for signing in. None follows you.

**Backups.** Our database can be set back to any moment of the last seven
days. For so long, what we deleted still exists in that history. We use it only after a
failure.

**Logs.** The sign-in service writes no log of requests, addresses or codes.

## When you use the relay

While you are connected, the relay has in its memory: your source addresses, the identifiers of your
Space and devices, which of them talk to each other, when and how much, and the number of your
account. It needs that to pass traffic on and to share the relay fairly. It writes none of it to
disk. What stays are totals that name nobody.

Taken together, this could show us which devices belong to an account and where they are used from.
If that is a problem for you, run a relay of your own. It is the same program.

If you use Sei in the browser at `app.sei.dev`, you also trust the code that this website sends you.

## Deleting your account

Sign in at `https://id.sei.dev` and choose "Delete your account". We then delete the digest and the
dates at once. The random number of the account goes on a public list, so that relays refuse its
certificates. It stays there for good, and nothing connects it with you any more.

**If we blocked your account, you cannot delete it, and we keep the digest.** Otherwise a blocked
person could delete the account and simply come back. "Fair use" below says when we block
one. If you think that we were wrong, write to us.

## Who else is involved

- **Cloudflare** runs the sign-in service and its database, and handles your requests to it.
- **Resend** sends the codes. It gets your address and the message, and keeps them for 30 days.
- **Oracle** runs the computer of the relay, in San Jose, California.
- **Google, GitHub or Apple**, if you choose them, learn that you sign in to Sei. Their own policies
  apply.

All of them are companies in the United States, and the relay is there too. Cloudflare answers from
a place near you, which can be in another country.

## Fair use

The relay is free, and everybody who signed in shares it. So it has limits for speed and for the
traffic of a month, and we do not promise that it always runs. We block an account that attacks the
relay or other people, gets around the limits, or uses so much that others cannot use the relay.
Blocking ends its use of our relay and nothing else: your own network, Tailscale and a relay of your
own go on.

## Your rights

We use what is described here to give you the service that you ask for, and to protect it and others
from abuse. We use it for nothing else.

You can ask us what we have about you, and ask us to correct or delete it. You can object, and you
can complain to the data protection authority where you live. Write to <support@sei.dev>. Because we
keep no name and no address, we can find your account only while you are signed in, or if you tell us
the address or the number that you signed in with.

## Changes

We put changes on this page and say at the top when they were made.
