//! What both relays do, the program and the Worker. Each of them has to run every test here: one
//! that is not called is dead code, and that is an error. How a relay starts, and what only one of
//! them can do, is in its own file.
//!
//! The tests of the Worker share one, so each function has keys of its own.

use crate::common::*;
use futures_util::SinkExt;
use iroh::{RelayUrl, endpoint::Connection};
use sei_relay_grant::{PROVISIONAL_SECONDS, device_grant, provisional_grant, space_certificate};
use std::time::{Duration, Instant};
use tokio::time::{sleep, timeout};

/// What a Space shows: the certificate of account 7 where accounts are wanted.
pub fn certified(space: u8) -> Option<String> {
    Some(certificate(7, space))
}

/// Real endpoints, with nothing but the relay between them.
pub async fn a_device_reaches_its_space(url: &RelayUrl, shows: impl Fn(u8) -> Option<String>) {
    let _space = space(1, over(url, shows(1))).await;
    for grant in [device_of(1, 2), provisional_grant(&signing(1), now())] {
        let device = endpoint(key(2), over(url, Some(grant))).await;
        let connection = dial(&device, 1, url).await.unwrap();
        assert!(echo(&connection).await);
        device.close().await;
    }
}

async fn refused(url: &RelayUrl, what: &str, grant: Option<String>, reason: &str) {
    let error = raw(url, key(3), grant.as_deref()).await.expect_err(what);
    assert!(error.contains(&format!("({reason})")), "{what}: {error}");
}

/// Only what the owner of a Space can sign lets anybody in.
pub async fn a_bad_grant_lets_nobody_in(url: &RelayUrl) {
    let stranger = space_certificate(&signing(9), 1, &[7; 16], id(3).as_bytes());
    let ended = provisional_grant(&signing(1), now() - PROVISIONAL_SECONDS);
    let forged = certificate(7, 3).replace(&certificate(7, 3)[8..12], "AAAA");
    assert_ne!(forged, certificate(7, 3));
    for (what, grant, reason) in [
        ("any other program", None, "sign-in-needed"),
        (
            "a certificate that nobody issued",
            Some(stranger),
            "bad-grant",
        ),
        ("a certificate that was changed", Some(forged), "bad-grant"),
        ("a link that has ended", Some(ended), "expired"),
        ("nonsense", Some("nonsense".into()), "bad-grant"),
    ] {
        refused(url, what, grant, reason).await;
    }
    // An endpoint of iroh learns the reason too.
    let endpoint = endpoint(key(3), over(url, None)).await;
    assert_eq!(denied(&endpoint).await, "sign-in-needed");
}

/// A good grant lets in only the one that it names.
pub async fn the_grant_of_another_lets_nobody_in(url: &RelayUrl) {
    let _space = raw(url, key(1), Some(&certificate(7, 1))).await.unwrap();
    let _device = raw(url, key(2), Some(&device_of(1, 2))).await.unwrap();
    // Whoever has a key can say of any other one, and of itself, that it is a device.
    let for_itself = device_grant(&signing(3), id(3).as_bytes());
    for (what, grant, reason) in [
        (
            "the certificate of another Space",
            certificate(7, 1),
            "bad-grant",
        ),
        ("the grant of another device", device_of(1, 2), "bad-grant"),
        ("a Space that is not here", for_itself, "space-offline"),
    ] {
        refused(url, what, Some(grant), reason).await;
    }
    // Nor does a bad one when there is a Space to reach.
    a_bad_grant_lets_nobody_in(url).await;
}

/// Knowing the endpoint of a Space, or a copy of its certificate, is not enough to take its place.
pub async fn nobody_takes_the_place_of_a_space(
    url: &RelayUrl,
    shows: impl Fn(u8) -> Option<String>,
) {
    let grant = shows(21);
    let mut space = raw(url, key(21), grant.as_deref()).await.unwrap();
    let mut device = raw(url, key(22), Some(&device_of(21, 22))).await.unwrap();

    let mut thief = knock_with(url, grant.as_deref()).await.unwrap();
    let challenge = frame(&mut thief).await.unwrap();
    assert_eq!((challenge[0], challenge.len()), (0, 17));
    // The answer: whose key it is, and a signature, which is of another key.
    let answer = login(url, &challenge, id(21), &key(9));
    thief.send(answer).await.unwrap();
    let why = frame(&mut thief).await.unwrap();
    assert_eq!(why, b"\x03\x11signature invalid");
    assert!(ends(&mut thief, secs(2)).await);
    // A login that is for another relay does not count here.
    let elsewhere = url
        .as_str()
        .replace("127.0.0.1", "localhost")
        .parse()
        .unwrap();
    let error = raw(&elsewhere, key(21), grant.as_deref()).await;
    let error = error.unwrap_err();
    assert!(error.contains("(signature invalid)"), "{error}");

    send(&mut device, id(21), b"still you?").await;
    let still = Some((id(22), b"still you?".to_vec()));
    assert_eq!(receive(&mut space).await, still);
}

/// Neither another Space nor another device, however the frame is written.
pub async fn a_device_reaches_nobody_else(url: &RelayUrl) {
    let mut a = raw(url, key(31), Some(&certificate(1, 31))).await.unwrap();
    let mut b = raw(url, key(32), Some(&certificate(2, 32))).await.unwrap();
    let mut sibling = raw(url, key(34), Some(&device_of(31, 34))).await.unwrap();
    let mut device = frames(url, key(33), &device_of(31, 33)).await;
    send(&mut a, id(33), b"yours").await;
    let yours = [&[6], &id(31).as_bytes()[..], &[0], b"yours"].concat();
    assert_eq!(frame(&mut device).await, Some(yours));

    device
        .send(packet(&[4], 32, b"another Space"))
        .await
        .unwrap();
    send(&mut a, id(32), b"another Space").await;
    assert_eq!(receive(&mut b).await, None);
    // The number of a frame's type may be written longer than it has to be. That is no way around.
    for kind in [&[4][..], &[5], &[0x40, 4], &[0x80, 0, 0, 4]] {
        let another = packet(kind, 34, b"another device");
        device.send(another).await.unwrap();
        assert_eq!(receive(&mut sibling).await, None, "{kind:?}");
    }
    device.send(packet(&[4], 31, b"mine")).await.unwrap();
    assert_eq!(receive(&mut a).await, Some((id(33), b"mine".to_vec())));
    ping(&mut device, 1).await;
    assert_eq!(frame(&mut device).await.unwrap(), b"\x0a12345678");
}

/// Two strangers with accounts of their own: addresses do not get across either.
pub async fn only_its_own_space_tells_a_device_where_it_is(url: &RelayUrl) {
    let here = |grant| Net {
        relay_only: false,
        ..over(url, Some(grant))
    };
    let _a = space(35, here(certificate(1, 35))).await;
    let _b = space(36, here(certificate(2, 36))).await;
    let device = endpoint(key(37), here(device_of(35, 37))).await;
    let learned = async |space| {
        let known = device.remote_info(id(space)).await;
        known.is_some_and(|known| known.addrs().any(|addr| addr.addr().is_ip()))
    };
    let mine = dial(&device, 35, url).await.unwrap();
    assert!(echo(&mine).await);
    let start = Instant::now();
    while !learned(35).await {
        assert!(
            start.elapsed() < secs(10),
            "its own Space tells it where it is"
        );
        sleep(Duration::from_millis(50)).await;
    }
    assert!(dial(&device, 36, url).await.is_none());
    assert!(!learned(36).await);
}

/// A leaked link is of use for five minutes, also to whoever is already in. Whoever has a key can
/// sign one with any end, and that must not harm those who come after it.
pub async fn a_provisional_grant_ends_with_its_connection(
    url: &RelayUrl,
    shows: impl Fn(u8) -> Option<String>,
) {
    let mut space = raw(url, key(41), shows(41).as_deref()).await.unwrap();
    let mut paired = raw(url, key(42), Some(&device_of(41, 42))).await.unwrap();
    // It counts as one of five minutes: the clock of an honest computer may be fast.
    let forever = provisional_grant(&signing(41), u64::MAX);
    let mut honest = raw(url, key(43), Some(&forever)).await.unwrap();
    let another = raw(url, key(45), shows(45).as_deref()).await;
    let _another = another.expect("another login");
    raw(url, key(46), Some(&device_of(45, 46))).await.unwrap();
    // It has three seconds left.
    let grant = provisional_grant(&signing(41), now() + 3 - PROVISIONAL_SECONDS);
    let mut guest = raw(url, key(44), Some(&grant)).await.unwrap();
    let start = Instant::now();
    ended(&mut guest).await;
    let after = start.elapsed();
    assert!(after > secs(1) && after < secs(5), "{after:?}");
    for device in [&mut paired, &mut honest] {
        send(device, id(41), b"I stay").await;
        assert!(receive(&mut space).await.is_some());
    }
    assert!(raw(url, key(44), Some(&grant)).await.is_err());
}

/// Two computers with the key of one Space do not push each other out in turns.
pub async fn the_newest_connection_of_a_key_gets_what_is_for_it(url: &RelayUrl) {
    let mut old = frames(url, key(51), &certificate(7, 51)).await;
    let mut device = frames(url, key(52), &device_of(51, 52)).await;
    let mut new = frames(url, key(51), &certificate(7, 51)).await;
    assert_eq!(frame(&mut old).await.unwrap(), [13, 1], "it hears of that");
    let to_new = packet(&[4], 51, b"to the new one");
    device.send(to_new).await.unwrap();
    assert!(frame(&mut new).await.unwrap().ends_with(b"to the new one"));
    assert_eq!(frame(&mut old).await, None);
    new.close(None).await.unwrap();
    assert_eq!(frame(&mut old).await.unwrap(), [13, 0]);
    let to_old = packet(&[4], 51, b"to the old one");
    device.send(to_old).await.unwrap();
    assert!(frame(&mut old).await.unwrap().ends_with(b"to the old one"));
}

/// 64 KiB with everything in the frame, as every client of this protocol expects.
pub async fn a_frame_has_a_greatest_size(url: &RelayUrl) {
    let mut space = frames(url, key(71), &certificate(7, 71)).await;
    let mut device = frames(url, key(72), &device_of(71, 72)).await;
    let most = 65_536 - 34;
    device.send(packet(&[4], 71, &vec![7; most])).await.unwrap();
    assert_eq!(frame(&mut space).await.unwrap().len(), 65_536);
    let more = packet(&[4], 71, &vec![7; most + 1]);
    device.send(more).await.unwrap();
    assert!(ends(&mut device, secs(2)).await);
    // Its Space stays. It may hear that the device is gone, but not what that one sent.
    ping(&mut space, 1).await;
    let mut next = frame(&mut space).await;
    if next == Some([&[8], &id(72).as_bytes()[..]].concat()) {
        next = frame(&mut space).await;
    }
    assert_eq!(next.unwrap(), b"\x0a12345678");
}

/// What an endpoint and a browser ask before they connect.
pub async fn it_answers_probes(url: &RelayUrl) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = url.as_str()[7..].trim_end_matches('/');
    let ping = http(addr, &get("/ping")).await.to_lowercase();
    assert!(ping.starts_with("http/1.1 200"), "{ping}");
    assert!(ping.contains("access-control-allow-origin: *"), "{ping}");
    assert!(http(addr, &get("/healthz")).await.ends_with("ok"));
    for (path, status) in [("/relay", "400"), ("/", "404"), ("/_headers", "404")] {
        let answer = http(addr, &get(path)).await;
        assert_eq!(&answer[9..12], status, "{path}: {answer}");
    }
    // With an older version of the protocol one relay can pass a login on to another.
    let old = "GET /relay HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
               Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
               Sec-WebSocket-Protocol: iroh-relay-v2, iroh-relay-v1\r\n\r\n";
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    socket.write_all(old.as_bytes()).await.unwrap();
    let mut answer = [0; 12];
    socket.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 400");
}

/// A new version of the relay costs a pause, not the session.
pub async fn a_session_outlives_a_restart<R>(
    url: &RelayUrl,
    shows: impl Fn(u8) -> Option<String>,
    restart: impl AsyncFnOnce() -> R,
) {
    let _space = space(1, over(url, shows(1))).await;
    let device = endpoint(key(2), over(url, Some(device_of(1, 2)))).await;
    let session = dial(&device, 1, url).await.unwrap();
    assert!(echo(&session).await);
    let _relay = restart().await;
    let start = Instant::now();
    while !echo(&session).await {
        assert!(start.elapsed() < secs(25) && session.close_reason().is_none());
    }
}

/// The list as the sign-in service gives it, with one account on it.
pub fn blocks(number: u64, account: u8) -> Option<String> {
    let account = data_encoding::HEXLOWER.encode(&[account; 16]);
    Some(format!(
        r#"{{"blocked":[{{"number":{number},"account":"{account}"}}]}}"#
    ))
}

async fn is_blocked(url: &RelayUrl, space: u8, account: u8) {
    let error = raw(url, key(space), Some(&certificate(account, space))).await;
    let error = error.expect_err("it is blocked");
    assert!(error.contains("(blocked)"), "{error}");
}

/// The relay started when the answer was `blocks(7, 9)`. It takes up to `within` until it hears of
/// more, and it has asked again after `round`.
pub async fn a_blocked_account_loses_the_relay(
    url: &RelayUrl,
    answers: &Answers,
    within: Duration,
    round: Duration,
) {
    // It asks before it lets the first one in.
    let hears = async |space, device| {
        let error = raw(url, key(device), Some(&device_of(space, device))).await;
        error.err().unwrap()
    };
    assert!(hears(9, 5).await.contains("(space-offline)"));
    is_blocked(url, 9, 9).await;
    assert!(hears(9, 5).await.contains("(blocked)"));
    let mut space = frames(url, key(1), &certificate(1, 1)).await;
    let mut device = frames(url, key(2), &device_of(1, 2)).await;
    let mut other = frames(url, key(3), &certificate(2, 3)).await;
    let mut other_device = frames(url, key(4), &device_of(3, 4)).await;
    // What waits for the device must not hold back the end.
    for _ in 0..2 {
        space.send(packet(&[4], 2, &[0; 60_000])).await.unwrap();
    }
    answers.lock().unwrap().0 = blocks(41, 1);
    let start = Instant::now();
    assert!(ends(&mut space, within).await && ends(&mut device, secs(2)).await);
    assert!(start.elapsed() < within, "{:?}", start.elapsed());
    is_blocked(url, 1, 1).await;
    assert!(
        hears(1, 2).await.contains("(blocked)"),
        "it is not just away"
    );
    assert!(hears(8, 2).await.contains("(space-offline)"));
    // Its owner signs in with another account.
    let again = raw(url, key(1), Some(&certificate(5, 1))).await.unwrap();
    // What an old copy of it hears is not about this one.
    is_blocked(url, 1, 1).await;
    raw(url, key(2), Some(&device_of(1, 2))).await.unwrap();
    drop(again);

    // An answer that makes no sense changes nothing.
    answers.lock().unwrap().0 = blocks(41, 2);
    assert!(!ends(&mut other, round).await);
    let (left, asked) = answers.lock().unwrap().clone();
    assert_eq!(left, None, "it has asked since");
    assert!(
        asked.starts_with(&["after=0".into(), "after=7".into()]),
        "{asked:?}"
    );
    assert_eq!(asked.last().unwrap(), "after=41", "only for what is new");
    is_blocked(url, 9, 9).await;
    other_device.send(packet(&[4], 3, b"not us")).await.unwrap();
    assert!(frame(&mut other).await.unwrap().ends_with(b"not us"));
}

/// The relay has read the list, with account 9 on it. After `restart` the sign-in service is away.
pub async fn the_last_whole_list_counts<R>(
    url: &RelayUrl,
    restart: impl AsyncFnOnce() -> (R, RelayUrl),
) {
    is_blocked(url, 9, 9).await;
    let (_relay, url) = restart().await;
    is_blocked(&url, 9, 9).await;
    raw(&url, key(1), Some(&certificate(1, 1))).await.unwrap();
}

/// Whoever has a way of their own by the time that the relay closes does not need it any more.
/// `use_up` returns when the relay has closed, for the reason `why`. It gets a session that has
/// nothing but the relay.
pub async fn a_direct_session_outlives_the_relay_that_closes(
    url: &RelayUrl,
    why: &str,
    use_up: impl AsyncFnOnce(Connection),
) {
    let near = |grant| Net {
        relay_only: false,
        ..over(url, Some(grant))
    };
    let space = space(1, near(certificate(1, 1))).await;
    let device = endpoint(key(2), near(device_of(1, 2))).await;
    let direct = dial(&device, 1, url).await.unwrap();
    let is_direct = || direct.paths().iter().any(|p| p.is_selected() && p.is_ip());
    timeout(secs(10), async {
        while !is_direct() {
            assert!(echo(&direct).await);
        }
    })
    .await
    .expect("both are on this computer");
    let far = endpoint(key(3), over(url, Some(device_of(1, 3)))).await;
    let relayed = dial(&far, 1, url).await.unwrap();
    assert!(echo(&relayed).await && echo(&direct).await);

    use_up(relayed.clone()).await;
    let closed = format!("{why}: open again on 20");
    for endpoint in [&space, &device, &far] {
        let why = denied(endpoint).await;
        assert!(why.starts_with(&closed), "{why}");
    }
    for (key, grant) in [(key(1), certificate(1, 1)), (key(2), device_of(1, 2))] {
        let error = raw(url, key, Some(&grant)).await.unwrap_err();
        assert!(error.contains(&format!("({closed}")), "{error}");
    }
    assert!(
        !echo(&relayed).await,
        "nothing goes through the relay any more"
    );
    // Longer than a way may be silent.
    let since = Instant::now();
    while since.elapsed() < secs(20) {
        assert!(echo(&direct).await && is_direct());
        sleep(Duration::from_millis(500)).await;
    }
    assert!(direct.close_reason().is_none());
}
