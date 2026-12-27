//! The program, reached over the network by real endpoints. All keys are made up.

mod common;

use common::*;
use futures_util::{SinkExt, StreamExt};
use iroh::RelayUrl;
use iroh_relay::{
    protos::relay::ClientToRelayMsg,
    quic::QuicClient,
    tls::{CaTlsConfig, default_provider},
};
use sei_relay_grant::{PROVISIONAL_SECONDS, device_grant, provisional_grant, space_certificate};
use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

fn version() -> axum::http::HeaderValue {
    iroh_relay::http::ProtocolVersion::V3
        .to_str()
        .parse()
        .unwrap()
}

/// Only what the owner of a Space can sign lets anybody in, and only the one it names.
#[tokio::test]
async fn only_its_own_grant_lets_somebody_in() {
    let state = tempfile::tempdir().unwrap();
    let (relay, url) = with_accounts(state.path(), &[]).await;
    let _space = raw(&url, key(1), Some(&certificate(7, 1))).await.unwrap();
    let _device = raw(&url, key(2), Some(&device_of(1, 2))).await.unwrap();
    let stranger = space_certificate(&signing(9), 1, &[7; 16], id(3).as_bytes());
    let for_itself = device_grant(&signing(3), id(3).as_bytes());
    let ended = provisional_grant(&signing(1), now() - PROVISIONAL_SECONDS);
    for (what, grant, reason) in [
        ("any other program", None, "sign-in-needed"),
        (
            "the certificate of another Space",
            Some(certificate(7, 1)),
            "bad-grant",
        ),
        (
            "a certificate that nobody issued",
            Some(stranger),
            "bad-grant",
        ),
        (
            "the grant of another device",
            Some(device_of(1, 2)),
            "bad-grant",
        ),
        (
            "a Space that is not here",
            Some(for_itself),
            "space-offline",
        ),
        ("a link that has ended", Some(ended), "expired"),
        ("nonsense", Some("nonsense".into()), "bad-grant"),
    ] {
        let error = raw(&url, key(3), grant.as_deref()).await.expect_err(what);
        assert!(error.contains(&format!("({reason})")), "{what}: {error}");
    }
    // An endpoint of iroh learns the reason too.
    let endpoint = endpoint(key(3), over(&url, None)).await;
    assert_eq!(denied(&endpoint).await, "sign-in-needed");
    assert_eq!(
        relay
            .total("sei_relay_refused_total{reason=\"expired\"}")
            .await,
        1
    );
}

/// Knowing the endpoint of a Space is not enough to take its place.
#[tokio::test]
async fn nobody_takes_the_place_of_a_space() {
    let (relay, url) = plain(&[]).await;
    let mut space = raw(&url, key(1), None).await.unwrap();
    let mut device = raw(&url, key(2), Some(&device_of(1, 2))).await.unwrap();

    let mut request = format!("{url}relay")
        .replace("http", "ws")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", version());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let challenge = socket.next().await.unwrap().unwrap().into_data();
    assert_eq!(challenge[0], 0, "a challenge comes first");
    // The answer to it: whose key it is, and a signature, which is of another key.
    let mut answer = vec![1];
    answer.extend(id(1).as_bytes());
    answer.push(64);
    answer.extend(key(9).sign(&challenge[1..]).to_bytes());
    socket.send(Message::binary(answer)).await.unwrap();
    let refused = socket.next().await.unwrap().unwrap().into_data();
    assert_eq!(refused[0], 3, "{refused:?}");
    assert_eq!(
        relay
            .total("sei_relay_refused_total{reason=\"wrong-key-or-url\"}")
            .await,
        1
    );

    send(&mut device, id(1), b"still you?").await;
    assert_eq!(
        receive(&mut space).await,
        Some((id(2), b"still you?".to_vec()))
    );
}

/// Two strangers with accounts of their own: neither packets nor addresses get across.
#[tokio::test]
async fn a_device_reaches_its_own_space_and_nobody_else() {
    let state = tempfile::tempdir().unwrap();
    let (_relay, url) = with_accounts(state.path(), &[]).await;
    let mut a = raw(&url, key(1), Some(&certificate(1, 1))).await.unwrap();
    let mut b = raw(&url, key(2), Some(&certificate(2, 2))).await.unwrap();
    let mut device = raw(&url, key(11), Some(&device_of(1, 11))).await.unwrap();
    let mut sibling = raw(&url, key(12), Some(&device_of(1, 12))).await.unwrap();
    send(&mut device, id(1), b"mine").await;
    assert_eq!(receive(&mut a).await, Some((id(11), b"mine".to_vec())));
    send(&mut a, id(11), b"yours").await;
    assert_eq!(receive(&mut device).await, Some((id(1), b"yours".to_vec())));
    send(&mut device, id(2), b"another Space").await;
    send(&mut a, id(2), b"another Space").await;
    assert_eq!(receive(&mut b).await, None);
    send(&mut device, id(12), b"another device").await;
    assert_eq!(receive(&mut sibling).await, None);
    drop((a, b, device, sibling));

    // The number of a frame's type may be written longer than it has to be. That is no way around.
    let mut a = raw(&url, key(1), Some(&certificate(1, 1))).await.unwrap();
    let mut sibling = raw(&url, key(12), Some(&device_of(1, 12))).await.unwrap();
    let mut socket = frames(&url, key(11), &device_of(1, 11)).await;
    for kind in [&[4][..], &[0x40, 4], &[0x80, 0, 0, 4]] {
        let frame = [kind, id(12).as_bytes(), &[0], b"another device"].concat();
        socket.send(Message::binary(frame)).await.unwrap();
        assert_eq!(receive(&mut sibling).await, None, "{kind:?}");
    }
    let frame = [&[4], &id(1).as_bytes()[..], &[0], b"mine"].concat();
    socket.send(Message::binary(frame)).await.unwrap();
    assert_eq!(receive(&mut a).await, Some((id(11), b"mine".to_vec())));
    drop((a, sibling, socket));

    let here = |grant| Net {
        relay_only: false,
        ..over(&url, Some(grant))
    };
    let _a = space(1, here(certificate(1, 1))).await;
    let _b = space(2, here(certificate(2, 2))).await;
    let device = endpoint(key(11), here(device_of(1, 11))).await;
    let learned = async |space| {
        let known = device.remote_info(id(space)).await;
        known.is_some_and(|known| known.addrs().any(|addr| addr.addr().is_ip()))
    };
    let mine = dial(&device, 1, &url).await.unwrap();
    assert!(echo(&mine).await);
    let start = Instant::now();
    while !learned(1).await {
        assert!(
            start.elapsed() < secs(10),
            "its own Space tells it where it is"
        );
        sleep(Duration::from_millis(50)).await;
    }
    assert!(dial(&device, 2, &url).await.is_none());
    assert!(!learned(2).await);
}

/// A leaked link is of use for five minutes, also to whoever is already in.
#[tokio::test]
async fn a_provisional_grant_ends_with_its_connection() {
    let (_relay, url) = plain(&[]).await;
    let mut space = raw(&url, key(1), None).await.unwrap();
    let mut paired = raw(&url, key(3), Some(&device_of(1, 3))).await.unwrap();
    // It has three seconds left.
    let grant = provisional_grant(&signing(1), now() + 3 - PROVISIONAL_SECONDS);
    let mut guest = raw(&url, key(2), Some(&grant)).await.unwrap();
    let start = Instant::now();
    ended(&mut guest).await;
    let after = start.elapsed();
    assert!(after > secs(1) && after < secs(5), "{after:?}");
    send(&mut paired, id(1), b"I stay").await;
    assert!(receive(&mut space).await.is_some());
    assert!(raw(&url, key(2), Some(&grant)).await.is_err());
}

/// Whoever has a key can sign a link with any end. That must not harm those who come after it.
#[tokio::test]
async fn a_link_that_never_ends_stops_nobody_else() {
    let (_relay, url) = plain(&[]).await;
    let _theirs = raw(&url, key(1), None).await.unwrap();
    let forever = provisional_grant(&signing(1), u64::MAX);
    // It counts as one of five minutes: the clock of an honest computer may be fast.
    let guest = raw(&url, key(2), Some(&forever)).await;
    let _space = raw(&url, key(3), None).await.expect("another login");
    raw(&url, key(4), Some(&device_of(3, 4))).await.unwrap();
    guest.unwrap();
}

/// Whatever reads the log may end before the relay does.
#[tokio::test]
async fn a_lost_log_does_not_stop_the_relay() {
    let addr = format!("127.0.0.1:{}", free_port());
    let url = format!("http://{addr}");
    let mut relay = tokio::process::Command::new(env!("CARGO_BIN_EXE_sei-relay"))
        .args(["--url", &url, "--http", &addr])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    drop(relay.stderr.take());
    // It starts with a warning, because it serves every Space.
    let start = Instant::now();
    while raw(&url.parse().unwrap(), key(1), None).await.is_err() {
        assert!(start.elapsed() < secs(5) && relay.try_wait().unwrap().is_none());
        sleep(Duration::from_millis(50)).await;
    }
}

/// A big transfer of one account is held to 512 KiB/s and does not get in the way of another one.
#[tokio::test(flavor = "multi_thread")]
async fn one_account_cannot_use_up_the_relay() {
    let state = tempfile::tempdir().unwrap();
    let (relay, url) = with_accounts(state.path(), &[]).await;
    // Two Spaces of one account share what it may use.
    let _first = space(1, over(&url, Some(certificate(1, 1)))).await;
    let _second = space(2, over(&url, Some(certificate(1, 2)))).await;
    let _calm = space(3, over(&url, Some(certificate(2, 3)))).await;
    let got = Arc::new(AtomicU64::new(0));
    let mut open = vec![];
    for (device, space) in [(11, 1), (12, 1), (13, 2), (14, 2)] {
        let endpoint = endpoint(key(device), over(&url, Some(device_of(space, device)))).await;
        let connection = dial(&endpoint, space, &url).await.unwrap();
        download(connection.clone(), got.clone());
        open.push((endpoint, connection));
    }
    let other = endpoint(key(21), over(&url, Some(device_of(3, 21)))).await;
    let other = dial(&other, 3, &url).await.unwrap();
    sleep(secs(2)).await;

    let (before, sent, start) = (
        got.load(Relaxed),
        relay.total("sei_relay_relayed_bytes_total").await,
        Instant::now(),
    );
    let (mut slowest_own, mut slowest_other) = (Duration::ZERO, Duration::ZERO);
    while start.elapsed() < secs(6) {
        let timed = async |connection| {
            let start = Instant::now();
            assert!(echo(connection).await);
            start.elapsed()
        };
        slowest_own = slowest_own.max(timed(&open[0].1).await);
        slowest_other = slowest_other.max(timed(&other).await);
        sleep(Duration::from_millis(100)).await;
    }
    let seconds = start.elapsed().as_secs_f64();
    let sent = (relay.total("sei_relay_relayed_bytes_total").await - sent) as f64 / seconds;
    let arrived = (got.load(Relaxed) - before) as f64 / seconds;
    println!(
        "sent {sent:.0} B/s, arrived {arrived:.0} B/s, own {slowest_own:?}, other {slowest_other:?}"
    );
    let limit = 524_288.0;
    assert!(sent < limit * 1.1, "{sent} B/s");
    assert!(arrived > limit * 0.7, "{arrived} B/s");
    assert!(
        slowest_own < secs(2),
        "the account itself stays usable: {slowest_own:?}"
    );
    assert!(
        slowest_other < Duration::from_millis(200),
        "{slowest_other:?}"
    );
    assert!(
        open.iter()
            .all(|(_, connection)| connection.close_reason().is_none())
    );

    // The operator sees who it was: both Spaces together, and the busy account first.
    let page = relay.page("/accounts").await;
    let accounts: Vec<(&str, u64)> = (page.lines())
        .filter_map(|line| line.split_once(' '))
        .filter(|(account, _)| account.len() == 32)
        .map(|(account, sent)| (account, sent.parse().unwrap()))
        .collect();
    let [(first, most), (second, least)] = accounts[..] else {
        panic!("{page}");
    };
    assert_eq!((first, second), (&*"01".repeat(16), &*"02".repeat(16)));
    assert!(most > 3_000_000 && least < most / 4, "{page}");
}

/// Many accounts behind one address share a limit too.
#[tokio::test(flavor = "multi_thread")]
async fn one_source_address_cannot_use_up_the_relay() {
    let (relay, url) = plain(&["--ip-egress", "524288"]).await;
    let mut open = vec![];
    for (space_key, device) in [(1, 11), (2, 12)] {
        open.push(space(space_key, over(&url, None)).await);
        let endpoint = endpoint(key(device), over(&url, Some(device_of(space_key, device)))).await;
        download(
            dial(&endpoint, space_key, &url).await.unwrap(),
            Arc::default(),
        );
        open.push(endpoint);
    }
    sleep(secs(2)).await;
    let (sent, start) = (
        relay.total("sei_relay_relayed_bytes_total").await,
        Instant::now(),
    );
    sleep(secs(4)).await;
    let sent = relay.total("sei_relay_relayed_bytes_total").await - sent;
    let rate = sent as f64 / start.elapsed().as_secs_f64();
    assert!((262_144.0..576_716.0).contains(&rate), "{rate} B/s");
}

/// Every way to make the relay answer costs something: it has to count, or to end.
#[tokio::test]
async fn small_answers_count_too() {
    // One connection gets 20,000 bytes at once and 20,000 a second.
    let (relay, url) = plain(&["--ip-egress", "20000"]).await;
    let addr = url.as_str()[7..].trim_end_matches('/').to_owned();
    // Before anybody has logged in: one answer for each connection, whatever was asked.
    for path in ["/healthz", "/ping", "/relay", "/nothing"] {
        let twice = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").repeat(2);
        let answers = http(&addr, &twice).await;
        assert_eq!(answers.matches("HTTP/1.1 ").count(), 1, "{path}: {answers}");
    }

    // An answer has 9 bytes, and never less than 60 around them on the way.
    let mut space = raw(&url, key(1), None).await.unwrap();
    let mut answers = 0;
    let start = Instant::now();
    while start.elapsed() < secs(3) {
        let ask = async {
            for _ in 0..20 {
                space.send(ClientToRelayMsg::Ping([7; 8])).await.unwrap();
            }
            for _ in 0..20 {
                space.next().await.unwrap().unwrap();
                answers += 1;
            }
        };
        timeout(secs(3).saturating_sub(start.elapsed()), ask)
            .await
            .ok();
    }
    assert!((200..80_000 / 69).contains(&answers), "{answers} answers");
    drop(space);
    sleep(secs(4)).await;

    // The same for a ping of the WebSocket. A browser may send one when its network changes.
    let mut request = format!("{url}relay")
        .replace("http", "ws")
        .into_client_request()
        .unwrap();
    let headers = request.headers_mut();
    headers.insert("sec-websocket-protocol", version());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let mut answers = 0;
    while answers < 2000
        && socket
            .send(Message::Ping(vec![7; 125].into()))
            .await
            .is_ok()
    {
        while let Some(Ok(message)) = socket.next().await {
            if message.is_pong() {
                answers += 1;
                break;
            }
        }
    }
    assert!((1..200).contains(&answers), "{answers} answers");
    drop(relay);
}

/// Your own relay: no account, only your Spaces, and one device at home and one outside.
#[tokio::test]
async fn a_relay_of_your_own() {
    let port = free_port();
    let (inside, outside) = (
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
    );
    let mine = id(1).to_string();
    let args = [
        "--url",
        &inside,
        "--url",
        &outside,
        "--http",
        &inside[7..],
        "--allow-space",
        &mine,
    ];
    let _relay = Program::start(&args).await;
    let [inside, outside] = [inside, outside].map(|url| url.parse::<RelayUrl>().unwrap());
    let _space = space(1, over(&inside, None)).await;

    // The first pairing has only what the link holds, and then the device gets a grant.
    let link = provisional_grant(&signing(1), now());
    let device = endpoint(key(2), over(&outside, Some(link))).await;
    assert!(echo(&dial(&device, 1, &outside).await.unwrap()).await);
    device.close().await;
    for url in [&inside, &outside] {
        let device = endpoint(key(2), over(url, Some(device_of(1, 2)))).await;
        assert!(echo(&dial(&device, 1, url).await.unwrap()).await);
        device.close().await;
    }

    let stranger = endpoint(key(3), over(&inside, None)).await;
    assert_eq!(denied(&stranger).await, "not-allowed");
    let guest = endpoint(key(4), over(&inside, Some(device_of(3, 4)))).await;
    assert_eq!(denied(&guest).await, "not-allowed");
    // An address that the relay does not know of could be one of another relay.
    let other: RelayUrl = format!("http://127.0.0.2:{port}").parse().unwrap();
    assert!(raw(&other, key(1), None).await.is_err());
}

type Answers = Arc<Mutex<(Option<String>, Vec<String>)>>;

/// Stands in for the sign-in service: gives `.0` as an answer once, and notes what was asked.
async fn sign_in_service() -> (String, Answers) {
    let answers = Answers::default();
    let seen = answers.clone();
    let router = axum::Router::new().route(
        "/blocked",
        axum::routing::get(async move |uri: axum::http::Uri| {
            let mut answers = seen.lock().unwrap();
            answers.1.push(uri.query().unwrap_or_default().to_owned());
            answers
                .0
                .take()
                .unwrap_or_else(|| r#"{"blocked":[]}"#.into())
        }),
    );
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/blocked", tcp.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(tcp, router).await });
    (url, answers)
}

#[tokio::test]
async fn a_blocked_account_loses_the_relay() {
    let state = tempfile::tempdir().unwrap();
    let (list, answers) = sign_in_service().await;
    let args = [
        "--block-list",
        &list,
        "--block-list-every",
        "1",
        "--account-egress",
        "4000",
    ];
    let (relay, url) = with_accounts(state.path(), &args).await;
    let mut space = raw(&url, key(1), Some(&certificate(1, 1))).await.unwrap();
    let mut device = raw(&url, key(2), Some(&device_of(1, 2))).await.unwrap();
    let mut other = raw(&url, key(3), Some(&certificate(2, 3))).await.unwrap();
    let mut other_device = raw(&url, key(4), Some(&device_of(3, 4))).await.unwrap();

    let entry = |number, account: u8| {
        let account = data_encoding::HEXLOWER.encode(&[account; 16]);
        format!(r#"{{"blocked":[{{"number":{number},"account":"{account}"}}]}}"#)
    };
    // Two packets for the device use up the allowance for the next half minute. That must not
    // hold back the end.
    for _ in 0..2 {
        send(&mut space, id(2), &[0; 60_000]).await;
    }
    answers.lock().unwrap().0 = Some(entry(41, 1));
    let start = Instant::now();
    ended(&mut space).await;
    ended(&mut device).await;
    assert!(start.elapsed() < secs(4), "{:?}", start.elapsed());
    let error = raw(&url, key(1), Some(&certificate(1, 1)))
        .await
        .unwrap_err();
    assert!(error.contains("(blocked)"), "{error}");
    let error = raw(&url, key(2), Some(&device_of(1, 2))).await.unwrap_err();
    assert!(error.contains("(space-offline)"), "{error}");
    send(&mut other_device, id(3), b"not us").await;
    assert_eq!(receive(&mut other).await, Some((id(4), b"not us".to_vec())));
    sleep(secs(2)).await;
    assert_eq!(
        answers.lock().unwrap().1.last().unwrap(),
        "after=41",
        "it asks for what is new"
    );

    // An answer that makes no sense, and then none at all: the old list stays, and says so.
    answers.lock().unwrap().0 = Some(entry(41, 2));
    sleep(secs(2)).await;
    assert!(
        relay
            .output
            .lock()
            .unwrap()
            .contains("ALARM: cannot read the block list")
    );
    relay.stop().await;
    // The last good answer was some time ago.
    let file = state.path().join("blocked.json");
    let mut kept: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    kept["read"] = (now() - 1000).into();
    std::fs::write(&file, kept.to_string()).unwrap();
    let nobody = format!("http://127.0.0.1:{}/blocked", free_port());
    let (relay, url) = with_accounts(state.path(), &["--block-list", &nobody]).await;
    assert!(raw(&url, key(1), Some(&certificate(1, 1))).await.is_err());
    assert!(raw(&url, key(3), Some(&certificate(2, 3))).await.is_ok());
    sleep(secs(1)).await;
    let output = relay.output.lock().unwrap().clone();
    assert!(
        output.contains("ALARM: cannot read the block list"),
        "{output}"
    );
    let age = relay.total("sei_relay_block_list_age_seconds").await;
    assert!((1000..1030).contains(&age), "{age}");
}

/// The sign-in service may be away when the relay starts again. What counts then is that the whole
/// list was read once, not that somebody is on it.
#[tokio::test]
async fn a_relay_starts_without_the_sign_in_service_once_it_has_read_the_list() {
    let state = tempfile::tempdir().unwrap();
    let file = state.path().join("blocked.json");
    let nobody = format!("http://127.0.0.1:{}/blocked", free_port());
    let refuses = async |why: &str, says: &str| {
        let key = account_key();
        let run = tokio::process::Command::new(env!("CARGO_BIN_EXE_sei-relay"))
            .args(["--url", "http://127.0.0.1:1", "--http", "127.0.0.1:0"])
            .args(["--account-key", &key, "--month-egress", "0"])
            .args(["--block-list", &nobody, "--state"])
            .arg(state.path())
            .kill_on_drop(true)
            .output();
        let run = tokio::time::timeout(secs(20), run).await;
        let run = run.unwrap_or_else(|_| panic!("it started: {why}")).unwrap();
        let error = String::from_utf8(run.stderr).unwrap();
        assert!(
            !run.status.success() && error.contains(says),
            "{why}: {error}"
        );
    };
    let unread = "cannot read the block list";
    refuses("it never read the list", unread).await;

    let (list, answers) = sign_in_service().await;
    let (relay, _) = with_accounts(state.path(), &["--block-list", &list]).await;
    relay.stop().await;
    let (relay, url) = with_accounts(state.path(), &["--block-list", &nobody]).await;
    raw(&url, key(1), Some(&certificate(1, 1))).await.unwrap();
    relay.stop().await;

    let account = data_encoding::HEXLOWER.encode(&[1; 16]);
    let part = format!(r#""after":1,"accounts":["{account}"]"#);
    for (why, text, says) in [
        ("cut off", r#"{"after":0,"acc"#.to_owned(), "blocked.json"),
        (
            "the accounts are gone",
            format!(r#"{{"after":41,"accounts":[],"read":{}}}"#, now()),
            "the accounts are missing",
        ),
        ("no time", r#"{"after":0,"accounts":[]}"#.to_owned(), unread),
        (
            "only the first part",
            format!("{{{part},\"read\":0}}"),
            unread,
        ),
        // An older relay did not note when it had read the whole list.
        ("an older file", format!("{{{part}}}"), unread),
    ] {
        std::fs::write(&file, text).unwrap();
        refuses(why, says).await;
    }
    // Once the rest is read it goes on, and whoever was blocked stays so.
    for list in [&list, &nobody] {
        let (relay, url) = with_accounts(state.path(), &["--block-list", list]).await;
        let error = raw(&url, key(1), Some(&certificate(1, 1))).await;
        assert!(error.unwrap_err().contains("(blocked)"));
        raw(&url, key(3), Some(&certificate(2, 3))).await.unwrap();
        relay.stop().await;
    }
    assert_eq!(answers.lock().unwrap().1.last().unwrap(), "after=1");
}

/// The loopback interface stands in for the one to the internet.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_closes_at_the_line_for_the_month() {
    let state = tempfile::tempdir().unwrap();
    let line = ["--month-egress", "60000000", "--month-interface", "lo"];
    let args = [&line[..], &["--account-egress", "0", "--ip-egress", "0"]].concat();
    let (relay, url) = with_accounts(state.path(), &args).await;
    let direct = |grant| Net {
        relay_only: false,
        ..over(&url, Some(grant))
    };
    let host = space(1, direct(certificate(1, 1))).await;
    let near = endpoint(key(2), direct(device_of(1, 2))).await;
    let port = host
        .bound_sockets()
        .iter()
        .find(|addr| addr.is_ipv4())
        .unwrap()
        .port();
    let addr = iroh::EndpointAddr::new(id(1)).with_ip_addr(([127, 0, 0, 1], port).into());
    let near = near.connect(addr, ALPN).await.unwrap();
    let far = endpoint(key(3), over(&url, Some(device_of(1, 3)))).await;
    let far = dial(&far, 1, &url).await.unwrap();
    assert!(echo(&far).await && echo(&near).await);

    let got = Arc::new(AtomicU64::new(0));
    download(far.clone(), got.clone());
    let start = Instant::now();
    while relay.total("sei_relay_open").await == 1 {
        assert!(start.elapsed() < secs(30));
        sleep(Duration::from_millis(50)).await;
    }
    assert!(!echo(&far).await, "nothing goes through the relay any more");
    assert!(echo(&near).await, "what is direct stays");
    let error = raw(&url, key(1), Some(&certificate(1, 1)))
        .await
        .unwrap_err();
    assert!(
        error.contains("(month-used-up: open again on 20"),
        "{error}"
    );

    // The line holds after a restart, and is gone in a new month.
    relay.stop().await;
    let (relay, url) = with_accounts(state.path(), &line).await;
    assert!(raw(&url, key(1), Some(&certificate(1, 1))).await.is_err());
    relay.stop().await;
    let file = state.path().join("month.json");
    let mut sent: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert!(sent["bytes"].as_u64().unwrap() >= 60_000_000);
    sent["month"] = "2026-01".into();
    std::fs::write(&file, sent.to_string()).unwrap();
    let (_relay, url) = with_accounts(state.path(), &line).await;
    assert!(raw(&url, key(1), Some(&certificate(1, 1))).await.is_ok());
}

/// A new version of the relay costs a pause, not the session.
#[tokio::test]
async fn a_session_outlives_a_restart_of_the_relay() {
    let addr = format!("127.0.0.1:{}", free_port());
    let url = format!("http://{addr}");
    let args = ["--url", &url, "--http", &addr];
    let relay = Program::start(&args).await;
    let url = url.parse().unwrap();
    let _space = space(1, over(&url, None)).await;
    let device = endpoint(key(2), over(&url, Some(device_of(1, 2)))).await;
    let session = dial(&device, 1, &url).await.unwrap();
    assert!(echo(&session).await);
    relay.stop().await;
    let _relay = Program::start(&args).await;
    let start = Instant::now();
    while !echo(&session).await {
        assert!(start.elapsed() < secs(25) && session.close_reason().is_none());
    }
}

/// Before anybody has logged in, a connection is short and there are not many of them.
#[tokio::test]
async fn strangers_cannot_fill_the_relay() {
    let limits = [
        "--ip-connections",
        "3",
        "--login-seconds",
        "2",
        "--trusted-proxy",
        "127.0.0.9",
    ];
    let (relay, url) = plain(&limits).await;
    let addr = url
        .as_str()
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_owned();
    // They say nothing, or only half of something.
    let start = Instant::now();
    let silent = [
        http(&addr, ""),
        http(&addr, "GET /relay HTTP/1.1\r\n"),
        http(&addr, ""),
    ];
    let fourth = async {
        sleep(Duration::from_millis(500)).await;
        (http(&addr, &get("/healthz")).await, start.elapsed())
    };
    let (_, (answer, after)) = tokio::join!(futures_util::future::join_all(silent), fourth);
    assert_eq!(answer, "", "the fourth is turned away");
    assert!(after < secs(1));
    let took = start.elapsed();
    assert!(took >= secs(2) && took < secs(4), "{took:?}");
    assert!(http(&addr, &get("/healthz")).await.ends_with("ok"));
    // One that has logged in stays.
    let mut space = raw(&url, key(1), None).await.unwrap();
    let mut device = raw(&url, key(2), Some(&device_of(1, 2))).await.unwrap();
    sleep(secs(3)).await;
    send(&mut device, id(1), b"still here").await;
    assert!(receive(&mut space).await.is_some());

    let upgrade = |version: &str| {
        format!(
            "GET /relay HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: {version}\r\n\r\n"
        )
    };
    let answer = http(&addr, &upgrade("iroh-relay-v2, iroh-relay-v1")).await;
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    assert_eq!(
        relay
            .total("sei_relay_refused_total{reason=\"old-protocol\"}")
            .await,
        1
    );
}

/// Behind a proxy everybody comes from one address, so the relay counts those that it names.
#[tokio::test]
async fn a_proxy_does_not_share_one_allowance_among_all() {
    let (relay, url) = plain(&["--ip-connections", "1", "--trusted-proxy", "127.0.0.1"]).await;
    let ask = async |from: &str| {
        let mut request = format!("{url}relay")
            .replace("http", "ws")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("sec-websocket-protocol", version());
        request
            .headers_mut()
            .insert("x-forwarded-for", from.parse().unwrap());
        tokio_tungstenite::connect_async(request)
            .await
            .map_err(|error| error.to_string())
    };
    let _first = ask("203.0.113.7").await.unwrap();
    // What a client writes there itself comes before what the proxy adds.
    let error = ask("198.51.100.1, 203.0.113.7").await.unwrap_err();
    assert!(error.contains("429"), "{error}");
    let _second = ask("203.0.113.8").await.unwrap();
    let _v6 = ask("2001:db8::1").await.unwrap();
    let error = ask("2001:db8::2").await.unwrap_err();
    assert!(error.contains("429"), "one network: {error}");
    assert_eq!(
        relay
            .total("sei_relay_refused_total{reason=\"too-many-connections\"}")
            .await,
        2
    );
    let error = ask("nobody").await.unwrap_err();
    assert!(error.contains("400"), "{error}");
}

/// What a relay learns about people stays in its memory.
#[tokio::test]
async fn logs_and_totals_name_nobody() {
    let state = tempfile::tempdir().unwrap();
    let (list, answers) = sign_in_service().await;
    let (key_text, port) = (account_key(), free_port());
    let (v4, v6, all) = (
        format!("http://127.0.0.1:{port}"),
        format!("http://[::1]:{port}"),
        format!("[::]:{port}"),
    );
    #[rustfmt::skip]
    let relay = Program::start(&[
        "--url", &v4, "--url", &v6, "--http", &all, "--metrics", "127.0.0.1:0",
        "--account-key", &key_text, "--state", state.path().to_str().unwrap(),
        "--block-list", &list, "--block-list-every", "1", "--trusted-proxy", "127.0.0.1",
        "--month-egress", "9000000000", "--month-interface", "lo",
    ])
    .await;
    let grants = [
        certificate(1, 1),
        device_of(1, 2),
        provisional_grant(&signing(1), now()),
    ];
    // Whole logins from ::1, good and bad, and a bad one from a made-up address behind the proxy.
    let direct = v6.parse().unwrap();
    let _space = raw(&direct, key(1), Some(&grants[0])).await.unwrap();
    for grant in &grants[1..] {
        let mut device = raw(&direct, key(2), Some(grant)).await.unwrap();
        send(&mut device, id(1), b"hello").await;
    }
    raw(&direct, key(3), Some(&grants[1])).await.unwrap_err();
    let mut request = format!("ws{}/relay?token={}", &v4[4..], grants[1])
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", version());
    request
        .headers_mut()
        .insert("x-forwarded-for", "203.0.113.7".parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    socket.next().await.unwrap().unwrap();
    socket.send(Message::binary(vec![1, 2, 3])).await.unwrap();
    while let Some(Ok(_)) = socket.next().await {}
    answers.lock().unwrap().0 = Some("not a list".into());
    sleep(secs(2)).await;

    let totals = relay.totals().await;
    let output = relay.output.clone();
    relay.stop().await;
    let mut written = format!("{totals}{}", output.lock().unwrap());
    for file in std::fs::read_dir(state.path()).unwrap() {
        written += &std::fs::read_to_string(file.unwrap().path()).unwrap();
    }
    for expected in ["login-failed\"} 1", "bad-grant\"} 1", "ALARM", "\"bytes\":"] {
        assert!(written.contains(expected), "no {expected} in {written}");
    }
    let mut secret = ["203.0.113.7", "::1", "/relay", "token", "/blocked"]
        .map(str::to_owned)
        .to_vec();
    secret.extend(grants);
    secret.extend([1, 2, 3].map(|n| id(n).to_string()));
    secret.extend([1, 2, 3].map(|n| id(n).fmt_short().to_string()));
    for secret in secret {
        assert!(!written.contains(&secret), "{secret} is in {written}");
    }
}

/// A certificate from files, and beside it a UDP socket that serves IPv4 and IPv6.
#[tokio::test]
async fn tls_and_address_discovery() {
    let files = tempfile::tempdir().unwrap();
    let names = ["127.0.0.1", "::1", "localhost"].map(str::to_owned);
    let made = rcgen::generate_simple_self_signed(names).unwrap();
    let [cert, key_file] =
        ["cert.pem", "key.pem"].map(|name| files.path().join(name).display().to_string());
    std::fs::write(&cert, made.cert.pem()).unwrap();
    std::fs::write(&key_file, made.signing_key.serialize_pem()).unwrap();
    let (tcp, udp) = (free_port(), free_port());
    let (url, https) = (format!("https://127.0.0.1:{tcp}"), format!("[::]:{tcp}"));
    let quic = format!("[::]:{udp}");
    let args = [
        "--url",
        &url,
        "--https",
        &https,
        "--quic",
        &quic,
        "--tls-cert",
        &cert,
        "--tls-key",
    ];
    let _relay = Program::start(&[&args[..], &[&key_file]].concat()).await;
    let url = url.parse().unwrap();
    let root = || Some(made.cert.der().clone());
    let _space = space(
        1,
        Net {
            root: root(),
            ..over(&url, None)
        },
    )
    .await;
    let device = endpoint(
        key(2),
        Net {
            root: root(),
            ..over(&url, Some(device_of(1, 2)))
        },
    )
    .await;
    assert!(echo(&dial(&device, 1, &url).await.unwrap()).await);

    let tls = CaTlsConfig::custom_roots(root())
        .client_config(default_provider())
        .unwrap();
    for ip in ["127.0.0.1", "::1"].map(|ip| ip.parse::<IpAddr>().unwrap()) {
        let client = noq::Endpoint::client((ip, 0).into()).unwrap();
        let quic = QuicClient::new(client.clone(), tls.clone());
        let seen = quic
            .create_conn((ip, udp).into(), &ip.to_string())
            .await
            .unwrap();
        let seen = seen.observed_external_addr().next().await.unwrap();
        assert_eq!(
            (seen.ip().to_canonical(), seen.port()),
            (ip, client.local_addr().unwrap().port())
        );
    }
}
