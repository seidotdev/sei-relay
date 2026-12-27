//! The relay as a Cloudflare Worker, run by `wrangler` on this computer and reached by the same
//! clients as the program.

#[allow(dead_code)]
mod common;

use common::*;
use futures_util::{SinkExt, StreamExt};
use iroh::RelayUrl;
use sei_relay_grant::{PROVISIONAL_SECONDS, device_grant, provisional_grant, space_certificate};
use std::{
    os::unix::process::CommandExt,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{sleep, timeout},
};
use tokio_tungstenite::tungstenite::Message;

const HERE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../sei-relay-worker");
const WRANGLER: &str = "../sei-sign-in/node_modules/wrangler/bin/wrangler.js";

/// Held while one starts, because each start builds the Worker in the same place.
static SHARED: Mutex<Weak<Worker>> = Mutex::new(Weak::new());

struct Worker {
    url: RelayUrl,
    child: Child,
    state: tempfile::TempDir,
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Its whole group: `wrangler` runs the Worker in a process of its own.
        let group = format!("-{}", self.child.id());
        let ended = Command::new("kill").args(["-TERM", "--", &group]).status();
        ended.unwrap();
        self.child.wait().unwrap();
    }
}

impl Worker {
    /// The one that the tests share. Each uses keys of its own.
    fn shared() -> Arc<Self> {
        let mut shared = SHARED.lock().unwrap_or_else(|failed| failed.into_inner());
        shared.upgrade().unwrap_or_else(|| {
            let worker = Arc::new(Self::start(free_port(), &[]));
            *shared = Arc::downgrade(&worker);
            worker
        })
    }

    /// One for a single test. `more` are variables that it changes, or another file to run.
    fn alone(port: u16, more: &[&str]) -> Self {
        let _starting = SHARED.lock().unwrap_or_else(|failed| failed.into_inner());
        Self::start(port, more)
    }

    /// Runs it again with what it has stored.
    fn again(mut self, port: u16, more: &[&str]) -> Self {
        // First its turn, so that it is not away for as long as others take to start.
        let _starting = SHARED.lock().unwrap_or_else(|failed| failed.into_inner());
        let state = std::mem::replace(&mut self.state, tempfile::tempdir().unwrap());
        drop(self);
        Self::start_in(state, port, more)
    }

    fn start(port: u16, more: &[&str]) -> Self {
        Self::start_in(tempfile::tempdir().unwrap(), port, more)
    }

    fn start_in(state: tempfile::TempDir, port: u16, more: &[&str]) -> Self {
        let installed = std::path::Path::new(HERE).join(WRANGLER).exists();
        assert!(
            installed,
            "run `npm ci --ignore-scripts` in crates/sei-sign-in"
        );
        let url = format!("http://127.0.0.1:{port}");
        let output = state.path().join("output");
        let file = std::fs::File::create(&output).unwrap();
        let child = Command::new("node")
            .args([WRANGLER, "dev", "--config", "wrangler.toml"])
            // First, because `--var` takes all that follows.
            .args(more.iter().flat_map(|one| match one.ends_with(".js") {
                true => vec![*one],
                false => vec!["--var", one],
            }))
            .args(["--local", "--ip", "127.0.0.1"])
            .args(["--port", &port.to_string(), "--inspector-port", "0"])
            .args(["--persist-to", state.path().to_str().unwrap()])
            .args(["--var", &format!("RELAY_URL:{url}")])
            .args(["--var", &format!("ACCOUNT_KEYS:{}", account_key())])
            .current_dir(HERE)
            // Nothing here may use an account or report anything.
            .env_remove("CLOUDFLARE_API_TOKEN")
            .env("WRANGLER_SEND_METRICS", "false")
            .env("CI", "1")
            .stdin(Stdio::null())
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .process_group(0)
            .spawn()
            .expect("node runs `wrangler`");
        let mut worker = Self {
            url: url.parse().unwrap(),
            child,
            state,
        };
        // The first start compiles the Worker.
        for _ in 0..1200 {
            if std::fs::read_to_string(&output)
                .unwrap()
                .contains("Ready on")
            {
                return worker;
            }
            if worker.child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        panic!("no start: {}", std::fs::read_to_string(&output).unwrap());
    }

    /// How many objects there are. Each has a file of its own, and all have one more.
    fn objects(&self) -> usize {
        let files = std::fs::read_dir(self.state.path().join("v3/do/sei-relay-Space"));
        let names = files
            .into_iter()
            .flatten()
            .map(|file| file.unwrap().file_name());
        let own = names.filter(|name| name.to_str().unwrap().ends_with(".sqlite"));
        own.filter(|name| name != "metadata.sqlite").count()
    }
}

/// The frame that asks the relay to pass something on.
fn packet(kind: &[u8], to: u8, data: &[u8]) -> Message {
    Message::binary([kind, id(to).as_bytes(), &[0], data].concat())
}

/// The next frame, or `None` when nothing comes for a while.
async fn frame(socket: &mut Socket) -> Option<Vec<u8>> {
    let next = timeout(Duration::from_millis(700), socket.next()).await;
    Some(next.ok()??.ok()?.into_data().to_vec())
}

/// Whether the relay ends this connection within `time`.
async fn ends(socket: &mut Socket, time: Duration) -> bool {
    let end = async { while !matches!(socket.next().await, None | Some(Ok(Message::Close(_)))) {} };
    timeout(time, end).await.is_ok()
}

/// Real endpoints, with nothing but the relay between them.
#[tokio::test]
async fn a_device_reaches_its_space() {
    let worker = Worker::shared();
    let _space = space(1, over(&worker.url, Some(certificate(7, 1)))).await;
    for grant in [device_of(1, 2), provisional_grant(&signing(1), now())] {
        let device = endpoint(key(2), over(&worker.url, Some(grant))).await;
        let connection = dial(&device, 1, &worker.url).await.unwrap();
        assert!(echo(&connection).await);
        device.close().await;
    }
}

/// The same grants and the same words as at the other relay.
#[tokio::test]
async fn only_its_own_grant_lets_somebody_in() {
    // Nobody has been here, so this one has no object yet.
    let worker = Worker::alone(free_port(), &[]);
    let url = &worker.url;
    let refused = async |what: &str, grant: Option<String>, reason: &str| {
        let error = raw(url, key(3), grant.as_deref()).await.expect_err(what);
        assert!(error.contains(&format!("({reason})")), "{what}: {error}");
    };
    let stranger = space_certificate(&signing(9), 1, &[7; 16], id(3).as_bytes());
    let ended = provisional_grant(&signing(1), now() - PROVISIONAL_SECONDS);
    let forged = certificate(7, 3).replace(&certificate(7, 3)[8..12], "AAAA");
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
        refused(what, grant, reason).await;
    }
    // An endpoint of iroh learns the reason too.
    let endpoint = endpoint(key(3), over(url, None)).await;
    assert_eq!(denied(&endpoint).await, "sign-in-needed");
    assert_eq!(worker.objects(), 0, "none of them costs an object");

    let _space = raw(url, key(1), Some(&certificate(7, 1))).await.unwrap();
    let _device = raw(url, key(2), Some(&device_of(1, 2))).await.unwrap();
    assert_eq!(worker.objects(), 1);
    // Whoever has a key can say of any other one, and of itself, that it is a device.
    let for_itself = device_grant(&signing(3), id(3).as_bytes());
    for (what, grant, reason) in [
        (
            "the certificate of another Space",
            certificate(7, 1),
            "bad-grant",
        ),
        ("the grant of another device", device_of(1, 2), "bad-grant"),
        (
            "a Space that is not here",
            for_itself.clone(),
            "space-offline",
        ),
    ] {
        refused(what, Some(grant), reason).await;
    }
    // It does not even get a challenge.
    let mut made_up = knock(url, &for_itself).await.unwrap();
    assert_eq!(frame(&mut made_up).await.unwrap(), b"\x03\x0dspace-offline");
}

/// Whoever copied the certificate of a Space cannot take its place.
#[tokio::test]
async fn nobody_takes_the_place_of_a_space() {
    let url = &Worker::shared().url;
    let mut space = raw(url, key(21), Some(&certificate(7, 21))).await.unwrap();
    let mut device = raw(url, key(22), Some(&device_of(21, 22))).await.unwrap();

    let mut thief = knock(url, &certificate(7, 21)).await.unwrap();
    let challenge = frame(&mut thief).await.unwrap();
    assert_eq!((challenge[0], challenge.len()), (0, 17));
    // The answer: whose key it is, and a signature, which is of another key.
    let mut signed = blake3::Hasher::new_derive_key("iroh-relay handshake v3 challenge signature");
    signed
        .update(&challenge[1..])
        .update(url.as_str().as_bytes());
    let signature = key(9).sign(signed.finalize().as_bytes()).to_bytes();
    let answer = [&[1], &id(21).as_bytes()[..], &[64], &signature].concat();
    thief.send(Message::binary(answer)).await.unwrap();
    assert_eq!(
        frame(&mut thief).await.unwrap(),
        b"\x03\x11signature invalid"
    );
    assert!(ends(&mut thief, secs(2)).await);
    // A login that is for another relay does not count here.
    let elsewhere = url
        .as_str()
        .replace("127.0.0.1", "localhost")
        .parse()
        .unwrap();
    let error = raw(&elsewhere, key(21), Some(&certificate(7, 21))).await;
    assert!(error.unwrap_err().contains("(signature invalid)"));

    send(&mut device, id(21), b"still you?").await;
    let still = Some((id(22), b"still you?".to_vec()));
    assert_eq!(receive(&mut space).await, still);
}

/// Neither another Space nor another device, however the frame is written.
#[tokio::test]
async fn a_device_reaches_its_own_space_and_nobody_else() {
    let url = &Worker::shared().url;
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

    // Nobody may write to the Space in the long form either, and that ends no connection.
    device.send(packet(&[0x40, 4], 31, b"long")).await.unwrap();
    assert_eq!(receive(&mut a).await, None);
    device
        .send(Message::binary(&b"\x0912345678"[..]))
        .await
        .unwrap();
    assert_eq!(frame(&mut device).await.unwrap(), b"\x0a12345678");
}

/// A leaked link is of use for five minutes, and one that never ends harms nobody.
#[tokio::test]
async fn a_provisional_grant_ends_with_its_connection() {
    let url = &Worker::shared().url;
    let mut space = raw(url, key(41), Some(&certificate(7, 41))).await.unwrap();
    let mut paired = raw(url, key(42), Some(&device_of(41, 42))).await.unwrap();
    let forever = provisional_grant(&signing(41), u64::MAX);
    let mut honest = raw(url, key(43), Some(&forever)).await.unwrap();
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
#[tokio::test]
async fn the_newest_connection_of_a_key_gets_what_is_for_it() {
    let url = &Worker::shared().url;
    let mut old = frames(url, key(51), &certificate(7, 51)).await;
    let mut device = frames(url, key(52), &device_of(51, 52)).await;
    let mut new = frames(url, key(51), &certificate(7, 51)).await;
    assert_eq!(frame(&mut old).await.unwrap(), [13, 1], "it hears of that");
    device
        .send(packet(&[4], 51, b"to the new one"))
        .await
        .unwrap();
    assert!(frame(&mut new).await.unwrap().ends_with(b"to the new one"));
    assert_eq!(frame(&mut old).await, None);
    new.close(None).await.unwrap();
    assert_eq!(frame(&mut old).await.unwrap(), [13, 0]);
    device
        .send(packet(&[4], 51, b"to the old one"))
        .await
        .unwrap();
    assert!(frame(&mut old).await.unwrap().ends_with(b"to the old one"));
}

/// The object sleeps in between, and what is stored says when their time is over.
#[tokio::test]
async fn devices_wait_for_their_space_and_not_for_ever() {
    let worker = Worker::alone(free_port(), &["AWAY_SECONDS:25"]);
    let url = &worker.url;
    let (space, device) = (certificate(7, 1), device_of(1, 2));
    let first = frames(url, key(1), &space).await;
    let mut second = frames(url, key(1), &space).await;
    let mut waiting = frames(url, key(2), &device).await;
    let mut another = frames(url, key(4), &device_of(1, 4)).await;
    drop(first);
    second.close(None).await.unwrap();
    let start = Instant::now();
    sleep(secs(15)).await;
    // The first thing that it hears after its sleep is that another one gave up.
    another.close(None).await.unwrap();
    assert!(!ends(&mut waiting, secs(3)).await);
    let _late = raw(url, key(3), Some(&device_of(1, 3))).await.unwrap();
    // Nobody asks for anything now, so it is the alarm that ends this.
    assert!(ends(&mut waiting, secs(15)).await);
    let after = start.elapsed();
    assert!(after > secs(23) && after < secs(29), "{after:?}");
    let error = raw(url, key(2), Some(&device)).await.err().unwrap();
    assert!(error.contains("(space-offline)"), "{error}");

    // Back in time, it finds its device, and the old alarm ends nothing.
    let space_left = frames(url, key(1), &space).await;
    let mut waiting = frames(url, key(2), &device).await;
    drop(space_left);
    sleep(secs(15)).await;
    let mut back = frames(url, key(1), &space).await;
    sleep(secs(15)).await;
    waiting.send(packet(&[4], 1, b"there?")).await.unwrap();
    assert!(frame(&mut back).await.unwrap().ends_with(b"there?"));
}

/// Eight at a time, and ten seconds for each.
#[tokio::test]
async fn logins_that_never_finish_do_not_fill_a_space() {
    let url = &Worker::shared().url;
    let grant = certificate(7, 61);
    let mut silent = vec![];
    for _ in 0..8 {
        silent.push(knock(url, &grant).await.unwrap());
    }
    let start = Instant::now();
    let ninth = knock(url, &grant).await.err().unwrap().to_string();
    assert!(ninth.contains("429"), "{ninth}");
    for socket in &mut silent {
        assert!(ends(socket, secs(15)).await);
    }
    let after = start.elapsed();
    assert!(after > secs(8) && after < secs(13), "{after:?}");
    raw(url, key(61), Some(&grant)).await.unwrap();
}

/// 64 KiB with everything in the frame, as every client of this protocol expects.
#[tokio::test]
async fn a_frame_has_a_greatest_size() {
    let url = &Worker::shared().url;
    let mut space = frames(url, key(71), &certificate(7, 71)).await;
    let mut device = frames(url, key(72), &device_of(71, 72)).await;
    let most = 65_536 - 34;
    device.send(packet(&[4], 71, &vec![7; most])).await.unwrap();
    assert_eq!(frame(&mut space).await.unwrap().len(), 65_536);
    device
        .send(packet(&[4], 71, &vec![7; most + 1]))
        .await
        .unwrap();
    assert_eq!(frame(&mut space).await, None);
    assert!(ends(&mut device, secs(2)).await);
    // Nor is a text one, or a big one before the login.
    let mut device = frames(url, key(72), &device_of(71, 72)).await;
    device.send(Message::text("hello")).await.unwrap();
    assert!(ends(&mut device, secs(2)).await);
    for huge in [
        Message::binary(vec![1; 1 << 20]),
        Message::text("a".repeat(1 << 20)),
    ] {
        let mut stranger = knock(url, &device_of(71, 72)).await.unwrap();
        stranger.send(huge).await.unwrap();
        assert!(ends(&mut stranger, secs(2)).await);
    }
    // The same for what is no frame of a client.
    for nonsense in [&[][..], &[4, 1, 2], &[9, 1], &[6; 40], &[2]] {
        let mut device = frames(url, key(72), &device_of(71, 72)).await;
        device
            .send(Message::binary(nonsense.to_vec()))
            .await
            .unwrap();
        assert!(ends(&mut device, secs(2)).await, "{nonsense:?}");
    }
}

/// It counts what is around each frame too. More is lost, and no connection ends.
#[tokio::test]
async fn a_space_has_an_allowance() {
    // With 134 bytes a frame counts as 246: 100 of them a second.
    let worker = Worker::alone(free_port(), &["SPACE_EGRESS:24600"]);
    let mut space = frames(&worker.url, key(1), &certificate(7, 1)).await;
    let mut device = frames(&worker.url, key(2), &device_of(1, 2)).await;
    let mut got = 0;
    let start = Instant::now();
    while start.elapsed() < secs(5) {
        for _ in 0..10 {
            device.send(packet(&[4], 1, &[7; 100])).await.unwrap();
        }
        let more = async {
            while space.next().await.unwrap().is_ok() {
                got += 1
            }
        };
        timeout(Duration::from_millis(20), more).await.ok();
    }
    // One second's worth may go out at once.
    let expected = 100.0 * (start.elapsed().as_secs_f64() + 1.0);
    let part = f64::from(got) / expected;
    assert!((0.7..1.1).contains(&part), "{got} frames");
    sleep(secs(1)).await;
    device.send(packet(&[4], 1, b"still here")).await.unwrap();
    while !frame(&mut space).await.unwrap().ends_with(b"still here") {}
}

/// Whoever does not read must not take the memory of the others.
#[tokio::test]
async fn a_slow_receiver_loses_packets() {
    let worker = Worker::alone(free_port(), &["SPACE_EGRESS:0"]);
    let mut slow = frames(&worker.url, key(1), &certificate(7, 1)).await;
    let mut device = frames(&worker.url, key(2), &device_of(1, 2)).await;
    for _ in 0..1600 {
        device.send(packet(&[4], 1, &[7; 60_000])).await.unwrap();
    }
    // It answers this when it has handled the rest.
    device
        .send(Message::binary(&b"\x0912345678"[..]))
        .await
        .unwrap();
    timeout(secs(20), device.next()).await.unwrap();
    let mut got = 0;
    while let Some(frame) = frame(&mut slow).await {
        got += frame.len();
    }
    // The sockets of this computer hold some too.
    println!("{got} bytes waited");
    assert!((1 << 20..30 << 20).contains(&got), "{got} bytes waited");
    device.send(packet(&[4], 1, b"now it reads")).await.unwrap();
    assert!(frame(&mut slow).await.is_some());
}

/// An object that hears nothing for ten seconds loses its memory, but not its connections.
#[tokio::test]
async fn an_object_that_slept_still_knows_everybody() {
    let url = &Worker::shared().url;
    let mut first = frames(url, key(91), &certificate(7, 91)).await;
    let mut space = frames(url, key(91), &certificate(7, 91)).await;
    let mut device = frames(url, key(92), &device_of(91, 92)).await;
    let mut sibling = frames(url, key(93), &device_of(91, 93)).await;
    assert_eq!(frame(&mut first).await.unwrap(), [13, 1]);
    sleep(secs(15)).await;
    device.send(packet(&[4], 91, b"awake?")).await.unwrap();
    let awake = [&[6], &id(92).as_bytes()[..], &[0], b"awake?"].concat();
    assert_eq!(frame(&mut space).await, Some(awake));
    device
        .send(packet(&[4], 93, b"another device"))
        .await
        .unwrap();
    assert_eq!(frame(&mut sibling).await, None);
    // It knows that the Space is here, and which of the two connections is the newer one.
    raw(url, key(94), Some(&device_of(91, 94))).await.unwrap();
    space.close(None).await.unwrap();
    assert_eq!(frame(&mut first).await.unwrap(), [13, 0]);
}

/// A new version of the Worker costs a pause, not the session.
#[tokio::test]
async fn a_session_outlives_a_restart() {
    let port = free_port();
    let worker = Worker::alone(port, &[]);
    let url = worker.url.clone();
    let _space = space(1, over(&url, Some(certificate(7, 1)))).await;
    let device = endpoint(key(2), over(&url, Some(device_of(1, 2)))).await;
    let session = dial(&device, 1, &url).await.unwrap();
    assert!(echo(&session).await);
    // Not on this thread: the session would stand still, and end, while others take their turn.
    let again = tokio::task::spawn_blocking(move || worker.again(port, &[]));
    let _worker = again.await.unwrap();
    let start = Instant::now();
    while !echo(&session).await {
        assert!(start.elapsed() < secs(25) && session.close_reason().is_none());
    }
}

/// What an endpoint and a browser ask before they connect.
#[tokio::test]
async fn it_answers_probes() {
    let url = &Worker::shared().url;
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

const OPERATOR: &str = "OPERATOR_KEY:0123456789abcdef0123456789abcdef";

/// What the ledger says that was taken, as whoever runs the relay asks for it.
async fn operator(url: &RelayUrl, what: &str, key: &str) -> String {
    let addr = url.as_str()[7..].trim_end_matches('/');
    let request = format!(
        "POST /operator/{what} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 0\r\n\
         Authorization: Bearer {key}\r\n\r\n"
    );
    http(addr, &request).await
}

async fn ping(socket: &mut Socket, times: usize) {
    for _ in 0..times {
        socket
            .send(Message::binary(&b"\x0912345678"[..]))
            .await
            .ok();
    }
}

/// An account has so many messages a day, and all together have. A sleep gives nothing back.
#[tokio::test]
async fn a_day_has_an_end() {
    let more = ["ACCOUNT_MESSAGES:250", "RELAY_MESSAGES:400", OPERATOR];
    let worker = Worker::alone(free_port(), &more);
    let url = &worker.url;
    let mut space = frames(url, key(1), &certificate(1, 1)).await;
    let mut device = frames(url, key(2), &device_of(1, 2)).await;
    ping(&mut device, 100).await;
    for _ in 0..100 {
        frame(&mut device).await.unwrap();
    }
    sleep(secs(15)).await;
    ping(&mut device, 40).await;
    for _ in 0..40 {
        frame(&mut device).await.unwrap();
    }
    assert!(!ends(&mut space, secs(1)).await);
    ping(&mut device, 40).await;
    assert!(ends(&mut space, secs(3)).await && ends(&mut device, secs(3)).await);

    let tomorrow = time::OffsetDateTime::now_utc().date().next_day().unwrap();
    let closed = format!("(month-used-up: open again on {tomorrow})");
    for (key, grant) in [(key(1), certificate(1, 1)), (key(2), device_of(1, 2))] {
        let error = raw(url, key, Some(&grant)).await.err().unwrap();
        assert!(error.contains(&closed), "{error}");
    }
    // The other Space of this account does not get any either.
    let error = raw(url, key(3), Some(&certificate(1, 3))).await;
    let error = error.err().unwrap();
    assert!(error.contains(&closed), "{error}");
    // Another account gets what is left for all, and the next one nothing.
    let mut other = frames(url, key(4), &certificate(2, 4)).await;
    let error = raw(url, key(5), Some(&certificate(3, 5))).await;
    let error = error.err().unwrap();
    assert!(error.contains(&closed), "{error}");
    ping(&mut other, 60).await;
    assert!(ends(&mut other, secs(3)).await);

    let taken = operator(url, "accounts", &OPERATOR[13..]).await;
    for (account, messages) in [("", 400), (&"01".repeat(16), 250), (&"02".repeat(16), 150)] {
        let row = format!(r#""account":"{account}","messages":{messages}}}"#);
        assert!(taken.contains(&row), "{row}: {taken}");
    }
    let wrong = operator(url, "accounts", "0123456789abcdef0123456789abcdeF").await;
    assert!(wrong.starts_with("HTTP/1.1 404"), "{wrong}");
}

/// Whoever has a way of their own by then does not need the relay any more.
#[tokio::test]
async fn a_direct_session_outlives_the_end_of_a_day() {
    let worker = Worker::alone(free_port(), &["ACCOUNT_MESSAGES:250"]);
    let url = &worker.url;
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

    let mut other = frames(url, key(3), &device_of(1, 3)).await;
    ping(&mut other, 250).await;
    assert!(ends(&mut other, secs(5)).await);
    for endpoint in [&space, &device] {
        let why = denied(endpoint).await;
        assert!(why.starts_with("month-used-up: open again on "), "{why}");
    }
    // Longer than a way may be silent.
    let since = Instant::now();
    while since.elapsed() < secs(20) {
        assert!(echo(&direct).await && is_direct());
        sleep(Duration::from_millis(500)).await;
    }
    assert!(direct.close_reason().is_none());
}

/// Nobody pays for a device while its Space is away, so it can send only a little.
#[tokio::test]
async fn a_device_alone_sends_little() {
    let worker = Worker::alone(free_port(), &[OPERATOR]);
    let url = &worker.url;
    let mut space = frames(url, key(1), &certificate(1, 1)).await;
    let mut device = frames(url, key(2), &device_of(1, 2)).await;
    let mut quiet = frames(url, key(3), &device_of(1, 3)).await;
    space.close(None).await.unwrap();
    ping(&mut device, 90).await;
    assert!(!ends(&mut device, secs(1)).await);
    ping(&mut device, 20).await;
    assert!(ends(&mut device, secs(3)).await);
    assert!(!ends(&mut quiet, secs(1)).await);

    // Whoever runs the relay sends everybody off before the address leads elsewhere.
    let mut space = frames(url, key(1), &certificate(1, 1)).await;
    let answer = operator(url, "end", &OPERATOR[13..]).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(ends(&mut space, secs(2)).await && ends(&mut quiet, secs(2)).await);
    let error = raw(url, key(3), Some(&device_of(1, 3))).await;
    assert!(error.err().unwrap().contains("(space-offline)"));
}

/// About a minute after the sign-in service says so.
#[tokio::test]
async fn a_blocked_account_loses_the_worker() {
    let (list, answers) = sign_in_service().await;
    let entry = |number, account: u8| {
        let account = data_encoding::HEXLOWER.encode(&[account; 16]);
        format!(r#"{{"blocked":[{{"number":{number},"account":"{account}"}}]}}"#)
    };
    answers.lock().unwrap().0 = Some(entry(7, 9));
    let worker = Worker::alone(free_port(), &[&format!("BLOCK_LIST:{list}")]);
    let url = &worker.url;
    let blocked = async |space: u8, account: u8| {
        let error = raw(url, key(space), Some(&certificate(account, space))).await;
        assert!(error.err().unwrap().contains("(blocked)"));
    };
    // It asks before it lets the first one in.
    blocked(9, 9).await;
    let mut space = frames(url, key(1), &certificate(1, 1)).await;
    let mut device = frames(url, key(2), &device_of(1, 2)).await;
    let mut other = frames(url, key(3), &certificate(2, 3)).await;
    answers.lock().unwrap().0 = Some(entry(41, 1));
    assert!(ends(&mut space, secs(75)).await && ends(&mut device, secs(2)).await);
    blocked(1, 1).await;
    let error = raw(url, key(2), Some(&device_of(1, 2))).await;
    assert!(error.err().unwrap().contains("(space-offline)"));
    // An answer that makes no sense changes nothing.
    answers.lock().unwrap().0 = Some(entry(41, 2));
    assert!(!ends(&mut other, secs(70)).await);
    let asked = answers.lock().unwrap().1.clone();
    assert!(
        asked.starts_with(&["after=0".into(), "after=7".into()]),
        "{asked:?}"
    );
    assert_eq!(asked.last().unwrap(), "after=41");
    blocked(9, 9).await;
}

/// What the sign-in service does.
struct State {
    /// It does not answer a query with this in it.
    fails: &'static str,
    /// How many of the accounts 9 and 8 are blocked, with the numbers 7 and 8.
    blocked: u8,
    /// How many milliseconds an answer takes.
    takes: u64,
    /// How often it was asked.
    asked: u32,
}
type Service = Arc<Mutex<State>>;
const ALL: &str = "";
const SECOND_PART: &str = "after=7";
const NOTHING: &str = "nothing";
const SLOW: u64 = 300;
/// Nobody waits for it that long.
const STUCK: u64 = 20_000;

/// Stands in for a sign-in service that is slow and sometimes away.
async fn slow_service(fails: &'static str, blocked: u8, takes: u64) -> (String, Service) {
    let service = Arc::new(Mutex::new(State {
        fails,
        blocked,
        takes,
        asked: 0,
    }));
    let now = service.clone();
    let answer = async move |uri: axum::http::Uri| {
        let takes = {
            let mut now = now.lock().unwrap();
            now.asked += 1;
            now.takes
        };
        sleep(Duration::from_millis(takes)).await;
        let State { fails, blocked, .. } = *now.lock().unwrap();
        let query = uri.query().unwrap();
        if query.contains(fails) {
            return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
        }
        let entry = |number, account: &str| {
            let account = account.repeat(16);
            format!(r#"{{"blocked":[{{"number":{number},"account":"{account}"}}]}}"#)
        };
        Ok(match query {
            "after=0" if blocked > 0 => entry(7, "09"),
            "after=7" if blocked > 1 => entry(8, "08"),
            _ => r#"{"blocked":[]}"#.into(),
        })
    };
    let router = axum::Router::new().route("/blocked", axum::routing::get(answer));
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let list = format!("BLOCK_LIST:http://{}/blocked", tcp.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(tcp, router).await });
    (list, service)
}

/// Why the Space with this number, of the account with the same one, does not get in.
async fn refused(url: &RelayUrl, n: u8) -> Option<String> {
    raw(url, key(n), Some(&certificate(n, n))).await.err()
}

/// Until then nobody knows who is blocked. A client that hears no reason tries again soon.
#[tokio::test]
async fn nobody_gets_in_before_the_whole_list_was_read() {
    let (list, service) = slow_service(ALL, 1, SLOW).await;
    let worker = Worker::alone(free_port(), &[&list, OPERATOR]);
    let url = &worker.url;
    for fails in [ALL, SECOND_PART] {
        service.lock().unwrap().fails = fails;
        // The second one comes while the first one waits for the list.
        let (one, nine) = tokio::join!(refused(url, 1), refused(url, 9));
        for (n, why) in [(1, one), (9, nine)] {
            let why = why.unwrap_or_else(|| panic!("{n} gets in without {fails:?}"));
            assert!(!why.contains("(blocked)"), "{n} without {fails:?}: {why}");
        }
    }
    let taken = operator(url, "accounts", &OPERATOR[13..]).await;
    assert!(taken.ends_with("[]"), "{taken}");

    service.lock().unwrap().fails = NOTHING;
    assert_eq!(refused(url, 1).await, None);
    assert!(refused(url, 9).await.unwrap().contains("(blocked)"));
}

/// Even when nobody is on it.
#[tokio::test]
async fn the_last_whole_list_counts_while_the_sign_in_service_is_away() {
    let (list, service) = slow_service(NOTHING, 0, SLOW).await;
    let port = free_port();
    let worker = Worker::alone(port, &[&list]);
    assert_eq!(refused(&worker.url, 1).await, None);
    service.lock().unwrap().fails = ALL;
    let worker = worker.again(port, &[&list]);
    let url = &worker.url;
    let mut one = frames(url, key(1), &certificate(1, 1)).await;
    let mut nine = frames(url, key(9), &certificate(9, 9)).await;

    // A part of what is new counts at once, and takes nothing away from what was known.
    {
        let mut service = service.lock().unwrap();
        (service.fails, service.blocked) = (SECOND_PART, 1);
    }
    assert!(ends(&mut nine, secs(75)).await);
    assert!(refused(url, 9).await.unwrap().contains("(blocked)"));
    assert_eq!(refused(url, 2).await, None);
    assert!(!ends(&mut one, secs(1)).await);
}

/// The first login after a quiet time goes by the list that is there, and has it renewed.
#[tokio::test]
async fn a_login_does_not_wait_for_a_stuck_sign_in_service() {
    let (list, service) = slow_service(NOTHING, 1, SLOW).await;
    let worker = Worker::alone(free_port(), &[&list]);
    let url = &worker.url;
    assert!(refused(url, 9).await.unwrap().contains("(blocked)"));
    // Nobody is here, so within a minute it stops to ask for the list.
    sleep(secs(63)).await;
    service.lock().unwrap().blocked = 2;
    let mut eight = frames(url, key(8), &certificate(8, 8)).await;
    assert!(ends(&mut eight, secs(5)).await);

    service.lock().unwrap().takes = STUCK;
    let start = Instant::now();
    assert_eq!(refused(url, 1).await, None);
    assert!(start.elapsed() < secs(3), "{:?}", start.elapsed());
    for blocked in [8, 9] {
        assert!(refused(url, blocked).await.unwrap().contains("(blocked)"));
    }
}

/// A relay that reads the list for the first time, from a service this slow.
async fn first_look(takes: u64) -> (Worker, Service) {
    let (list, service) = slow_service(NOTHING, 1, takes).await;
    let more = [&*list, OPERATOR, "ACCOUNT_MESSAGES:500"];
    (Worker::alone(free_port(), &more), service)
}

/// It has nothing to pay, and does not count as here.
#[tokio::test]
async fn a_login_that_gave_up_leaves_nothing_behind() {
    // Both parts of the list take longer than a login may, or only longer than these clients wait.
    let (late, early) = (first_look(5800).await, first_look(3000).await);
    let check = async |(worker, service): (Worker, Service)| {
        let url = &worker.url;
        let certificates = [1, 2].map(|space| (key(space), certificate(1, space)));
        let [one, two] = &certificates;
        let login = async |(key, grant): &(iroh::SecretKey, String)| {
            raw(url, key.clone(), Some(grant)).await.err()
        };
        let (first, second) = tokio::join!(login(one), login(two));
        assert!(first.is_some() && second.is_some());
        sleep(secs(15)).await;
        let taken = operator(url, "accounts", &OPERATOR[13..]).await;
        assert!(taken.ends_with("[]"), "{taken}");
        // While somebody is here it asks every minute.
        let asked = service.lock().unwrap().asked;
        sleep(secs(63)).await;
        assert_eq!(service.lock().unwrap().asked, asked);
        // The account has enough for both of them.
        assert_eq!((login(one).await, login(two).await), (None, None));
    };
    tokio::join!(check(late), check(early));
}

/// Also when its time ends while the ledger has yet to hear of it.
#[tokio::test]
async fn a_login_whose_time_is_over_takes_nothing() {
    // It has read the list after 8 seconds, and hears again of the login after 11.5.
    let (list, service) = slow_service(NOTHING, 1, 4000).await;
    let late = "../sei-relay/tests/common/late.js";
    let more = [late, &*list, OPERATOR, "ACCOUNT_MESSAGES:250"];
    let worker = Worker::alone(free_port(), &more);
    // This client waits for as long as the relay lets it. It hears no reason.
    let mut socket = ask(&worker.url, key(1), &certificate(1, 1)).await;
    let answer = timeout(secs(15), socket.next()).await.unwrap();
    let ended = matches!(answer, None | Some(Ok(Message::Close(_))));
    assert!(ended, "{answer:?}");
    assert_eq!(service.lock().unwrap().asked, 2);
    sleep(secs(4)).await;
    let taken = operator(&worker.url, "accounts", &OPERATOR[13..]).await;
    assert!(taken.ends_with("[]"), "{taken}");
    assert_eq!(refused(&worker.url, 1).await, None);
}
