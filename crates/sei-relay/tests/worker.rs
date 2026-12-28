//! The relay as a Cloudflare Worker, run by `wrangler` on this computer and reached by the same
//! clients as the program.

#[allow(dead_code)]
mod common;
// Without `allow`: a test that only one of the relays runs is an error.
#[path = "common/shared.rs"]
mod shared;

use common::*;
use futures_util::{SinkExt, StreamExt};
use iroh::RelayUrl;
use sei_relay_grant::device_grant;
use std::{
    os::unix::process::CommandExt,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::time::{sleep, timeout};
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

#[tokio::test]
async fn a_device_reaches_its_space() {
    shared::a_device_reaches_its_space(&Worker::shared().url, shared::certified).await;
}

#[tokio::test]
async fn only_its_own_grant_lets_somebody_in() {
    // Nobody has been here, so this one has no object yet.
    let worker = Worker::alone(free_port(), &[]);
    let url = &worker.url;
    shared::a_bad_grant_lets_nobody_in(url).await;
    assert_eq!(worker.objects(), 0, "none of them costs an object");
    let _space = raw(url, key(1), Some(&certificate(7, 1))).await.unwrap();
    let _device = raw(url, key(2), Some(&device_of(1, 2))).await.unwrap();
    assert_eq!(worker.objects(), 1);
    shared::the_grant_of_another_lets_nobody_in(url).await;
    // Whoever says of itself that it is a device does not even get a challenge.
    let for_itself = device_grant(&signing(3), id(3).as_bytes());
    let mut made_up = knock(url, &for_itself).await.unwrap();
    assert_eq!(frame(&mut made_up).await.unwrap(), b"\x03\x0dspace-offline");
}

#[tokio::test]
async fn nobody_takes_the_place_of_a_space() {
    shared::nobody_takes_the_place_of_a_space(&Worker::shared().url, shared::certified).await;
}

#[tokio::test]
async fn a_device_reaches_its_own_space_and_nobody_else() {
    let url = &Worker::shared().url;
    shared::a_device_reaches_nobody_else(url).await;
    shared::only_its_own_space_tells_a_device_where_it_is(url).await;
}

/// Nobody may write even to its own Space in the long form, and that ends no connection.
#[tokio::test]
async fn a_frame_in_the_long_form_goes_nowhere() {
    let url = &Worker::shared().url;
    let mut space = raw(url, key(38), Some(&certificate(1, 38))).await.unwrap();
    let mut device = frames(url, key(39), &device_of(38, 39)).await;
    device.send(packet(&[0x40, 4], 38, b"long")).await.unwrap();
    assert_eq!(receive(&mut space).await, None);
    ping(&mut device, 1).await;
    assert_eq!(frame(&mut device).await.unwrap(), b"\x0a12345678");
}

#[tokio::test]
async fn a_provisional_grant_ends_with_its_connection() {
    let url = &Worker::shared().url;
    shared::a_provisional_grant_ends_with_its_connection(url, shared::certified).await;
}

#[tokio::test]
async fn the_newest_connection_of_a_key_gets_what_is_for_it() {
    shared::the_newest_connection_of_a_key_gets_what_is_for_it(&Worker::shared().url).await;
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

#[tokio::test]
async fn a_frame_has_a_greatest_size() {
    let url = &Worker::shared().url;
    shared::a_frame_has_a_greatest_size(url).await;
    let mut space = frames(url, key(71), &certificate(7, 71)).await;
    let mut device = frames(url, key(72), &device_of(71, 72)).await;
    let more = packet(&[4], 71, &vec![7; 65_536 - 34 + 1]);
    device.send(more).await.unwrap();
    assert_eq!(frame(&mut space).await, None);
    // It takes no text either, nor a big frame before the login.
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
    // The Worker may still have some of those to go through, and loses more until then.
    let arrives = async {
        loop {
            device.send(packet(&[4], 1, b"still here")).await.unwrap();
            while let Some(got) = frame(&mut space).await {
                if got.ends_with(b"still here") {
                    return;
                }
            }
        }
    };
    timeout(secs(10), arrives)
        .await
        .expect("no connection ends");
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

#[tokio::test]
async fn a_session_outlives_a_restart() {
    let port = free_port();
    let worker = Worker::alone(port, &[]);
    let url = worker.url.clone();
    let restart = async move || {
        // Not on this thread: the session would stand still, and end, while others take their turn.
        let again = tokio::task::spawn_blocking(move || worker.again(port, &[]));
        again.await.unwrap()
    };
    shared::a_session_outlives_a_restart(&url, shared::certified, restart).await;
}

#[tokio::test]
async fn it_answers_probes() {
    shared::it_answers_probes(&Worker::shared().url).await;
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
    let closed = format!("(share-used-up: open again on {tomorrow})");
    let all_closed = format!("(relay-used-up: open again on {tomorrow})");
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
    assert!(error.contains(&all_closed), "{error}");
    ping(&mut other, 60).await;
    assert!(ends(&mut other, secs(3)).await);
    // Whose limit it was outlives a sleep, and the account's own goes first: also for a Space that
    // asks only now.
    sleep(secs(15)).await;
    for (key, grant, why) in [
        (key(1), certificate(1, 1), &closed),
        (key(2), device_of(1, 2), &closed),
        (key(6), certificate(1, 6), &closed),
        (key(4), certificate(2, 4), &all_closed),
        (key(7), device_of(4, 7), &all_closed),
    ] {
        let error = raw(url, key, Some(&grant)).await.err().unwrap();
        assert!(error.contains(why), "{error}");
    }

    let taken = operator(url, "accounts", &OPERATOR[13..]).await;
    for (account, messages) in [("", 400), (&"01".repeat(16), 250), (&"02".repeat(16), 150)] {
        let row = format!(r#""account":"{account}","messages":{messages}}}"#);
        assert!(taken.contains(&row), "{row}: {taken}");
    }
    let wrong = operator(url, "accounts", "0123456789abcdef0123456789abcdeF").await;
    assert!(wrong.starts_with("HTTP/1.1 404"), "{wrong}");
}

#[tokio::test]
async fn a_direct_session_outlives_the_end_of_a_day() {
    let worker = Worker::alone(free_port(), &["ACCOUNT_MESSAGES:1000"]);
    let url = &worker.url;
    let use_up = async |_| {
        let mut other = frames(url, key(4), &device_of(1, 4)).await;
        ping(&mut other, 1000).await;
        // It goes through some 200 a second on a busy computer.
        assert!(ends(&mut other, secs(20)).await);
    };
    shared::a_direct_session_outlives_the_relay_that_closes(url, "share-used-up", use_up).await;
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
    answers.lock().unwrap().0 = shared::blocks(7, 9);
    let worker = Worker::alone(free_port(), &[&format!("BLOCK_LIST:{list}")]);
    shared::a_blocked_account_loses_the_relay(&worker.url, &answers, secs(75), secs(70)).await;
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
/// The Worker with a ledger that is late, see there.
const LATE: &str = "../sei-relay/tests/common/late.js";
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

#[tokio::test]
async fn the_last_whole_list_counts() {
    let (list, service) = slow_service(NOTHING, 1, SLOW).await;
    let port = free_port();
    let worker = Worker::alone(port, &[&list]);
    let url = worker.url.clone();
    let restart = async move || {
        service.lock().unwrap().fails = ALL;
        let worker = worker.again(port, &[&list]);
        let url = worker.url.clone();
        (worker, url)
    };
    shared::the_last_whole_list_counts(&url, restart).await;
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
    let more = [LATE, "LATE:2", &*list, OPERATOR, "ACCOUNT_MESSAGES:250"];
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

/// Asks for more than the first messages, so that the ledger is asked once more.
async fn uses_many(space: &mut Socket) {
    for _ in 0..200 {
        space.send(packet(&[4], 9, b"nobody")).await.unwrap();
    }
}

async fn still_reaches(url: &RelayUrl, space: &mut Socket) {
    let mut device = frames(url, key(2), &device_of(1, 2)).await;
    device.send(packet(&[4], 1, b"still here")).await.unwrap();
    let got = frame(space).await.expect("it goes on");
    assert!(got.ends_with(b"still here"));
}

/// The ledger asks every second who is blocked.
async fn is_told(answers: &Answers, number: u64, account: u8) {
    answers.lock().unwrap().0 = shared::blocks(number, account);
    while answers.lock().unwrap().0.is_some() {
        sleep(Duration::from_millis(20)).await;
    }
}

/// The ledger knows where the Space is with account 5.
async fn a_block_still_finds_it(answers: &Answers, space: &mut Socket) {
    is_told(answers, 8, 5).await;
    assert!(ends(space, secs(10)).await);
}

#[tokio::test]
async fn a_late_word_that_an_account_is_blocked_does_not_hit_the_next_one() {
    let (list, answers) = sign_in_service().await;
    let list = format!("BLOCK_LIST:{list}");
    let worker = Worker::alone(free_port(), &[LATE, "QUICK:1", "LATE_BLOCK:1", &list]);
    let url = &worker.url;
    let _old = frames(url, key(1), &certificate(1, 1)).await;
    is_told(&answers, 7, 1).await;
    // The word is on its way for 3.5 seconds.
    let mut space = frames(url, key(1), &certificate(5, 1)).await;
    sleep(secs(5)).await;
    still_reaches(url, &mut space).await;
    a_block_still_finds_it(&answers, &mut space).await;
    let error = raw(url, key(2), Some(&device_of(1, 2))).await.err();
    assert!(error.unwrap().contains("(blocked)"));
}

#[tokio::test]
async fn what_the_account_before_takes_late_does_not_hide_the_next_one() {
    let (list, answers) = sign_in_service().await;
    let list = format!("BLOCK_LIST:{list}");
    // The first login asks twice, because the list has to be read before.
    let worker = Worker::alone(free_port(), &[LATE, "QUICK:1", "LATE:3", &list]);
    let url = &worker.url;
    let mut old = frames(url, key(1), &certificate(1, 1)).await;
    uses_many(&mut old).await;
    sleep(secs(1)).await;
    let mut space = frames(url, key(1), &certificate(5, 1)).await;
    sleep(secs(5)).await;
    still_reaches(url, &mut space).await;
    a_block_still_finds_it(&answers, &mut space).await;
}

/// Two computers can have one Space, signed in with an account each.
#[tokio::test]
async fn a_block_finds_each_account_of_a_space() {
    let (list, answers) = sign_in_service().await;
    let list = format!("BLOCK_LIST:{list}");
    let worker = Worker::alone(free_port(), &[LATE, "QUICK:1", &list]);
    let url = &worker.url;
    let first = frames(url, key(1), &certificate(1, 1)).await;
    let mut space = frames(url, key(1), &certificate(5, 1)).await;
    // The ledger forgets it, and hears of it again.
    drop(first);
    sleep(secs(1)).await;
    let mut first = frames(url, key(1), &certificate(1, 1)).await;
    let mut newest = frames(url, key(1), &certificate(5, 1)).await;
    is_told(&answers, 7, 1).await;
    assert!(ends(&mut first, secs(5)).await);
    still_reaches(url, &mut newest).await;
    is_told(&answers, 8, 5).await;
    assert!(ends(&mut newest, secs(5)).await && ends(&mut space, secs(5)).await);
}

/// Only the newest connection of a Space takes something from the ledger.
#[tokio::test]
async fn a_block_still_finds_an_account_that_took_nothing_for_days() {
    let (list, answers) = sign_in_service().await;
    let list = format!("BLOCK_LIST:{list}");
    let more = [LATE, "QUICK:1", "A_DAY_EVERY:8", &list];
    let worker = Worker::alone(free_port(), &more);
    let url = &worker.url;
    let mut old = frames(url, key(1), &certificate(1, 1)).await;
    let mut newest = frames(url, key(1), &certificate(5, 1)).await;
    // Past midnight twice. A login that midnight comes into would be over.
    for _ in 0..36 {
        newest.send(packet(&[4], 9, b"nobody")).await.unwrap();
        sleep(Duration::from_millis(500)).await;
    }
    is_told(&answers, 7, 1).await;
    assert!(ends(&mut old, secs(5)).await);
    still_reaches(url, &mut newest).await;
    a_block_still_finds_it(&answers, &mut newest).await;
}

/// It left first, and the Space came back with another one while its devices waited.
#[tokio::test]
async fn an_account_that_left_is_forgotten_although_the_space_goes_on_with_another_one() {
    let more = [LATE, "QUICK:1", "A_DAY_EVERY:8", "WHO:1", OPERATOR];
    let worker = Worker::alone(free_port(), &more);
    let url = &worker.url;
    drop(frames(url, key(1), &certificate(1, 1)).await);
    sleep(secs(1)).await;
    let mut space = frames(url, key(1), &certificate(5, 1)).await;
    let who = || operator(url, "accounts", &OPERATOR[13..]);
    let both = who().await;
    assert!(
        both.contains(&"01".repeat(16)) && both.contains(&"05".repeat(16)),
        "{both}"
    );
    for _ in 0..52 {
        space.send(packet(&[4], 9, b"nobody")).await.unwrap();
        sleep(Duration::from_millis(500)).await;
    }
    let one = who().await;
    assert!(
        !one.contains(&"01".repeat(16)) && one.contains(&"05".repeat(16)),
        "{one}"
    );
}

#[tokio::test]
async fn a_block_of_the_account_before_does_not_hit_devices_that_wait_for_the_next_one() {
    let (list, answers) = sign_in_service().await;
    let list = format!("BLOCK_LIST:{list}");
    let worker = Worker::alone(free_port(), &[LATE, "QUICK:1", &list]);
    let url = &worker.url;
    drop(frames(url, key(1), &certificate(1, 1)).await);
    sleep(secs(1)).await;
    let space = frames(url, key(1), &certificate(5, 1)).await;
    let mut device = frames(url, key(2), &device_of(1, 2)).await;
    drop(space);
    sleep(secs(1)).await;
    is_told(&answers, 7, 1).await;
    assert!(!ends(&mut device, secs(3)).await);
    let mut space = frames(url, key(1), &certificate(5, 1)).await;
    device.send(packet(&[4], 1, b"still here")).await.unwrap();
    let got = frame(&mut space).await.expect("it goes on");
    assert!(got.ends_with(b"still here"));
    // The one that it had last counts.
    drop(space);
    sleep(secs(1)).await;
    is_told(&answers, 8, 5).await;
    assert!(ends(&mut device, secs(5)).await);
    let error = raw(url, key(2), Some(&device_of(1, 2))).await.err();
    assert!(error.unwrap().contains("(blocked)"));
}

/// While a new version is rolled out, the two objects may be of different ones.
#[tokio::test]
async fn a_space_of_the_version_before_still_gets_messages() {
    let worker = Worker::alone(free_port(), &[LATE, "BEFORE:1", OPERATOR]);
    let mut space = frames(&worker.url, key(1), &certificate(1, 1)).await;
    uses_many(&mut space).await;
    sleep(secs(1)).await;
    let taken = operator(&worker.url, "accounts", &OPERATOR[13..]).await;
    let row = format!(r#""account":"{}","messages":2250}}"#, "01".repeat(16));
    assert!(taken.contains(&row), "{taken}");
}

#[tokio::test]
async fn a_ledger_of_the_first_version_still_knows_who_is_there() {
    let (list, answers) = sign_in_service().await;
    let list = format!("BLOCK_LIST:{list}");
    let worker = Worker::alone(free_port(), &[LATE, &list]);
    let space = frames(&worker.url, key(1), &certificate(1, 1)).await;
    drop(space);
    let port = free_port();
    let worker = worker.again(port, &[LATE, "OLD:1", "QUICK:1", &list]);
    // Something has to wake it.
    let _another = frames(&worker.url, key(3), &certificate(3, 3)).await;
    is_told(&answers, 7, 1).await;
    sleep(secs(1)).await;
    let why = async |worker: &Worker| {
        let device = raw(&worker.url, key(2), Some(&device_of(1, 2))).await;
        device.err().unwrap()
    };
    assert!(why(&worker).await.contains("(blocked)"));
    // Its devices hear that for an hour.
    let worker = worker.again(free_port(), &[LATE, "AHEAD:3500", &list]);
    assert!(why(&worker).await.contains("(blocked)"));
    let worker = worker.again(free_port(), &[LATE, "AHEAD:3700", &list]);
    let said = why(&worker).await;
    assert!(said.contains("(space-offline)"), "{said}");
}

/// The ledger let it in just before it heard of the block, and that answer is the later one.
#[tokio::test]
async fn a_block_ends_a_login_that_waits_for_its_answer() {
    let (list, answers) = sign_in_service().await;
    let list = format!("BLOCK_LIST:{list}");
    let more = [LATE, "QUICK:1", "LATE:3", "DONE_FIRST:1", OPERATOR, &list];
    let worker = Worker::alone(free_port(), &more);
    let url = &worker.url;
    let _another = frames(url, key(3), &certificate(3, 3)).await;
    let mut space = ask(url, key(1), &certificate(1, 1)).await;
    let its = "01".repeat(16);
    while !operator(url, "accounts", &OPERATOR[13..])
        .await
        .contains(&its)
    {
        sleep(Duration::from_millis(20)).await;
    }
    is_told(&answers, 7, 1).await;
    let said = timeout(secs(10), space.next()).await.unwrap();
    let said = said.unwrap().unwrap().into_data();
    assert_eq!((said[0], &said[said.len() - 7..]), (3, &b"blocked"[..]));
    let mut space = frames(url, key(1), &certificate(5, 1)).await;
    sleep(secs(4)).await;
    still_reaches(url, &mut space).await;
}

#[tokio::test]
async fn a_late_word_that_a_share_is_used_up_does_not_hit_the_next_account() {
    let worker = Worker::alone(free_port(), &[LATE, "LATE:2", "ACCOUNT_MESSAGES:250"]);
    let url = &worker.url;
    let mut old = frames(url, key(1), &certificate(1, 1)).await;
    uses_many(&mut old).await;
    sleep(secs(1)).await;
    let mut space = frames(url, key(1), &certificate(5, 1)).await;
    sleep(secs(5)).await;
    still_reaches(url, &mut space).await;

    // Whose share is used up can sign in with another account on the same day.
    let mut space = frames(url, key(3), &certificate(3, 3)).await;
    uses_many(&mut space).await;
    assert!(ends(&mut space, secs(3)).await);
    assert!(refused(url, 3).await.unwrap().contains("(share-used-up"));
    raw(url, key(3), Some(&certificate(4, 3))).await.unwrap();
}

/// The Space came back after midnight, with the same account.
#[tokio::test]
async fn what_the_ledger_said_yesterday_does_not_count_today() {
    let check = async |answer: &str| {
        let answer = format!("ANSWER:{answer}");
        let more = [LATE, "LATE:2", "DONE_FIRST:1", &answer];
        let worker = Worker::alone(free_port(), &more);
        let url = &worker.url;
        let mut old = frames(url, key(1), &certificate(1, 1)).await;
        uses_many(&mut old).await;
        sleep(secs(1)).await;
        let mut space = frames(url, key(1), &certificate(1, 1)).await;
        sleep(secs(5)).await;
        still_reaches(url, &mut space).await;
    };
    check(r#"{"Taken":{"messages":2000,"day":1}}"#).await;
    check(r#"{"UsedUp":{"until":1,"all":false}}"#).await;

    // The login itself was on its way at midnight.
    let answer = r#"ANSWER:{"Taken":{"messages":250,"day":1}}"#;
    let more = [LATE, "LATE:1", "DONE_FIRST:1", answer];
    let worker = Worker::alone(free_port(), &more);
    let mut space = frames(&worker.url, key(1), &certificate(1, 1)).await;
    still_reaches(&worker.url, &mut space).await;
}
