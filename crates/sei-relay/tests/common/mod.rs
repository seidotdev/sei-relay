//! Real endpoints and the real program.

use futures_util::{SinkExt, StreamExt};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr, Watcher,
    endpoint::{Connection, PortmapperConfig, presets},
};
use iroh_relay::{
    client::{Client, ClientBuilder},
    http::ProtocolVersion,
    protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg},
    tls::{CaTlsConfig, default_provider},
};
use rustls::pki_types::CertificateDer;
use sei_relay_grant::{SigningKey, device_grant, space_certificate};
use std::{
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex, atomic::AtomicU64},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    time::timeout,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{self, Message, client::IntoClientRequest},
};

pub const ALPN: &[u8] = b"test/1";

pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Made-up keys. The same bytes are an iroh key and a signing key, as in a Space.
pub fn key(n: u8) -> SecretKey {
    SecretKey::from_bytes(&[n; 32])
}

pub fn signing(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub fn id(n: u8) -> EndpointId {
    key(n).public()
}

/// The sign-in service has key 250 here, with number 1.
pub fn certificate(account: u8, space: u8) -> String {
    space_certificate(&signing(250), 1, &[account; 16], id(space).as_bytes())
}

pub fn account_key() -> String {
    let key = signing(250).verifying_key().to_bytes();
    format!("1:{}", data_encoding::HEXLOWER.encode(&key))
}

pub fn device_of(space: u8, device: u8) -> String {
    device_grant(&signing(space), id(device).as_bytes())
}

/// Below the ones that the system hands out: it could give one of those to a connection before the
/// program that is to listen there starts.
pub fn free_port() -> u16 {
    use std::hash::{BuildHasher, RandomState};
    loop {
        let port = 10_000 + (RandomState::new().hash_one(0) % 20_000) as u16;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

pub struct Program {
    pub ready: serde_json::Value,
    pub output: Arc<Mutex<String>>,
    child: Child,
}

impl Program {
    pub async fn start(args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sei-relay"))
            .args(args)
            // Even somebody who asks for everything must not get what is private.
            .env("RUST_LOG", "trace")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let output = Arc::new(Mutex::new(String::new()));
        let (send, ready) = tokio::sync::oneshot::channel();
        let out = child.stdout.take().unwrap();
        tokio::spawn(collect(out, output.clone(), Some(send)));
        tokio::spawn(collect(child.stderr.take().unwrap(), output.clone(), None));
        let ready = timeout(secs(20), ready).await.unwrap();
        let ready = ready.unwrap_or_else(|_| panic!("no start: {}", output.lock().unwrap()));
        Self {
            ready: serde_json::from_str(&ready).unwrap(),
            output,
            child,
        }
    }

    pub async fn stop(mut self) {
        let pid = self.child.id().unwrap().to_string();
        Command::new("sh")
            .args(["-c", "kill -TERM $0", &pid])
            .status()
            .await
            .unwrap();
        let status = timeout(secs(5), self.child.wait()).await.unwrap().unwrap();
        assert!(
            status.success(),
            "{status}: {}",
            self.output.lock().unwrap()
        );
    }

    /// One of the totals.
    pub async fn total(&self, name: &str) -> u64 {
        let text = self.totals().await;
        let line = text.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap_or_else(|| panic!("no {name} in {text}"))
            .trim()
            .parse()
            .unwrap()
    }

    pub async fn totals(&self) -> String {
        self.page("/metrics").await
    }

    /// What only the operator sees.
    pub async fn page(&self, path: &str) -> String {
        http(self.ready["metricsAddr"].as_str().unwrap(), &get(path)).await
    }
}

async fn collect(
    from: impl AsyncRead + Unpin,
    to: Arc<Mutex<String>>,
    mut first: Option<tokio::sync::oneshot::Sender<String>>,
) {
    let mut lines = BufReader::new(from).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        *to.lock().unwrap() += &format!("{line}\n");
        if let Some(first) = first.take() {
            first.send(line).ok();
        }
    }
}

/// A plain relay on a port of its own, with more arguments.
pub async fn plain(more: &[&str]) -> (Program, RelayUrl) {
    let url = format!("http://127.0.0.1:{}", free_port());
    let mut args = vec![
        "--url",
        &url,
        "--http",
        &url[7..],
        "--metrics",
        "127.0.0.1:0",
    ];
    args.extend(more);
    (Program::start(&args).await, url.parse().unwrap())
}

/// One that wants accounts, and has no line for the month unless `more` says so.
pub async fn with_accounts(state: &Path, more: &[&str]) -> (Program, RelayUrl) {
    let key = account_key();
    let mut args = vec!["--account-key", &key, "--state", state.to_str().unwrap()];
    if !more.contains(&"--month-egress") {
        args.extend(["--month-egress", "0"]);
    }
    args.extend(more);
    plain(&args).await
}

fn trust(root: Option<CertificateDer<'static>>) -> CaTlsConfig {
    root.map_or_else(CaTlsConfig::embedded, |root| {
        CaTlsConfig::custom_roots([root])
    })
}

/// A connection to the relay without the rest of an endpoint: it shows what the relay itself does.
pub async fn raw(url: &RelayUrl, key: SecretKey, grant: Option<&str>) -> Result<Client, String> {
    let tls = trust(None).client_config(default_provider()).unwrap();
    let mut builder = ClientBuilder::new(url.clone(), key, iroh::dns::DnsResolver::new())
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3);
    if let Some(grant) = grant {
        builder = builder.auth_token(grant.to_owned());
    }
    let connected = timeout(secs(5), builder.connect())
        .await
        .map_err(|_| "no answer")?;
    connected.map_err(|error| format!("{error:#}"))
}

pub type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A connection that has not logged in.
pub async fn knock(url: &RelayUrl, grant: &str) -> Result<Socket, tungstenite::Error> {
    knock_with(url, Some(grant)).await
}

pub async fn knock_with(url: &RelayUrl, grant: Option<&str>) -> Result<Socket, tungstenite::Error> {
    let token = grant.map(|grant| format!("?token={grant}"));
    let mut request = format!("{url}relay{}", token.unwrap_or_default())
        .replace("http", "ws")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        ProtocolVersion::V3.to_str().parse().unwrap(),
    );
    Ok(tokio_tungstenite::connect_async(request).await?.0)
}

/// The answer to a challenge: whose key it is, and a signature `by` a key.
pub fn login(url: &RelayUrl, challenge: &[u8], who: EndpointId, by: &SecretKey) -> Message {
    let mut signed = blake3::Hasher::new_derive_key("iroh-relay handshake v3 challenge signature");
    signed
        .update(&challenge[1..])
        .update(url.as_str().as_bytes());
    let signature = by.sign(signed.finalize().as_bytes()).to_bytes();
    Message::binary([&[1], &who.as_bytes()[..], &[64], &signature].concat())
}

/// One that has said who it is, and has no answer yet.
pub async fn ask(url: &RelayUrl, key: SecretKey, grant: &str) -> Socket {
    let mut socket = knock(url, grant).await.unwrap();
    let challenge = socket.next().await.unwrap().unwrap().into_data();
    let answer = login(url, &challenge, key.public(), &key);
    socket.send(answer).await.unwrap();
    socket
}

/// Like `raw` with nothing in between: what is sent and received here are the frames themselves.
pub async fn frames(url: &RelayUrl, key: SecretKey, grant: &str) -> Socket {
    let mut socket = ask(url, key, grant).await;
    let confirmed = socket.next().await.unwrap().unwrap().into_data();
    assert_eq!(confirmed[..], [2]);
    socket
}

/// The frame that asks the relay to pass something on.
pub fn packet(kind: &[u8], to: u8, data: &[u8]) -> Message {
    Message::binary([kind, id(to).as_bytes(), &[0], data].concat())
}

/// The next frame, or `None` when nothing comes for a while.
pub async fn frame(socket: &mut Socket) -> Option<Vec<u8>> {
    let next = timeout(Duration::from_millis(700), socket.next()).await;
    Some(next.ok()??.ok()?.into_data().to_vec())
}

/// Whether the relay ends this connection within `time`.
pub async fn ends(socket: &mut Socket, time: Duration) -> bool {
    let end = async { while !matches!(socket.next().await, None | Some(Ok(Message::Close(_)))) {} };
    timeout(time, end).await.is_ok()
}

pub async fn ping(socket: &mut Socket, times: usize) {
    for _ in 0..times {
        socket
            .send(Message::binary(&b"\x0912345678"[..]))
            .await
            .ok();
    }
}

pub async fn send(from: &mut Client, to: EndpointId, data: &[u8]) {
    let datagrams = Datagrams::from(data);
    from.send(ClientToRelayMsg::Datagrams {
        dst_endpoint_id: to,
        datagrams,
    })
    .await
    .unwrap();
}

/// The next packet, or `None` when nothing comes for a while.
pub async fn receive(client: &mut Client) -> Option<(EndpointId, Vec<u8>)> {
    let packet = async {
        while let Some(Ok(message)) = client.next().await {
            if let RelayToClientMsg::Datagrams {
                remote_endpoint_id,
                datagrams,
            } = message
            {
                return Some((remote_endpoint_id, datagrams.contents.to_vec()));
            }
        }
        None
    };
    timeout(Duration::from_millis(700), packet)
        .await
        .ok()
        .flatten()
}

/// Waits until the relay ends the connection.
pub async fn ended(client: &mut Client) {
    let end = async { while let Some(Ok(_)) = client.next().await {} };
    timeout(secs(15), end)
        .await
        .expect("the relay should have ended this connection");
}

pub struct Net<'a> {
    pub relay: &'a RelayUrl,
    pub grant: Option<String>,
    /// Not even an address on the same computer.
    pub relay_only: bool,
    pub root: Option<CertificateDer<'static>>,
}

pub fn over<'a>(relay: &'a RelayUrl, grant: Option<String>) -> Net<'a> {
    Net {
        relay,
        grant,
        relay_only: true,
        root: None,
    }
}

pub async fn endpoint(key: SecretKey, net: Net<'_>) -> Endpoint {
    let mut relay = RelayConfig::new(net.relay.clone(), None);
    if let Some(grant) = net.grant {
        relay = relay.with_auth_token(grant);
    }
    let map: RelayMap = [relay].into_iter().collect();
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Custom(map))
        .min_relay_protocol_version(iroh::RelayProtocolVersion::V3)
        .portmapper_config(PortmapperConfig::Disabled)
        .ca_tls_config(trust(net.root));
    if net.relay_only {
        builder = builder.clear_ip_transports();
    }
    builder.bind().await.unwrap()
}

pub async fn online(endpoint: &Endpoint) {
    if timeout(secs(10), endpoint.online()).await.is_err() {
        panic!(
            "should get on the relay: {:?}",
            endpoint.home_relay_status().get()
        );
    }
}

/// Why the relay does not let this endpoint in.
pub async fn denied(endpoint: &Endpoint) -> String {
    let reason = async {
        loop {
            let status = endpoint.home_relay_status().get();
            if let Some(reason) = status.iter().find_map(|relay| relay.auth_denied_reason()) {
                return reason.to_owned();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(secs(10), reason)
        .await
        .expect("the relay should refuse this")
}

/// Answers `E` with the same bytes and `D` with bytes without end.
pub fn serve(endpoint: Endpoint) {
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                    tokio::spawn(async move {
                        let mut kind = [0];
                        receive.read_exact(&mut kind).await.ok();
                        if kind == *b"E" {
                            let text = receive.read_to_end(1000).await.unwrap_or_default();
                            send.write_all(&text).await.ok();
                            send.finish().ok();
                            send.stopped().await.ok();
                        } else {
                            while send.write_all(&[7; 64 << 10]).await.is_ok() {}
                        }
                    });
                }
            });
        }
    });
}

pub async fn space(n: u8, net: Net<'_>) -> Endpoint {
    let endpoint = endpoint(key(n), net).await;
    online(&endpoint).await;
    serve(endpoint.clone());
    endpoint
}

/// Reaches a Space through the relay alone.
pub async fn dial(from: &Endpoint, space: u8, relay: &RelayUrl) -> Option<Connection> {
    let addr = EndpointAddr::new(id(space)).with_addrs([TransportAddr::Relay(relay.clone())]);
    let connection = timeout(secs(5), from.connect(addr, ALPN)).await.ok()?;
    Some(connection.unwrap())
}

pub async fn echo(connection: &Connection) -> bool {
    let answer = async {
        let (mut send, mut receive) = connection.open_bi().await.ok()?;
        send.write_all(b"Ehello").await.ok()?;
        send.finish().ok()?;
        receive.read_to_end(1000).await.ok()
    };
    timeout(secs(10), answer).await.ok().flatten().as_deref() == Some(b"hello")
}

pub fn download(connection: Connection, got: Arc<AtomicU64>) {
    tokio::spawn(async move {
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        send.write_all(b"D").await.unwrap();
        let mut buffer = vec![0; 64 << 10];
        while let Ok(Some(n)) = receive.read(&mut buffer).await {
            got.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    });
}

pub fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
}

/// Sends a request and reads until the relay ends the connection.
pub async fn http(addr: &str, request: &str) -> String {
    use tokio::io::AsyncWriteExt;
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(request.as_bytes()).await.ok();
    let mut answer = vec![];
    timeout(secs(15), tcp.read_to_end(&mut answer))
        .await
        .unwrap()
        .ok();
    String::from_utf8_lossy(&answer).into_owned()
}

/// What it says once, and what it was asked.
pub type Answers = Arc<Mutex<(Option<String>, Vec<String>)>>;

/// Stands in for the sign-in service: gives `.0` as an answer once, and notes what was asked.
pub async fn sign_in_service() -> (String, Answers) {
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
