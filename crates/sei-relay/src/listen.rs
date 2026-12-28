/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 * Source: https://github.com/apache/maka/blob/aefb39758f375844f7e1596a45becc546d7fd380/platform/remote-transport/src/server.rs
 * Modified by Sei.
 */

//! Sockets, TLS and HTTP, and what has to happen every now and then.

use crate::{
    Args, Result,
    blocked::BlockList,
    limits::{Slot, Sources, lock},
    log,
    month::Meter,
    relay::{self, Refusal, Relay},
    share::Shares,
};
use axum::{
    Router,
    extract::{
        ConnectInfo, FromRequestParts, Request, State, connect_info::Connected,
        ws::WebSocketUpgrade,
    },
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{ACCESS_CONTROL_ALLOW_ORIGIN, CONNECTION},
    },
    middleware::map_response,
    response::{IntoResponse, Response},
    routing::get,
    serve::IncomingStream,
};
use ipnet::IpNet;
use iroh_relay::{
    http::ProtocolVersion,
    server::{QuicConfig, RelayUrls, Server as IrohServer, ServerConfig},
    tls::default_provider,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::mpsc,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, Sleep, interval, sleep, sleep_until, timeout},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::either::Either;

const MONTH_LINE: u64 = 9_000_000_000_000;
const ACCOUNT_EGRESS: u32 = 512 << 10;
const IP_EGRESS: u32 = 2 << 20;

struct RelayTls {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl RelayTls {
    fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self> {
        let chain =
            CertificateDer::pem_slice_iter(cert).collect::<std::result::Result<Vec<_>, _>>()?;
        if chain.is_empty() {
            return Err("relay certificate PEM contains no certificates".into());
        }
        Ok(Self {
            chain,
            key: PrivateKeyDer::from_pem_slice(key)?,
        })
    }

    fn config(
        &self,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<rustls::ServerConfig> {
        Ok(
            rustls::ServerConfig::builder_with_provider(default_provider())
                .with_protocol_versions(versions)?
                .with_no_client_auth()
                .with_single_cert(self.chain.clone(), self.key.clone_key())?,
        )
    }
}

pub struct Server {
    relay: Arc<Relay>,
    http_addr: Option<SocketAddr>,
    https_addr: Option<SocketAddr>,
    metrics_addr: Option<SocketAddr>,
    quic: Option<IrohServer>,
    listeners: JoinSet<()>,
    tasks: JoinSet<()>,
    meter: Option<Arc<std::sync::Mutex<Meter>>>,
}

impl Server {
    pub async fn start(args: Args) -> Result<Self> {
        if let Some(state) = &args.state {
            std::fs::create_dir_all(state)?;
        }
        let shares = args.state.as_ref().map(|state| state.join("day.json"));
        let relay = Arc::new(Relay::new(
            RelayUrls::new(args.urls.clone())?,
            args.account_keys.clone(),
            args.allowed_spaces.iter().copied().collect(),
            args.limit(args.account_egress, ACCOUNT_EGRESS),
            Shares::open(shares, args.account_messages)?,
            Sources::new(
                args.ip_connections,
                args.ip_logins,
                args.limit(args.ip_egress, IP_EGRESS),
            ),
        ));
        if args.account_keys.is_empty() && args.allowed_spaces.is_empty() {
            log("WARNING: every Space may use this relay. --allow-space limits it to yours");
        }
        let mut tasks = JoinSet::new();

        match (&args.block_list, &args.state) {
            (Some(url), Some(state)) => {
                let mut list = BlockList::open(url.clone(), state)?;
                let every = Duration::from_secs(args.block_list_every);
                // A list that was read once is good enough to start with, even when nobody is on it:
                // a restart has to be quick, also without the sign-in service.
                if list.read() == 0 {
                    let pulled = list.pull().await;
                    pulled.map_err(|error| format!("cannot read the block list: {error}"))?;
                }
                relay.block_list_read.store(list.read(), Relaxed);
                relay.block(list.accounts()?);
                tasks.spawn({
                    let relay = relay.clone();
                    async move {
                        loop {
                            if let Err(error) = pull(&relay, &mut list).await {
                                log(format!("ALARM: {error}"));
                            }
                            sleep(every).await;
                        }
                    }
                });
            }
            _ if !args.account_keys.is_empty() => {
                log("WARNING: without --block-list no account can be blocked");
            }
            _ => {}
        }

        let line = args.limit(args.month_egress, MONTH_LINE);
        let meter = match &args.state {
            _ if line == 0 => None,
            None => return Err("--month-egress needs --state".into()),
            Some(state) => {
                let mut meter = Meter::open(state, args.month_interface.clone(), line)?;
                let (bytes, reopens) = meter.read()?;
                relay.month(bytes, reopens);
                Some(Arc::new(std::sync::Mutex::new(meter)))
            }
        };
        tasks.spawn(every_second(relay.clone(), meter.clone()));

        let tls = match (&args.tls_cert, &args.tls_key) {
            (Some(cert), Some(key)) => Some(RelayTls::from_pem(&read(cert)?, &read(key)?)?),
            _ => None,
        };
        let mut listeners = JoinSet::new();
        let app = App {
            relay: relay.clone(),
            trusted_proxies: args.trusted_proxies.clone().into(),
        };
        let time = Duration::from_secs(args.login_seconds);
        let mut http_addr = None;
        if let Some(addr) = args.http {
            let tcp = bind(addr)?;
            http_addr = Some(tcp.local_addr()?);
            listeners.spawn(serve_listener(tcp, None, app.clone(), time));
        }
        let mut https_addr = None;
        let mut quic = None;
        if let Some(tls) = &tls {
            if let Some(addr) = args.https {
                let mut config = tls.config(&[&rustls::version::TLS13, &rustls::version::TLS12])?;
                config.alpn_protocols = vec![b"http/1.1".to_vec()];
                let tcp = bind(addr)?;
                https_addr = Some(tcp.local_addr()?);
                let acceptor = TlsAcceptor::from(Arc::new(config));
                listeners.spawn(serve_listener(tcp, Some(acceptor), app, time));
            }
            if let Some(addr) = args.quic() {
                // The server of iroh with only its address discovery switched on.
                let mut discovery = QuicConfig::new(addr);
                discovery.server_config = Some(tls.config(&[&rustls::version::TLS13])?);
                let mut config = ServerConfig::default();
                config.quic = Some(discovery);
                let server = IrohServer::spawn(config).await;
                quic = Some(
                    server.map_err(|error| format!("cannot listen on UDP {addr}: {error:#}"))?,
                );
            }
        }
        let mut metrics_addr = None;
        if let Some(addr) = args.metrics {
            let tcp = bind(addr)?;
            metrics_addr = Some(tcp.local_addr()?);
            let (relay, named) = (relay.clone(), relay.clone());
            let router = Router::new()
                .route("/metrics", get(|| async move { relay.totals() }))
                .route("/accounts", get(|| async move { named.accounts() }));
            tasks.spawn(async move { axum::serve(tcp, router).await.unwrap_or_default() });
        }
        Ok(Self {
            relay,
            http_addr,
            https_addr,
            metrics_addr,
            quic,
            listeners,
            tasks,
            meter,
        })
    }

    /// The line that says that the relay runs, and where.
    pub fn ready(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "ready",
            "httpAddr": self.http_addr,
            "httpsAddr": self.https_addr,
            "quicAddr": self.quic.as_ref().and_then(IrohServer::quic_addr),
            "metricsAddr": self.metrics_addr,
        })
    }

    /// Takes no new connections, gives the open ones `drain` to end, and ends the rest.
    pub async fn stop(mut self, drain: Duration) -> Result<()> {
        self.listeners.shutdown().await;
        let relay = self.relay.clone();
        let empty = || async {
            while relay.connections() > 0 {
                sleep(Duration::from_millis(20)).await;
            }
        };
        if timeout(drain, empty()).await.is_err() {
            self.relay.end_all();
            timeout(Duration::from_secs(1), empty()).await.ok();
        }
        self.tasks.shutdown().await;
        if let Some(quic) = self.quic {
            quic.shutdown().await?;
        }
        self.relay.shares.close()?;
        if let Some(meter) = self.meter {
            let mut meter = lock(&meter);
            meter.read()?;
            meter.save()?;
        }
        Ok(())
    }
}

fn read(file: &Path) -> Result<Vec<u8>> {
    std::fs::read(file).map_err(|error| format!("{}: {error}", file.display()).into())
}

fn bind(addr: SocketAddr) -> Result<TcpListener> {
    let listen = || {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }?;
        // So that a new relay can take the place of an old one at once.
        socket.set_reuseaddr(true)?;
        socket.bind(addr)?;
        socket.listen(4096)
    };
    listen().map_err(|error: std::io::Error| format!("cannot listen on {addr}: {error}").into())
}

/// Brings the block list up to date. Without an answer the old one stays in force.
async fn pull(relay: &Relay, list: &mut BlockList) -> Result<()> {
    if let Err(error) = list.pull().await {
        log(format!(
            "ALARM: cannot read the block list, the old one stays: {error}"
        ));
    }
    relay.block_list_read.store(list.read(), Relaxed);
    relay.block(list.accounts()?);
    Ok(())
}

async fn every_second(relay: Arc<Relay>, meter: Option<Arc<std::sync::Mutex<Meter>>>) {
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut second = 0;
    loop {
        tick.tick().await;
        second = (second + 1) % 60;
        relay.sweep();
        if second == 0
            && let Err(error) = relay.shares.save()
        {
            log(format!(
                "ALARM: cannot keep what each account used today: {error}"
            ));
        }
        let Some(meter) = &meter else { continue };
        let mut meter = lock(meter);
        let mut look = || {
            let (bytes, reopens) = meter.read()?;
            relay.month(bytes, reopens);
            // After a crash the counter of the interface still has what is missing here.
            if second == 0 { meter.save() } else { Ok(()) }
        };
        if let Err(error) = look()
            && second == 0
        {
            log(format!(
                "ALARM: cannot keep the traffic of the month: {error}"
            ));
        }
    }
}

/// Who is at the other end of a connection.
#[derive(Clone)]
struct Peer {
    /// `None` for a proxy: it stands for many.
    slot: Option<Arc<Slot>>,
    logged_in: Arc<AtomicBool>,
}

// axum wants this for its own log. The address must not get into any.
impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Peer")
    }
}

#[derive(Clone)]
struct App {
    relay: Arc<Relay>,
    trusted_proxies: Arc<[IpNet]>,
}

async fn serve_listener(listener: TcpListener, tls: Option<TlsAcceptor>, app: App, time: Duration) {
    let (send, ready) = mpsc::channel(64);
    let router = Router::new()
        .route("/relay", get(upgrade))
        // An endpoint does not use a relay that does not answer this.
        .route(
            "/ping",
            get(|| async { [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")] }),
        )
        .route("/healthz", get(|| async { "ok" }))
        .layer(map_response(once))
        .with_state(app.clone())
        .into_make_service_with_connect_info::<Peer>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        axum::serve(Incoming { ready }, router)
            .await
            .unwrap_or_default()
    });
    loop {
        tokio::select! {
            Some(_) = tasks.join_next() => {}
            accepted = listener.accept() => {
                let Ok((stream, from)) = accepted else {
                    // Out of file descriptors, for example: trying again at once does not help.
                    sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let ip = from.ip().to_canonical();
                let slot = if app.trusted_proxies.iter().any(|net| net.contains(&ip)) {
                    None
                } else {
                    let Some(slot) = app.relay.sources.enter(ip) else {
                        app.relay.count(Refusal::TooManyConnections);
                        continue;
                    };
                    Some(Arc::new(slot))
                };
                let peer = Peer { slot, logged_in: Arc::default() };
                stream.set_nodelay(true).ok();
                let stream = Timed {
                    stream,
                    logged_in: peer.logged_in.clone(),
                    end: Box::pin(sleep_until(Instant::now() + time)),
                };
                let (tls, send) = (tls.clone(), send.clone());
                tasks.spawn(async move {
                    let stream = match tls {
                        None => Either::Left(stream),
                        Some(tls) => match tls.accept(stream).await {
                            Ok(stream) => Either::Right(stream),
                            Err(_) => return,
                        },
                    };
                    send.send((stream, peer)).await.ok();
                });
            }
        }
    }
}

/// Hands connections to axum after their TLS handshake, so that a slow one holds up nobody.
struct Incoming {
    ready: mpsc::Receiver<(Stream, Peer)>,
}

type Stream = Either<Timed, TlsStream<Timed>>;

impl axum::serve::Listener for Incoming {
    type Io = Stream;
    type Addr = Peer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(ready) => ready,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Peer> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

impl Connected<IncomingStream<'_, Incoming>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Incoming>) -> Self {
        stream.remote_addr().clone()
    }
}

/// A connection that ends at a set time unless it has logged in. TLS, HTTP and login all happen
/// inside, so one clock is enough for a peer that stalls in any of them.
struct Timed {
    stream: TcpStream,
    logged_in: Arc<AtomicBool>,
    end: Pin<Box<Sleep>>,
}

impl Timed {
    fn check(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        if !self.logged_in.load(Relaxed) && self.end.as_mut().poll(cx).is_ready() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

impl AsyncRead for Timed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Timed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// One answer for each connection. Nothing else limits what is sent before a login, and the number
/// of connections is limited.
async fn once(mut response: Response) -> Response {
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        let close = HeaderValue::from_static("close");
        response.headers_mut().insert(CONNECTION, close);
    }
    response
}

/// The address of who is behind a proxy: the last one, because the proxy added that itself.
fn forwarded(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all("x-forwarded-for").iter().next_back()?;
    last.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
}

async fn upgrade(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    request: Request,
) -> Response {
    let relay = app.relay;
    let (mut parts, _) = request.into_parts();
    let slot = match peer.slot {
        Some(slot) => slot,
        None => {
            let Some(ip) = forwarded(&parts.headers) else {
                return (
                    StatusCode::BAD_REQUEST,
                    "the proxy must send X-Forwarded-For",
                )
                    .into_response();
            };
            let Some(slot) = relay.sources.enter(ip) else {
                relay.count(Refusal::TooManyConnections);
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            };
            Arc::new(slot)
        }
    };
    let Ok(ws) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let ws = ws
        .protocols([ProtocolVersion::V3.to_str()])
        // The default of 128 KiB each is most of the memory of a quiet connection.
        .read_buffer_size(8 << 10)
        .write_buffer_size(0)
        .max_message_size(1 << 20)
        .max_frame_size(1 << 20);
    // axum upgrades a client that knows only older versions all the same. With those, one relay
    // can pass a login on to another.
    if ws.selected_protocol().is_none() {
        relay.count(Refusal::OldProtocol);
        return StatusCode::BAD_REQUEST.into_response();
    }
    ws.on_upgrade(move |socket| {
        relay::serve(relay, socket, parts, slot, move || {
            peer.logged_in.store(true, Relaxed)
        })
    })
}
