/*
 * Copyright 2025 N0, INC.
 * The part that joins axum and iroh-relay is used under the MIT License, see NOTICE and LICENSE.
 * Source: https://github.com/n0-computer/iroh/blob/21eba9a79aacee3542db5ca2e820c8414e36f26f/iroh-relay/tests/relay_axum.rs
 * Modified by Sei.
 */

//! Who gets in, whom they reach, and how fast.
//!
//! Every Space has a table of connections of its own, so that a device reaches the Space that
//! vouched for it and nobody else.

use crate::{
    limits::{Bucket, SharedBucket, Slot, Sources, lock},
    log,
    month::today,
    share::{Account, Share, Shares},
};
use axum::extract::ws::{Message, WebSocket};
use bytes::Bytes;
use iroh_base::EndpointId;
use iroh_relay::{
    ExportKeyingMaterial, KeyCache,
    http::{CLIENT_AUTH_HEADER, ProtocolVersion},
    protos::{handshake, streams::StreamError},
    server::{
        Access, ClientRequest, Metrics, OnDisconnectGuard, RelayUrls, client::Config,
        clients::Clients, streams::RelayedStream,
    },
};
use n0_error::{AnyError, anyerr};
use n0_future::{Sink, Stream};
use sei_relay_grant::{Verified, VerifyingKey, verify};
pub use sei_relay_rules::Refusal;
use sei_relay_rules::{
    AROUND, AWAY_SECONDS, BLOCKED_SECONDS, Refusal::*, may_send, provisional_left,
};
use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, Sleep, sleep_until, timeout_at};
use tokio_util::sync::CancellationToken;

const AWAY: Duration = Duration::from_secs(AWAY_SECONDS);
const BLOCKED: Duration = Duration::from_secs(BLOCKED_SECONDS);

/// Frames that may wait for one receiver. More of them only make everything of an account later,
/// and take memory for receivers that do not read.
const QUEUE: usize = 16;

/// How long a write may take. That includes the wait for the allowance of the account, which all
/// its connections share: too short, and many busy devices would cut each other off.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    Account(Account),
    /// There are no accounts here.
    Space(EndpointId),
}

/// One Space and everybody it vouched for.
struct Space {
    id: EndpointId,
    owner: Owner,
    clients: Clients,
    egress: Option<SharedBucket>,
    /// What went out for its owner. All Spaces of an account share it.
    sent: Arc<AtomicU64>,
    /// What its account may send today.
    share: Option<Share>,
    /// Ends every connection of the table.
    closed: CancellationToken,
    presence: Mutex<Presence>,
}

struct Presence {
    /// Connections of the Space itself.
    online: usize,
    left: Instant,
}

impl Space {
    fn reachable(&self) -> bool {
        let presence = lock(&self.presence);
        presence.online > 0 || presence.left.elapsed() < AWAY
    }

    fn is_used_up(&self) -> bool {
        self.share.as_ref().is_some_and(|share| share.is_used_up())
    }
}

/// An admitted connection. Dropped with it.
struct Seat {
    space: Arc<Space>,
    is_space: bool,
    /// When a provisional grant ends.
    until: Option<Instant>,
}

impl Seat {
    fn new(space: Arc<Space>, is_space: bool, until: Option<Instant>) -> Self {
        if is_space {
            lock(&space.presence).online += 1;
        }
        Self {
            space,
            is_space,
            until,
        }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        if self.is_space {
            let mut presence = lock(&self.space.presence);
            presence.online -= 1;
            presence.left = Instant::now();
        }
    }
}

#[derive(Default)]
struct State {
    spaces: HashMap<EndpointId, Arc<Space>>,
    blocked: HashSet<Account>,
    /// Those that came with one of these accounts. Their devices hear that until then.
    blocked_spaces: HashMap<EndpointId, (Account, Instant)>,
    /// The line for the month is reached. The day on which the relay opens again.
    reopens: Option<String>,
}

pub struct Relay {
    urls: RelayUrls,
    account_keys: Vec<(u8, VerifyingKey)>,
    allowed: HashSet<EndpointId>,
    account_egress: u32,
    pub shares: Arc<Shares>,
    pub sources: Sources,
    keys: KeyCache,
    metrics: Arc<Metrics>,
    refused: [AtomicU64; Refusal::ALL.len()],
    pub month_bytes: AtomicU64,
    /// Seconds since 1970. 0 without a block list, or when none was ever read.
    pub block_list_read: AtomicU64,
    state: Mutex<State>,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl Relay {
    pub fn new(
        urls: RelayUrls,
        account_keys: Vec<(u8, VerifyingKey)>,
        allowed: HashSet<EndpointId>,
        account_egress: u32,
        shares: Arc<Shares>,
        sources: Sources,
    ) -> Self {
        Self {
            urls,
            account_keys,
            allowed,
            account_egress,
            shares,
            sources,
            keys: KeyCache::new(1 << 16),
            metrics: Arc::default(),
            refused: Default::default(),
            month_bytes: AtomicU64::new(0),
            block_list_read: AtomicU64::new(0),
            state: Mutex::default(),
        }
    }

    pub fn count(&self, refusal: Refusal) {
        self.refused[refusal as usize].fetch_add(1, Relaxed);
    }

    /// Decides about `peer`, whose key the handshake has proved.
    fn admit(&self, peer: EndpointId, grant: Option<&str>) -> Result<Seat, Refusal> {
        let now = now();
        let verified = grant
            .map(|grant| verify(grant, peer.as_bytes(), now, &self.account_keys))
            .transpose()?;
        // Without a grant it is a Space: only a Space may do without one.
        let id = match &verified {
            None | Some(Verified::Space { .. }) => peer,
            Some(Verified::Device { space } | Verified::Provisional { space, .. }) => {
                EndpointId::from_bytes(space).map_err(|_| BadGrant)?
            }
        };
        let mut state = lock(&self.state);
        if !self.allowed.is_empty() && !self.allowed.contains(&id) {
            return Err(NotAllowed);
        }
        // What is so for this account goes first: a client may try another relay when this one is
        // closed for all.
        let closed = state.reopens.is_some();
        let open = || if closed { Err(RelayUsedUp) } else { Ok(()) };
        let owner = match verified {
            Some(Verified::Space { account }) if state.blocked.contains(&account) => {
                // It can be here with another account, and this is an old copy of it.
                if !state.spaces.contains_key(&id) {
                    note(&mut state.blocked_spaces, id, account);
                }
                return Err(Blocked);
            }
            Some(Verified::Space { account }) if self.shares.of(account).is_used_up() => {
                return Err(ShareUsedUp);
            }
            Some(Verified::Space { account }) => Owner::Account(account),
            None if !self.account_keys.is_empty() => return Err(SignInNeeded),
            None => Owner::Space(id),
            Some(Verified::Device { .. } | Verified::Provisional { .. }) => {
                let is_blocked = |(account, until): &(Account, Instant)| {
                    Instant::now() < *until && state.blocked.contains(account)
                };
                if state.blocked_spaces.get(&id).is_some_and(is_blocked) {
                    return Err(Blocked);
                }
                let space = state.spaces.get(&id);
                if space.is_some_and(|space| space.is_used_up()) {
                    return Err(ShareUsedUp);
                }
                open()?;
                let is_open = |space: &&Arc<Space>| !space.closed.is_cancelled();
                let space = space.filter(is_open).filter(|space| space.reachable());
                let space = space.ok_or(SpaceOffline)?.clone();
                let until = match verified {
                    Some(Verified::Provisional { expires_at, .. }) => {
                        let left = provisional_left(now, expires_at);
                        Some(Instant::now() + Duration::from_secs(left))
                    }
                    _ => None,
                };
                return Ok(Seat::new(space, false, until));
            }
        };
        open()?;
        if let Some(space) = state.spaces.get(&id) {
            if space.owner == owner && !space.closed.is_cancelled() {
                return Ok(Seat::new(space.clone(), true, None));
            }
            // It signed in with another account. What the old one paid for ends.
            space.closed.cancel();
        }
        // All Spaces of an account share its allowance. A Space logs in rarely enough to look
        // through all of them.
        let shared = state.spaces.values().find(|space| space.owner == owner);
        let space = Arc::new(Space {
            id,
            owner,
            clients: Clients::default(),
            sent: shared.map(|space| space.sent.clone()).unwrap_or_default(),
            egress: match shared {
                Some(space) => space.egress.clone(),
                None => Bucket::egress(self.account_egress),
            },
            share: match owner {
                Owner::Account(account) => Some(self.shares.of(account)),
                Owner::Space(_) => None,
            },
            closed: CancellationToken::new(),
            presence: Mutex::new(Presence {
                online: 0,
                left: Instant::now(),
            }),
        });
        state.blocked_spaces.remove(&id);
        state.spaces.insert(id, space.clone());
        Ok(Seat::new(space, true, None))
    }

    /// Ends every connection of these accounts and lets them in no more.
    pub fn block(&self, accounts: HashSet<Account>) {
        let mut state = lock(&self.state);
        let State {
            spaces,
            blocked_spaces,
            ..
        } = &mut *state;
        spaces.retain(|id, space| match space.owner {
            Owner::Account(account) if accounts.contains(&account) => {
                space.closed.cancel();
                note(blocked_spaces, *id, account);
                false
            }
            _ => true,
        });
        state.blocked = accounts;
    }

    /// Closes at the line for the month, and opens again in the next one.
    pub fn month(&self, bytes: u64, reopens: Option<String>) {
        self.month_bytes.store(bytes, Relaxed);
        let mut state = lock(&self.state);
        if state.reopens.is_some() != reopens.is_some() {
            log(match &reopens {
                Some(day) => {
                    format!("ALARM: closed until {day}: the traffic of the month is used up")
                }
                None => "a new month: open again".into(),
            });
        }
        if reopens.is_some() {
            state.end_all();
        }
        state.reopens = reopens;
    }

    pub fn end_all(&self) {
        lock(&self.state).end_all();
    }

    /// Forgets the Spaces that have been away for too long, and sends their waiting devices off.
    pub fn sweep(&self) {
        let mut state = lock(&self.state);
        state
            .blocked_spaces
            .retain(|_, (_, until)| Instant::now() < *until);
        state.spaces.retain(|_, space| {
            // Its devices shall hear why they do not get in.
            if space.is_used_up() {
                space.closed.cancel();
                return true;
            }
            let stays = space.reachable();
            if !stays {
                space.closed.cancel();
            }
            stays
        });
        drop(state);
        self.sources.sweep();
    }

    pub fn connections(&self) -> u64 {
        // This order: one that ends in between must not make it negative.
        let ended = self.metrics.disconnects.get();
        self.metrics.accepts.get() - ended
    }

    /// For the operator, who must find the account that harms the others: the bytes sent for each
    /// one that is here now, the most first, and its messages of today. It names accounts, so it
    /// never goes into a log.
    pub fn accounts(&self) -> String {
        let mut accounts: Vec<_> = {
            let state = lock(&self.state);
            let sent = state.spaces.values().filter_map(|space| match space.owner {
                Owner::Account(account) => {
                    let messages = space.share.as_ref().map_or(0, |share| share.used());
                    Some((account, (space.sent.load(Relaxed), messages)))
                }
                Owner::Space(_) => None,
            });
            sent.collect::<HashMap<_, _>>().into_iter().collect()
        };
        accounts.sort_by_key(|(_, sent)| std::cmp::Reverse(*sent));
        let line = |(account, (sent, messages)): (Account, (u64, u64))| {
            format!(
                "{} {sent} {messages}\n",
                data_encoding::HEXLOWER.encode(&account)
            )
        };
        accounts.into_iter().map(line).collect()
    }

    /// Totals in the text format of Prometheus.
    pub fn totals(&self) -> String {
        let mut text = String::new();
        let mut line = |name: &str, value: u64| writeln!(text, "sei_relay_{name} {value}").unwrap();
        let (spaces, open) = {
            let state = lock(&self.state);
            (state.spaces.len(), state.reopens.is_none())
        };
        line("open", open.into());
        line("connections", self.connections());
        line("spaces", spaces as u64);
        line("month_sent_bytes", self.month_bytes.load(Relaxed));
        line("relayed_bytes_total", self.metrics.bytes_sent.get());
        line(
            "dropped_packets_total",
            self.metrics.send_packets_dropped_recipient_queue.get(),
        );
        let read = self.block_list_read.load(Relaxed);
        if read > 0 {
            line("block_list_age_seconds", now().saturating_sub(read));
        }
        for refusal in Refusal::ALL {
            let name = format!("refused_total{{reason=\"{}\"}}", refusal.code());
            line(&name, self.refused[refusal as usize].load(Relaxed));
        }
        text
    }
}

/// The first time counts: whoever comes again does not make it longer.
fn note(all: &mut HashMap<EndpointId, (Account, Instant)>, id: EndpointId, account: Account) {
    let now = Instant::now();
    let new = (account, now + BLOCKED);
    let known = all.entry(id).or_insert(new);
    if known.0 != account || known.1 <= now {
        *known = new;
    }
}

impl State {
    fn end_all(&mut self) {
        self.spaces.retain(|_, space| {
            space.closed.cancel();
            space.is_used_up()
        });
    }
}

/// Runs the login of one connection and hands it to the table of its Space. `logged_in` lifts the
/// time limit for that.
pub async fn serve(
    relay: Arc<Relay>,
    socket: WebSocket,
    parts: axum::http::request::Parts,
    slot: Arc<Slot>,
    logged_in: impl FnOnce(),
) {
    let auth = parts.headers.get(CLIENT_AUTH_HEADER).cloned();
    let mut io = Link {
        socket,
        only: None,
        egress: [None, slot.egress()],
        wait: None,
        over: Box::pin(std::future::pending()),
        ended: false,
        _slot: slot,
        seat: None,
    };
    let proven = match handshake::serverside_url_bound(&mut io, auth, &relay.urls).await {
        Ok(proven) => proven,
        Err(handshake::Error::ServerDeniedAuth { .. }) => return relay.count(WrongKeyOrUrl),
        Err(_) => return relay.count(LoginFailed),
    };
    let peer = proven.client_key;
    // Never print this request: it holds the grant.
    let grant = ClientRequest::new(peer, ProtocolVersion::V3, parts).auth_token();
    let seat = match relay.admit(peer, grant.as_deref()) {
        Ok(seat) => seat,
        Err(refusal) => {
            relay.count(refusal);
            let mut reason = refusal.code().to_owned();
            let day = match refusal {
                RelayUsedUp => lock(&relay.state).reopens.clone(),
                ShareUsedUp => today().next_day().map(|day| day.to_string()),
                _ => None,
            };
            if let Some(day) = day {
                reason = format!("{reason}: open again on {day}");
            }
            // An error either way: that it is refused, or that it has already gone.
            let _ = proven
                .authorize_if(
                    Access::Deny {
                        reason: Some(reason),
                    },
                    &mut io,
                )
                .await;
            return;
        }
    };
    if proven.authorize_if(Access::Allow, &mut io).await.is_err() {
        return relay.count(LoginFailed);
    }
    let space = seat.space.clone();
    io.only = (!seat.is_space).then_some(space.id);
    io.egress[0] = space.egress.clone();
    let (closed, until) = (space.closed.clone(), seat.until);
    io.over = Box::pin(async move {
        match until {
            Some(until) => drop(timeout_at(until, closed.cancelled()).await),
            None => closed.cancelled().await,
        }
    });
    io.seat = Some(seat);
    let stream = RelayedStream::new(io, relay.keys.clone());
    let mut config = Config::new(OnDisconnectGuard::empty(peer), stream, ProtocolVersion::V3);
    config.write_timeout = WRITE_TIMEOUT;
    config.channel_capacity = QUEUE;
    space.clients.register(config, relay.metrics.clone());
    logged_in();
}

/// Joins a WebSocket of axum to iroh-relay. It drops what is for somebody else, waits when an
/// allowance is used up, and ends when its connection has to.
struct Link {
    socket: WebSocket,
    /// The only receiver that this connection may send to.
    only: Option<EndpointId>,
    /// The allowances of its account and of its source address.
    egress: [Option<SharedBucket>; 2],
    wait: Option<Pin<Box<Sleep>>>,
    over: Pin<Box<dyn Future<Output = ()> + Send>>,
    ended: bool,
    _slot: Arc<Slot>,
    seat: Option<Seat>,
}

impl Link {
    fn poll_over(&mut self, cx: &mut Context<'_>) -> bool {
        self.ended = self.ended || self.over.as_mut().poll(cx).is_ready();
        self.ended
    }

    /// Counts one message for the account. Says whether it may still send it.
    fn takes_one(&mut self) -> bool {
        let share = self
            .seat
            .as_ref()
            .and_then(|seat| seat.space.share.as_ref());
        self.ended = share.is_some_and(|share| !share.take());
        !self.ended
    }

    /// Every step of a write asks this first, so that a receiver that does not read cannot hold
    /// back the end of its connection.
    fn check_over(&mut self, cx: &mut Context<'_>) -> Result<(), StreamError> {
        if self.poll_over(cx) {
            return Err(anyerr!("the relay ended this connection"));
        }
        Ok(())
    }

    /// A frame of `bytes` goes out now. What it owes delays the next one of this connection.
    fn charge(&mut self, bytes: usize) {
        let until = (self.egress.iter().flatten())
            .filter_map(|bucket| lock(bucket).charge(bytes + AROUND))
            .max();
        if let Some(seat) = &self.seat {
            let bytes = (bytes + AROUND) as u64;
            seat.space.sent.fetch_add(bytes, Relaxed);
        }
        self.wait = until.map(|until| Box::pin(sleep_until(until)));
    }
}

impl Stream for Link {
    type Item = Result<Bytes, StreamError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.poll_over(cx) {
            return Poll::Ready(None);
        }
        loop {
            let next = ready!(Pin::new(&mut self.socket).poll_next(cx));
            if matches!(next, Some(Ok(Message::Binary(_)))) && !self.takes_one() {
                return Poll::Ready(None);
            }
            return Poll::Ready(match next {
                Some(Ok(Message::Binary(frame)))
                    if may_send(self.only.as_ref().map(EndpointId::as_bytes), &frame) =>
                {
                    Some(Ok(frame))
                }
                // It is answered inside the WebSocket, which waits for no allowance. A browser may
                // send one when its network changes. Whoever sends more than its share is done.
                Some(Ok(Message::Ping(data))) => {
                    self.charge(data.len());
                    if self.wait.is_none() {
                        continue;
                    }
                    None
                }
                Some(Ok(Message::Close(_))) | None => None,
                Some(Ok(_)) => continue,
                Some(Err(error)) => Some(Err(AnyError::from_std(error))),
            });
        }
    }
}

impl Sink<Bytes> for Link {
    type Error = StreamError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        self.check_over(cx)?;
        if let Some(wait) = &mut self.wait {
            ready!(wait.as_mut().poll(cx));
            self.wait = None;
        }
        Pin::new(&mut self.socket)
            .poll_ready(cx)
            .map_err(AnyError::from_std)
    }

    fn start_send(mut self: Pin<&mut Self>, frame: Bytes) -> Result<(), StreamError> {
        self.charge(frame.len());
        Pin::new(&mut self.socket)
            .start_send(Message::Binary(frame))
            .map_err(AnyError::from_std)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        self.check_over(cx)?;
        Pin::new(&mut self.socket)
            .poll_flush(cx)
            .map_err(AnyError::from_std)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        Pin::new(&mut self.socket)
            .poll_close(cx)
            .map_err(AnyError::from_std)
    }
}

// axum does not give access to the TLS session, so a login takes one more round trip.
impl ExportKeyingMaterial for Link {
    fn export_keying_material<T: AsMut<[u8]>>(
        &self,
        _: T,
        _: &[u8],
        _: Option<&[u8]>,
    ) -> Option<T> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sei_relay_grant::{SigningKey, device_grant, provisional_grant, space_certificate};
    use tokio::time::advance;

    /// Through a socket this would take ten minutes.
    #[tokio::test(start_paused = true)]
    async fn devices_may_wait_ten_minutes_for_their_space() {
        let key = |byte| SigningKey::from_bytes(&[byte; 32]);
        let id = |byte| EndpointId::from_bytes(&key(byte).verifying_key().to_bytes()).unwrap();
        let (space, device) = (id(1), id(2));
        let grant = device_grant(&key(1), device.as_bytes());
        let relay_of = |keys: &[(u8, VerifyingKey)]| {
            Relay::new(
                RelayUrls::new(["https://relay.example".parse().unwrap()]).unwrap(),
                keys.to_vec(),
                HashSet::new(),
                0,
                Shares::open(None, 0).unwrap(),
                Sources::new(0, 0, 0),
            )
        };
        let relay = relay_of(&[]);
        let admit = || relay.admit(device, Some(&grant));

        assert_eq!(
            admit().err(),
            Some(SpaceOffline),
            "before the Space has been here"
        );
        let online = relay.admit(space, None).unwrap();
        advance(2 * AWAY).await;
        relay.sweep();
        assert!(admit().is_ok(), "while the Space is here");
        drop(online);
        advance(Duration::from_secs(599)).await;
        relay.sweep();
        let waiting = admit().unwrap();
        advance(Duration::from_secs(1)).await;
        assert_eq!(admit().err(), Some(SpaceOffline));
        assert!(!waiting.space.closed.is_cancelled());
        relay.sweep();
        assert!(
            waiting.space.closed.is_cancelled(),
            "whoever waited is sent off"
        );

        // For an hour they hear that its account is blocked, however often it comes back.
        let account = [7; 16];
        let certificate = space_certificate(&key(250), 1, &account, space.as_bytes());
        let blocks = relay_of(&[(1, key(250).verifying_key())]);
        let _online = blocks.admit(space, Some(&certificate)).unwrap();
        blocks.block(HashSet::from([account]));
        let hears = || blocks.admit(device, Some(&grant)).err();
        advance(Duration::from_secs(3599)).await;
        assert_eq!(hears(), Some(Blocked));
        assert!(blocks.admit(space, Some(&certificate)).is_err());
        advance(Duration::from_secs(1)).await;
        assert_eq!(hears(), Some(SpaceOffline));
        blocks.sweep();
        assert!(lock(&blocks.state).blocked_spaces.is_empty());

        // Whatever end a link names, it is of use for five minutes.
        let _online = relay.admit(space, None).unwrap();
        let forever = provisional_grant(&key(1), u64::MAX);
        let until = relay.admit(device, Some(&forever)).unwrap().until.unwrap();
        assert_eq!(until - Instant::now(), Duration::from_secs(300));
    }
}
