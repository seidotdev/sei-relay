//! The connections of one Space.
//!
//! The object sleeps between two messages, and its memory does not outlive that. What has to is in
//! the attachment of each connection, which the platform keeps as long as the connection. Only two
//! times are stored: that of the next alarm, and while the Space is away, how long devices may wait.

use crate::{CLAIM, Claim, Key, now, open, relay_url};
use ed25519_dalek::{Signature, VerifyingKey};
use sei_relay_rules::{AROUND, AWAY_SECONDS, Refusal, may_send};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
};
use worker::{
    DurableObject, Env, Request, Response, Result, State, WebSocket, WebSocketIncomingMessage,
    WebSocketPair, durable_object, wasm_bindgen,
};

/// The status that says that the Space is not here.
pub const OFFLINE: u16 = 404;
/// Connections that may be in their login at the same time, and the milliseconds each has for it.
const LOGINS: usize = 8;
const LOGIN_TIME: u64 = 10_000;
/// All connections of a Space. Far below what the platform allows: beyond that it stops the object.
const CONNECTIONS: usize = 1000;
/// The most bytes that a frame has, with its type. `iroh-relay` has the same limit.
const MAX_FRAME: usize = 64 << 10;
/// Bytes that may wait for a receiver that is slow to read, and for all of a Space together.
const MAX_WAITING: u32 = 2 << 20;
const MAX_WAITING_ALL: u32 = 16 << 20;
/// Under this name is stored until when devices may wait, in milliseconds since 1970.
const AWAY: &str = "away";
/// Bytes a second for a Space when the variable makes no sense.
const EGRESS: f64 = 524_288.0;

// Frames, by the number of their type.
const CHALLENGE: u8 = 0;
const LOGIN: u8 = 1;
const WELCOME: u8 = 2;
const DENIED: u8 = 3;
/// 32 bytes with the receiver, one with the congestion bits, and a packet.
const TO_RELAY: u8 = 4;
/// The same with the size of a packet in two more bytes, and any number of packets.
const TO_RELAY_MANY: u8 = 5;
const PING: u8 = 9;
const PONG: u8 = 10;
const STATUS: u8 = 13;
// What a status says.
const HEALTHY: u8 = 0;
const REPLACED: u8 = 1;

/// The attachment of a connection. It has none after its end.
#[derive(Serialize, Deserialize)]
enum Link {
    /// It has not proved its key.
    Stranger {
        #[serde(with = "serde_bytes")]
        challenge: [u8; 16],
        end: u64,
        claim: Claim,
    },
    Member(Member),
}

#[derive(Clone, Serialize, Deserialize)]
struct Member {
    #[serde(with = "serde_bytes")]
    peer: Key,
    #[serde(with = "serde_bytes")]
    space: Key,
    is_space: bool,
    /// Counts up over the connections of a key.
    number: u32,
    end: Option<u64>,
}

impl Link {
    fn of(socket: &WebSocket) -> Option<Self> {
        socket.deserialize_attachment().ok().flatten()
    }

    fn end(&self) -> Option<u64> {
        match self {
            Self::Stranger { end, .. } => Some(*end),
            Self::Member(member) => member.end,
        }
    }
}

struct Seat {
    number: u32,
    socket: WebSocket,
}

/// An allowance that grows every second, up to one second's worth.
struct Bucket {
    rate: f64,
    left: f64,
    at: u64,
}

impl Bucket {
    /// Takes what a frame of `bytes` costs, if there is that much.
    fn take(&mut self, bytes: usize) -> bool {
        if self.rate == 0.0 {
            return true;
        }
        let now = now();
        let grown = self.rate * now.saturating_sub(self.at) as f64 / 1000.0;
        self.left = self.rate.min(self.left + grown);
        self.at = now;
        let cost = (bytes + AROUND) as f64;
        let enough = self.left >= cost;
        if enough {
            self.left -= cost;
        }
        enough
    }
}

#[durable_object]
pub struct Space {
    state: State,
    env: Env,
    /// Who has logged in. The last connection of a key gets what is for it.
    seats: RefCell<HashMap<Key, Vec<Seat>>>,
    /// How many of the connections are the Space itself.
    online: Cell<usize>,
    /// Until when devices may wait for the Space, which is not here.
    away: Cell<Option<u64>>,
    /// What is stored of that, if this object has looked.
    stored: Cell<Option<Option<u64>>>,
    /// How long they may wait, in milliseconds.
    patience: u64,
    /// Somebody came or left since the last look at what is due.
    changed: Cell<bool>,
    egress: RefCell<Bucket>,
    alarm: Cell<Option<u64>>,
}

impl DurableObject for Space {
    fn new(state: State, env: Env) -> Self {
        let number = |name| env.var(name).ok()?.to_string().parse::<u32>().ok();
        let rate = number("SPACE_EGRESS").map_or(EGRESS, f64::from);
        // Only the tests set it.
        let patience = number("AWAY_SECONDS").map_or(AWAY_SECONDS, u64::from) * 1000;
        let mut seats: HashMap<Key, Vec<Seat>> = HashMap::new();
        let mut online = 0;
        for socket in state.get_websockets() {
            if let Some(Link::Member(member)) = Link::of(&socket) {
                online += usize::from(member.is_space);
                seats.entry(member.peer).or_default().push(Seat {
                    number: member.number,
                    socket,
                });
            }
        }
        for seats in seats.values_mut() {
            seats.sort_by_key(|seat| seat.number);
        }
        Self {
            state,
            env,
            seats: seats.into(),
            online: Cell::new(online),
            away: Cell::new(None),
            stored: Cell::new(None),
            patience,
            changed: Cell::new(false),
            egress: RefCell::new(Bucket {
                rate,
                left: rate,
                at: now(),
            }),
            alarm: Cell::new(None),
        }
    }

    /// A new connection, whose grant is good.
    async fn fetch(&self, request: Request) -> Result<Response> {
        let claim = request.headers().get(CLAIM)?.unwrap_or_default();
        let claim: Claim = serde_json::from_str(&claim)?;
        self.look_up().await?;
        // Anybody can make up a Space and sign for it. Nothing is opened or stored for that.
        if !claim.is_space && !self.reachable() {
            return Response::error("", OFFLINE);
        }
        let logins = self.sweep().0;
        if logins >= LOGINS || self.state.get_websockets().len() >= CONNECTIONS {
            return Response::error("", 429);
        }
        let mut challenge = [0; 16];
        getrandom::fill(&mut challenge).map_err(|error| error.to_string())?;
        let WebSocketPair { client, server } = WebSocketPair::new()?;
        self.state.accept_web_socket(&server);
        server.serialize_attachment(Link::Stranger {
            challenge,
            end: now() + LOGIN_TIME,
            claim,
        })?;
        server.send_with_bytes([&[CHALLENGE], &challenge[..]].concat())?;
        self.changed.set(true);
        self.settle().await?;
        open(client)
    }

    async fn websocket_message(
        &self,
        socket: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let WebSocketIncomingMessage::Binary(frame) = message else {
            return Ok(());
        };
        let Some(link) = Link::of(&socket) else {
            return Ok(());
        };
        self.look_up().await?;
        match link {
            link if self.is_over(&link) => self.end(&socket),
            Link::Member(member) => self.pass_on(&socket, &member, frame),
            Link::Stranger {
                challenge, claim, ..
            } => self.log_in(&socket, &challenge, claim, &frame)?,
        }
        self.settle().await
    }

    async fn websocket_close(&self, socket: WebSocket, _: usize, _: String, _: bool) -> Result<()> {
        self.leave(&socket).await
    }

    async fn websocket_error(&self, socket: WebSocket, _: worker::Error) -> Result<()> {
        self.leave(&socket).await
    }

    async fn alarm(&self) -> Result<Response> {
        self.alarm.set(None);
        self.look_up().await?;
        self.changed.set(true);
        self.settle().await?;
        Response::empty()
    }
}

impl Space {
    /// Finds out how long devices may wait, if the Space is away and this object has slept since.
    async fn look_up(&self) -> Result<()> {
        if self.online.get() == 0 && self.stored.get().is_none() {
            let away = self.state.storage().get(AWAY).await?;
            self.stored.set(Some(away));
            self.away.set(away);
        }
        Ok(())
    }

    /// Whether devices may be here: with their Space, or for a while after it left.
    fn reachable(&self) -> bool {
        self.online.get() > 0 || self.away.get().is_some_and(|away| now() < away)
    }

    async fn leave(&self, socket: &WebSocket) -> Result<()> {
        // Before that: this may be the first thing after a sleep.
        self.look_up().await?;
        self.end(socket);
        self.settle().await
    }

    fn is_over(&self, link: &Link) -> bool {
        let waits = matches!(link, Link::Member(member) if !member.is_space);
        link.end().is_some_and(|end| end <= now()) || waits && !self.reachable()
    }

    /// Ends the connections whose time is over. Says how many are in their login, and when the
    /// next one is over.
    fn sweep(&self) -> (usize, Option<u64>) {
        let mut logins = 0;
        let mut next = None;
        for socket in self.state.get_websockets() {
            let Some(link) = Link::of(&socket) else {
                continue;
            };
            if self.is_over(&link) {
                self.end(&socket);
                continue;
            }
            next = earlier(next, link.end());
            logins += usize::from(matches!(link, Link::Stranger { .. }));
        }
        (logins, next)
    }

    /// Does what is due after somebody came or left, stores how long devices may wait, and sets the
    /// alarm for what is due next.
    async fn settle(&self) -> Result<()> {
        if !self.changed.replace(false) {
            return Ok(());
        }
        let (_, next) = self.sweep();
        if !self.reachable() {
            self.away.set(None);
        }
        let storage = self.state.storage();
        let away = self.away.get();
        if self.stored.get().unwrap_or_default() != away {
            self.stored.set(Some(away));
            match away {
                Some(away) => storage.put(AWAY, away).await?,
                None => drop(storage.delete(AWAY).await?),
            }
        }
        let next = earlier(next, away);
        if self.alarm.replace(next) == next {
            return Ok(());
        }
        match next {
            // It takes a number as the distance from now.
            Some(end) => storage.set_alarm(end.saturating_sub(now()) as i64).await,
            None => storage.delete_alarm().await,
        }
    }

    /// The second half of a login: the answer to the challenge.
    fn log_in(
        &self,
        socket: &WebSocket,
        challenge: &[u8; 16],
        claim: Claim,
        frame: &[u8],
    ) -> Result<()> {
        let refuse = |why: &str| {
            deny(socket, why);
            self.end(socket);
            Ok(())
        };
        let Some((peer, signature)) = answer(frame) else {
            self.end(socket);
            return Ok(());
        };
        if !proves(peer, signature, challenge, &relay_url(&self.env)?) {
            return refuse("signature invalid");
        }
        if claim.peer.is_some_and(|named| named != *peer) {
            return refuse(Refusal::BadGrant.code());
        }
        if !claim.is_space && !self.reachable() {
            return refuse(Refusal::SpaceOffline.code());
        }
        let mut all = self.seats.borrow_mut();
        let seats = all.entry(*peer).or_default();
        let before = seats.last();
        let number = before.map_or(0, |seat| seat.number + 1);
        socket.serialize_attachment(Link::Member(Member {
            peer: *peer,
            space: claim.space,
            is_space: claim.is_space,
            number,
            end: claim.end,
        }))?;
        send(socket, &[WELCOME]);
        self.changed.set(true);
        if claim.is_space {
            self.online.set(self.online.get() + 1);
            self.away.set(None);
        }
        // The older one stays open, and gets its place back when this one leaves. Closed, it would
        // come back at once, and the two would take turns.
        if let Some(seat) = before {
            send(&seat.socket, &[STATUS, REPLACED]);
        }
        seats.push(Seat {
            number,
            socket: socket.clone(),
        });
        Ok(())
    }

    fn pass_on(&self, socket: &WebSocket, from: &Member, mut frame: Vec<u8>) {
        let only = (!from.is_space).then_some(&from.space);
        // A type of two bytes or more is dropped. Whatever else makes no sense ends the connection.
        match (frame.first(), frame.len()) {
            (Some(0x40..), ..=MAX_FRAME) => {}
            (Some(&PING), 9) => {
                frame[0] = PONG;
                // It counts, but nobody loses a connection because a pong is missing.
                self.egress.borrow_mut().take(frame.len());
                send(socket, &frame);
            }
            (Some(&PONG), 9) => {}
            (Some(&TO_RELAY), 34..=MAX_FRAME) | (Some(&TO_RELAY_MANY), 36..=MAX_FRAME) => {
                if !may_send(only, &frame) {
                    return;
                }
                let seats = self.seats.borrow();
                let to = frame.get(1..33).and_then(|to| seats.get(to));
                let Some(to) = to.and_then(|seats| seats.last()) else {
                    return;
                };
                // Late packets are of no use, and the memory of an object is small.
                let waiting = |seat: &Seat| seat.socket.as_ref().buffered_amount();
                let waits = waiting(to);
                if waits > MAX_WAITING
                    || waits > 0
                        && seats.values().flatten().map(waiting).sum::<u32>() > MAX_WAITING_ALL
                    || !self.egress.borrow_mut().take(frame.len())
                {
                    return;
                }
                // The same frame from the relay has a type two higher, and names the sender.
                frame[0] += 2;
                frame[1..33].copy_from_slice(&from.peer);
                send(&to.socket, &frame);
            }
            _ => self.end(socket),
        }
    }

    /// Ends a connection. What it was goes with its attachment, so a second call does nothing.
    fn end(&self, socket: &WebSocket) {
        if let Some(Link::Member(member)) = Link::of(socket) {
            let mut all = self.seats.borrow_mut();
            if let Some(seats) = all.get_mut(&member.peer) {
                let last = seats.last().map(|seat| seat.number);
                seats.retain(|seat| seat.number != member.number);
                match seats.last() {
                    Some(seat) if last == Some(member.number) => {
                        send(&seat.socket, &[STATUS, HEALTHY]);
                    }
                    Some(_) => {}
                    None => drop(all.remove(&member.peer)),
                }
            }
            if member.is_space {
                self.online.set(self.online.get() - 1);
                if self.online.get() == 0 {
                    self.away.set(Some(now() + self.patience));
                }
            }
        }
        self.changed.set(true);
        // Both fail only when it has gone already.
        socket.serialize_attachment(()).ok();
        socket.close(Some(1000), Some("")).ok();
    }
}

fn earlier(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.into_iter().chain(b).min()
}

/// Whoever is about to leave cannot get a frame any more. That is no error.
fn send(socket: &WebSocket, frame: &[u8]) {
    socket.send_with_bytes(frame).ok();
}

/// Tells a client why it does not get in. `why` has less than 128 bytes, so its length is one byte.
pub fn deny(socket: &WebSocket, why: &str) {
    send(
        socket,
        &[&[DENIED, why.len() as u8], why.as_bytes()].concat(),
    );
    socket.close(Some(1000), Some("")).ok();
}

/// The key and the signature in the answer to a challenge: the type, 32 bytes, the length of the
/// signature and its 64 bytes.
fn answer(frame: &[u8]) -> Option<(&Key, &[u8; 64])> {
    let (&[kind], rest) = frame.split_first_chunk()?;
    let (peer, rest) = rest.split_first_chunk()?;
    let (&[length], signature) = rest.split_first_chunk()?;
    (kind == LOGIN && length == 64).then_some((peer, signature.try_into().ok()?))
}

/// What a client signs is derived from the challenge and the address that it dialed.
fn proves(peer: &Key, signature: &[u8; 64], challenge: &[u8; 16], relay_url: &str) -> bool {
    let mut signed = blake3::Hasher::new_derive_key("iroh-relay handshake v3 challenge signature");
    signed.update(challenge).update(relay_url.as_bytes());
    let Ok(key) = VerifyingKey::from_bytes(peer) else {
        return false;
    };
    let signature = Signature::from_bytes(signature);
    // Strict: a plain check accepts signatures that anybody can make for some weak keys.
    key.verify_strict(signed.finalize().as_bytes(), &signature)
        .is_ok()
}
