//! The connections of one Space.
//!
//! The object sleeps between two messages, and its memory does not outlive that. What has to is in
//! the attachment of each connection, which the platform keeps as long as the connection. The only
//! thing that is stored is the time of the next alarm.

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

/// Connections that may be in their login at the same time, and the milliseconds each has for it.
const LOGINS: usize = 8;
const LOGIN_TIME: u64 = 10_000;
/// All connections of a Space. Far below what the platform allows: beyond that it stops the object.
const CONNECTIONS: usize = 1000;
/// The most bytes that a frame has, with its type. `iroh-relay` has the same limit.
const MAX_FRAME: usize = 64 << 10;
/// Bytes that may wait for a receiver that is slow to read.
const MAX_WAITING: u32 = 2 << 20;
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
    is_space: bool,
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
    /// When the Space itself left, if this object remembers.
    left: Cell<Option<u64>>,
    egress: RefCell<Bucket>,
    alarm: Cell<Option<u64>>,
}

impl DurableObject for Space {
    fn new(state: State, env: Env) -> Self {
        let rate = env.var("SPACE_EGRESS").ok();
        let rate = rate.and_then(|rate| rate.to_string().parse::<u32>().ok());
        let rate = rate.map_or(EGRESS, f64::from);
        let mut seats: HashMap<Key, Vec<Seat>> = HashMap::new();
        for socket in state.get_websockets() {
            if let Some(Link::Member(member)) = Link::of(&socket) {
                seats.entry(member.peer).or_default().push(Seat {
                    number: member.number,
                    is_space: member.is_space,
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
            left: Cell::new(None),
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
        let (logins, _) = self.sweep();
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
        self.wake_in_time().await?;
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
        match Link::of(&socket) {
            Some(link) if link.end().is_some_and(|end| end <= now()) => self.end(&socket),
            Some(Link::Member(member)) => {
                self.pass_on(&socket, &member, frame);
                return Ok(());
            }
            Some(Link::Stranger {
                challenge, claim, ..
            }) => self.log_in(&socket, &challenge, claim, &frame)?,
            None => return Ok(()),
        }
        self.wake_in_time().await
    }

    async fn websocket_close(&self, socket: WebSocket, _: usize, _: String, _: bool) -> Result<()> {
        self.end(&socket);
        self.wake_in_time().await
    }

    async fn websocket_error(&self, socket: WebSocket, _: worker::Error) -> Result<()> {
        self.end(&socket);
        self.wake_in_time().await
    }

    async fn alarm(&self) -> Result<Response> {
        self.alarm.set(None);
        self.wake_in_time().await?;
        Response::empty()
    }
}

impl Space {
    /// Ends the connections whose time is over. Says how many are in their login, and when the
    /// next one is over.
    fn sweep(&self) -> (usize, Option<u64>) {
        let now = now();
        let mut logins = 0;
        let mut next: Option<u64> = None;
        for socket in self.state.get_websockets() {
            let Some(link) = Link::of(&socket) else {
                continue;
            };
            match link.end() {
                Some(end) if end <= now => {
                    self.end(&socket);
                    continue;
                }
                Some(end) => next = Some(next.map_or(end, |next| next.min(end))),
                None => {}
            }
            logins += usize::from(matches!(link, Link::Stranger { .. }));
        }
        (logins, next)
    }

    async fn wake_in_time(&self) -> Result<()> {
        let (_, next) = self.sweep();
        if self.alarm.replace(next) == next {
            return Ok(());
        }
        let storage = self.state.storage();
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
        if !claim.is_space && !self.reachable(&claim.space) {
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
        // The older one stays open, and gets its place back when this one leaves. Closed, it would
        // come back at once, and the two would take turns.
        if let Some(seat) = before {
            send(&seat.socket, &[STATUS, REPLACED]);
        }
        seats.push(Seat {
            number,
            is_space: claim.is_space,
            socket: socket.clone(),
        });
        Ok(())
    }

    /// Devices may wait for their Space. The object forgets when it left if it falls asleep, and
    /// then they have to try again.
    fn reachable(&self, space: &Key) -> bool {
        let seats = self.seats.borrow();
        let here = seats
            .get(space)
            .is_some_and(|seats| seats.iter().any(|seat| seat.is_space));
        here || (self.left.get()).is_some_and(|left| now() < left + AWAY_SECONDS * 1000)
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
                if to.socket.as_ref().buffered_amount() > MAX_WAITING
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
                self.left.set(Some(now()));
            }
        }
        // Both fail only when it has gone already.
        socket.serialize_attachment(()).ok();
        socket.close(Some(1000), Some("")).ok();
    }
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
