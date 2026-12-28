//! The connections of one Space.
//!
//! The object sleeps between two messages, and its memory does not outlive that. What has to is in
//! the attachment of each connection, which the platform keeps as long as the connection. Only
//! this is stored: the time of the next alarm, and while the Space is away, until when, why and which
//! account it had last.
//!
//! Every message costs something, so the Space takes some from the ledger before anybody may send.
//! One connection holds what is left, and it is lost with that connection.

use crate::{
    CLAIM, Claim, Key,
    ledger::{self, Answer, DAY, Left, Take, used_up},
    now, open, relay_url,
};
use ed25519_dalek::{Signature, VerifyingKey};
use sei_relay_rules::{AROUND, AWAY_SECONDS, BLOCKED_SECONDS, Refusal, may_send};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap},
};
use worker::{
    DurableObject, Env, Request, Response, Result, State, WebSocket, WebSocketIncomingMessage,
    WebSocketPair, durable_object, wasm_bindgen,
};

/// The status that goes with the reason why a client does not get in.
pub const REFUSED: u16 = 404;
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
/// Messages that a Space takes at first, and then each time when fewer than `LOW` are left. The first
/// are fewer, because a connection that breaks loses them.
const FIRST: u32 = 250;
const NEXT: u32 = 2000;
const LOW: u32 = 100;
/// Messages that a device may send while its Space, which pays for them, is away.
const ALONE: u32 = 100;
/// Milliseconds between two questions to a ledger that does not answer.
const PAUSE: u64 = 5000;
/// Under this name is stored how long the Space is away.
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
    /// It has, and waits for what the ledger says.
    Asking {
        end: u64,
        account: String,
    },
    Member(Member),
}

#[derive(Clone, Serialize, Deserialize)]
struct Member {
    #[serde(with = "serde_bytes")]
    peer: Key,
    #[serde(with = "serde_bytes")]
    space: Key,
    /// Only a Space has one.
    account: Option<String>,
    /// Messages that may still come: to a Space for everybody here, to a device while it is alone.
    left: u32,
    /// The day of the ledger that they are from.
    day: u64,
    /// Counts up over the connections of a key.
    number: u32,
    end: Option<u64>,
}

/// Until when the Space is away, in milliseconds since 1970, and why.
#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
struct Away {
    until: u64,
    /// The account that it had last.
    #[serde(default)]
    account: Option<[u8; 16]>,
    /// Nobody gets in before that. Otherwise devices may wait for the Space.
    used_up: bool,
    /// Because the relay has nothing left for anybody. One that was stored without this counts as if
    /// only the account had nothing.
    #[serde(default)]
    all: bool,
    /// Its account is blocked. It can come back with another one.
    #[serde(default)]
    blocked: bool,
}

impl Away {
    fn used_up(until: u64, all: bool) -> Self {
        Self {
            until,
            used_up: true,
            all,
            ..Self::default()
        }
    }

    fn blocked() -> Self {
        Self {
            until: now() + BLOCKED_SECONDS * 1000,
            blocked: true,
            ..Self::default()
        }
    }
}

impl Link {
    fn of(socket: &WebSocket) -> Option<Self> {
        socket.deserialize_attachment().ok().flatten()
    }

    fn end(&self) -> Option<u64> {
        match self {
            Self::Stranger { end, .. } | Self::Asking { end, .. } => Some(*end),
            Self::Member(member) => member.end,
        }
    }
}

struct Seat {
    member: Member,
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
    away: Cell<Option<Away>>,
    /// What is stored of that, if this object has looked.
    stored: Cell<Option<Option<Away>>>,
    /// How long they may wait, in milliseconds.
    patience: u64,
    /// The Space asks the ledger, or may not ask before this time.
    asking: Cell<bool>,
    not_before: Cell<u64>,
    /// Somebody came or left since the last look at what is due.
    changed: Cell<bool>,
    /// Accounts that a connection of the Space had, of which the ledger has not heard.
    gone: RefCell<Vec<String>>,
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
                online += usize::from(member.account.is_some());
                let seats = seats.entry(member.peer).or_default();
                seats.push(Seat { member, socket });
            }
        }
        for seats in seats.values_mut() {
            seats.sort_by_key(|seat| seat.member.number);
        }
        Self {
            state,
            env,
            seats: seats.into(),
            online: Cell::new(online),
            away: Cell::new(None),
            stored: Cell::new(None),
            patience,
            asking: Cell::new(false),
            not_before: Cell::new(0),
            changed: Cell::new(false),
            gone: RefCell::default(),
            egress: RefCell::new(Bucket {
                rate,
                left: rate,
                at: now(),
            }),
            alarm: Cell::new(None),
        }
    }

    /// A new connection, whose grant is good. Or the ledger says that all have to go.
    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let path = request.path();
        if path == "/end" || path == "/block" {
            self.look_up().await?;
            match &*path {
                "/end" => self.end_all(),
                _ => self.end_of(&request.text().await?, Away::blocked()),
            }
            self.settle().await?;
            return Response::ok("");
        }
        let claim = request.headers().get(CLAIM)?.unwrap_or_default();
        let claim: Claim = serde_json::from_str(&claim)?;
        self.look_up().await?;
        // Anybody can make up a Space and sign for it. Nothing is opened or stored for that.
        if let Some(why) = self.refusal(&claim) {
            return Response::error(why, REFUSED);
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
            Link::Asking { .. } => self.end(&socket),
            Link::Member(member) => {
                if self.pay(&member) {
                    self.pass_on(&socket, &member, frame);
                } else if self.online.get() == 0 {
                    self.end(&socket);
                }
                self.renew(&member.space).await;
            }
            Link::Stranger {
                challenge, claim, ..
            } => self.log_in(&socket, &challenge, claim, &frame).await?,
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
        let waits = |away: Away| !away.used_up && !away.blocked && now() < away.until;
        self.online.get() > 0 || self.away.get().is_some_and(waits)
    }

    /// Why somebody with this grant does not get in, if that is known without the ledger.
    fn refusal(&self, claim: &Claim) -> Option<String> {
        match self.away.get() {
            // Another account may have something left.
            Some(away)
                if away.used_up && now() < away.until && (away.all || claim.account.is_none()) =>
            {
                Some(used_up(away.until, away.all))
            }
            Some(away) if away.blocked && now() < away.until && claim.account.is_none() => {
                Some(Refusal::Blocked.code().into())
            }
            _ if claim.account.is_some() || self.reachable() => None,
            _ => Some(Refusal::SpaceOffline.code().into()),
        }
    }

    /// Takes one message from what is left. Says whether there was one.
    fn pay(&self, from: &Member) -> bool {
        let mut all = self.seats.borrow_mut();
        let seat = if self.online.get() > 0 {
            let seats = all.get_mut(&from.space);
            seats.and_then(|seats| seats.iter_mut().rfind(|seat| seat.member.account.is_some()))
        } else {
            let seats = all.get_mut(&from.peer);
            seats.and_then(|seats| {
                seats
                    .iter_mut()
                    .find(|seat| seat.member.number == from.number)
            })
        };
        let Some(Seat { member, socket }) = seat else {
            return false;
        };
        let over = member.account.is_some() && member.day != now() / DAY;
        if member.left == 0 || over {
            return false;
        }
        member.left -= 1;
        // Each time, because the object may sleep after any message.
        socket
            .serialize_attachment(Link::Member(member.clone()))
            .is_ok()
    }

    async fn take(&self, account: String, messages: u32, until: Option<u64>) -> Result<Answer> {
        let object = self.state.id().to_string();
        let take = Take {
            account,
            object,
            here: self.accounts(),
            messages,
            until,
        };
        let take = serde_json::to_string(&take)?;
        let mut answer = ledger::ask(ledger::stub(&self.env)?, "take", Some(&take)).await?;
        answer.json().await
    }

    /// Takes more from the ledger when little is left. Messages go on while it asks.
    async fn renew(&self, space: &Key) {
        let holder = |all: &mut HashMap<Key, Vec<Seat>>, more: Option<(u32, u64, &str)>| {
            let seats = all.get_mut(space)?;
            let Seat { member, socket } = seats
                .iter_mut()
                .rfind(|seat| seat.member.account.is_some())?;
            if member.day != now() / DAY {
                member.left = 0;
            }
            // Another connection of the Space can have come while the ledger was asked, with another
            // account or on another day.
            if let Some((messages, day, account)) = more
                && member.account.as_deref() == Some(account)
                && day == now() / DAY
            {
                member.left += messages;
                member.day = day;
                let link = Link::Member(member.clone());
                socket.serialize_attachment(link).ok();
            }
            Some((member.account.clone()?, member.left))
        };
        let Some((account, left)) = holder(&mut self.seats.borrow_mut(), None) else {
            return;
        };
        if left >= LOW || now() < self.not_before.get() || self.asking.replace(true) {
            return;
        }
        let answer = self.take(account.clone(), NEXT, None).await;
        self.asking.set(false);
        match answer {
            Ok(Answer::Taken { messages, day }) => {
                let more = Some((messages, day, &*account));
                holder(&mut self.seats.borrow_mut(), more);
            }
            Ok(Answer::UsedUp { until, .. }) if until <= now() => {}
            Ok(Answer::UsedUp { until, all }) => {
                self.end_of(&account, Away::used_up(until, all));
            }
            Ok(Answer::Refused(_)) => self.end_of(&account, Away::blocked()),
            // The next message does.
            Ok(Answer::AskAgain) => {}
            Err(error) => {
                worker::console_error!("the ledger does not answer: {error}");
                self.not_before.set(now() + PAUSE);
            }
        }
    }

    fn end_all(&self) {
        for socket in self.state.get_websockets() {
            self.end(&socket);
        }
        self.away.set(None);
        self.changed.set(true);
    }

    /// Ends what the Space has here with this account. Without another one it is `away` then, and so
    /// its devices go too. Whoever is in a login with another account goes on.
    fn end_of(&self, account: &str, away: Away) {
        let before = self.away.get();
        for socket in self.state.get_websockets() {
            match Link::of(&socket) {
                Some(Link::Member(member)) if member.account.as_deref() == Some(account) => {
                    self.end(&socket);
                }
                // The ledger may have let it in before it heard of the block.
                Some(Link::Asking { account: its, .. }) if away.blocked && its == account => {
                    deny(&socket, Refusal::Blocked.code());
                    self.end(&socket);
                }
                _ => {}
            }
        }
        let account = raw(account);
        let had_another =
            |last: Away| now() < last.until && last.account.is_some_and(|its| Some(its) != account);
        // Its devices wait for it with the account that it had last.
        if self.online.get() > 0 || !away.all && self.away.get().is_some_and(had_another) {
            return;
        }
        let away = Away { account, ..away };
        for socket in self.state.get_websockets() {
            if matches!(Link::of(&socket), Some(Link::Member(_))) {
                self.end(&socket);
            }
        }
        // The first time counts: whoever comes again does not make it longer.
        let said = before.filter(|old| old.blocked && away.blocked && now() < old.until);
        self.away.set(Some(said.unwrap_or(away)));
        self.changed.set(true);
    }

    async fn leave(&self, socket: &WebSocket) -> Result<()> {
        // Before that: this may be the first thing after a sleep.
        self.look_up().await?;
        self.end(socket);
        self.settle().await
    }

    fn is_over(&self, link: &Link) -> bool {
        let waits = matches!(link, Link::Member(member) if member.account.is_none());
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
            logins += usize::from(!matches!(link, Link::Member(_)));
        }
        (logins, next)
    }

    /// Does what is due after somebody came or left, stores how long devices may wait, and sets the
    /// alarm for what is due next.
    async fn settle(&self) -> Result<()> {
        if !self.changed.replace(false) {
            return Ok(());
        }
        let (logins, next) = loop {
            let swept = self.sweep();
            let gone = self.gone.take();
            if gone.is_empty() {
                break swept;
            }
            for account in gone {
                // A Space that is away is still found, for its devices.
                if self.online.get() > 0 && !self.accounts().contains(&account) {
                    self.tell_the_ledger(Some(account)).await;
                }
            }
        };
        if self.away.get().is_some_and(|away| away.until <= now()) {
            self.away.set(None);
        }
        let storage = self.state.storage();
        let away = self.away.get();
        if self.stored.get().unwrap_or_default() != away {
            self.stored.set(Some(away));
            match away {
                Some(away) => storage.put(AWAY, away).await?,
                None => {
                    storage.delete(AWAY).await?;
                    // A login may have told the ledger just now that the Space is here.
                    if self.online.get() == 0 && logins == 0 {
                        self.tell_the_ledger(None).await;
                    }
                }
            }
        }
        let next = earlier(next, away.map(|away| away.until));
        if self.alarm.replace(next) == next {
            return Ok(());
        }
        match next {
            // It takes a number as the distance from now.
            Some(end) => storage.set_alarm(end.saturating_sub(now()) as i64).await,
            None => storage.delete_alarm().await,
        }
    }

    /// The accounts that the Space uses now.
    fn accounts(&self) -> BTreeSet<String> {
        let sockets = self.state.get_websockets();
        let account = |socket| match Link::of(socket)? {
            Link::Member(member) => member.account,
            Link::Asking { account, .. } => Some(account),
            Link::Stranger { .. } => None,
        };
        sockets.iter().filter_map(account).collect()
    }

    /// This account is not here any more, or nobody is. The ledger forgets it after a day if it does
    /// not hear that.
    async fn tell_the_ledger(&self, account: Option<String>) {
        let object = self.state.id().to_string();
        let stub = ledger::stub(&self.env);
        // A login meanwhile could reach the ledger first, which would forget it then.
        let told = self.state.block_concurrency_while(async move {
            let left = serde_json::to_string(&Left { object, account })?;
            // As an error of this it would end the object.
            Ok(ledger::ask(stub?, "left", Some(&left)).await.map(drop))
        });
        if let Err(error) = told.await.flatten() {
            worker::console_error!("the ledger does not hear: {error}");
        }
    }

    /// The second half of a login: the answer to the challenge.
    async fn log_in(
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
        if let Some(why) = self.refusal(&claim) {
            return refuse(&why);
        }
        let (mut left, mut day) = (ALONE, 0);
        if let Some(account) = &claim.account {
            let end = now() + LOGIN_TIME;
            socket.serialize_attachment(Link::Asking {
                end,
                account: account.clone(),
            })?;
            // It may leave meanwhile, or take too long.
            let waits = || Link::of(socket).is_some_and(|link| !self.is_over(&link));
            let old = |answer: &Result<Answer>| match answer {
                Ok(Answer::AskAgain) => true,
                Ok(Answer::Taken { day, .. }) => *day != now() / DAY,
                _ => false,
            };
            let mut answer = self.take(account.clone(), FIRST, Some(end)).await;
            // At most once for the list, and once for midnight.
            for _ in 0..2 {
                if old(&answer) && waits() {
                    answer = self.take(account.clone(), FIRST, Some(end)).await;
                }
            }
            if !waits() {
                self.end(socket);
                return Ok(());
            }
            (left, day) = match answer {
                Ok(Answer::Taken { messages, day }) => (messages, day),
                Ok(Answer::Refused(why)) => {
                    refuse(&why)?;
                    // Its devices may wait for one with another account, of which this is an old copy.
                    if !self.reachable() {
                        self.end_of(account, Away::blocked());
                    }
                    return Ok(());
                }
                Ok(Answer::AskAgain) => {
                    self.end(socket);
                    return Ok(());
                }
                Ok(Answer::UsedUp { until, .. }) if until <= now() => {
                    self.end(socket);
                    return Ok(());
                }
                Ok(Answer::UsedUp { until, all }) => {
                    // First the reason: a client without one tries again soon.
                    refuse(&used_up(until, all))?;
                    if self.online.get() == 0 {
                        self.end_of(account, Away::used_up(until, all));
                    }
                    return Ok(());
                }
                Err(error) => {
                    // No reason: the client shall try again soon.
                    worker::console_error!("the ledger does not answer: {error}");
                    self.end(socket);
                    return Ok(());
                }
            };
        }
        let mut all = self.seats.borrow_mut();
        let seats = all.entry(*peer).or_default();
        let before = seats.last();
        let member = Member {
            peer: *peer,
            space: claim.space,
            account: claim.account,
            left,
            day,
            number: before.map_or(0, |seat| seat.member.number + 1),
            end: claim.end,
        };
        socket.serialize_attachment(Link::Member(member.clone()))?;
        send(socket, &[WELCOME]);
        self.changed.set(true);
        if member.account.is_some() {
            self.online.set(self.online.get() + 1);
            self.away.set(None);
        }
        // The older one stays open, and gets its place back when this one leaves. Closed, it would
        // come back at once, and the two would take turns.
        if let Some(seat) = before {
            send(&seat.socket, &[STATUS, REPLACED]);
        }
        let socket = socket.clone();
        seats.push(Seat { member, socket });
        Ok(())
    }

    fn pass_on(&self, socket: &WebSocket, from: &Member, mut frame: Vec<u8>) {
        let only = from.account.is_none().then_some(&from.space);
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
        let link = Link::of(socket);
        if let Some(Link::Asking { account, .. }) = &link {
            self.gone.borrow_mut().push(account.clone());
        }
        if let Some(Link::Member(member)) = link {
            let mut all = self.seats.borrow_mut();
            if let Some(seats) = all.get_mut(&member.peer) {
                let last = seats.last().map(|seat| seat.member.number);
                seats.retain(|seat| seat.member.number != member.number);
                match seats.last() {
                    Some(seat) if last == Some(member.number) => {
                        send(&seat.socket, &[STATUS, HEALTHY]);
                    }
                    Some(_) => {}
                    None => drop(all.remove(&member.peer)),
                }
            }
            if let Some(account) = member.account {
                self.online.set(self.online.get() - 1);
                if self.online.get() == 0 {
                    self.away.set(Some(Away {
                        until: now() + self.patience,
                        account: raw(&account),
                        ..Away::default()
                    }));
                }
                self.gone.borrow_mut().push(account);
            }
        }
        self.changed.set(true);
        // Both fail only when it has gone already.
        socket.serialize_attachment(()).ok();
        socket.close(Some(1000), Some("")).ok();
    }
}

fn raw(account: &str) -> Option<[u8; 16]> {
    let account = data_encoding::HEXLOWER.decode(account.as_bytes());
    account.ok()?.try_into().ok()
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
