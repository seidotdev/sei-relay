//! Who may use how much.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::time::Instant;

/// All that is shared is locked with this. A panic in one connection must not shut out the others,
/// and nothing here leaves a value half changed.
pub fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// New connections that one source address may open at once: an office comes back like that after
/// the relay was away.
const LOGIN_BURST: u32 = 300;

/// An allowance that grows by `rate` a second up to `burst`.
#[derive(Debug)]
pub struct Bucket {
    rate: f64,
    burst: f64,
    left: f64,
    at: Instant,
}

pub type SharedBucket = Arc<Mutex<Bucket>>;

impl Bucket {
    /// `None` for a rate of 0: no limit.
    pub fn new(rate: u32, burst: u32) -> Option<Self> {
        (rate > 0).then(|| Self {
            rate: rate.into(),
            burst: burst.into(),
            left: burst.into(),
            at: Instant::now(),
        })
    }

    /// One second's worth may go out at once.
    pub fn egress(rate: u32) -> Option<SharedBucket> {
        Self::new(rate, rate).map(|bucket| Arc::new(Mutex::new(bucket)))
    }

    fn fill(&mut self) {
        let now = Instant::now();
        let grown = self.rate * (now - self.at).as_secs_f64();
        self.left = self.burst.min(self.left + grown);
        self.at = now;
    }

    /// Takes one if there is one. A refusal costs nothing, so waiting always helps.
    fn take(&mut self) -> bool {
        self.fill();
        let some = self.left >= 1.0;
        if some {
            self.left -= 1.0;
        }
        some
    }

    /// Takes `bytes` in any case and says until when to wait for that.
    pub fn charge(&mut self, bytes: usize) -> Option<Instant> {
        self.fill();
        self.left -= bytes as f64;
        (self.left < 0.0).then(|| self.at + Duration::from_secs_f64(-self.left / self.rate))
    }
}

/// The source addresses that are connected now or were a moment ago. In memory only.
#[derive(Debug)]
pub struct Sources {
    connections: u32,
    logins: u32,
    egress: u32,
    known: Mutex<HashMap<IpAddr, Arc<Source>>>,
}

#[derive(Debug)]
struct Source {
    open: AtomicU32,
    logins: Option<Mutex<Bucket>>,
    egress: Option<SharedBucket>,
}

/// One open connection of a source address.
#[derive(Debug)]
pub struct Slot(Arc<Source>);

impl Slot {
    pub fn egress(&self) -> Option<SharedBucket> {
        self.0.egress.clone()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Relaxed);
    }
}

impl Sources {
    pub fn new(connections: u32, logins: u32, egress: u32) -> Self {
        Self {
            connections,
            logins,
            egress,
            known: Mutex::default(),
        }
    }

    /// Lets one more connection in, unless there are too many.
    pub fn enter(&self, from: IpAddr) -> Option<Slot> {
        let mut known = lock(&self.known);
        let source = known.entry(network(from)).or_insert_with(|| {
            Arc::new(Source {
                open: AtomicU32::new(0),
                logins: Bucket::new(self.logins, LOGIN_BURST).map(Mutex::new),
                egress: Bucket::egress(self.egress),
            })
        });
        // Under the lock, so nobody else counts up between this look and the next line.
        if self.connections > 0 && source.open.load(Relaxed) >= self.connections
            || source
                .logins
                .as_ref()
                .is_some_and(|logins| !lock(logins).take())
        {
            return None;
        }
        source.open.fetch_add(1, Relaxed);
        Some(Slot(source.clone()))
    }

    /// Forgets who left and has their full allowance again.
    pub fn sweep(&self) {
        let full = |bucket: &Mutex<Bucket>| {
            let mut bucket = lock(bucket);
            bucket.fill();
            bucket.left >= bucket.burst
        };
        lock(&self.known).retain(|_, source| {
            source.open.load(Relaxed) > 0
                || !source.logins.as_ref().is_none_or(full)
                || !source.egress.as_deref().is_none_or(full)
        });
    }
}

/// One home or office has a whole IPv6 /64, so its addresses count together.
fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        v4 => v4,
    }
}
