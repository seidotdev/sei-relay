//! What a Sei relay does the same way wherever it runs: whom it refuses with which word, who may
//! send to whom, and what counts toward an allowance. It reads no clock, file or network.

use Refusal::*;
use sei_relay_grant::{Error, PROVISIONAL_SECONDS, VerifyingKey};

/// How long the devices of a Space may wait for it on the relay. Refused at once, a device comes
/// back only half a minute after its Space, because it tries less and less often.
pub const AWAY_SECONDS: u64 = 10 * 60;

/// How long the devices of a Space hear that its account is blocked. After that it is only away. The
/// list of blocked accounts has no such end.
pub const BLOCKED_SECONDS: u64 = 60 * 60;

/// What goes around every frame on the way: 4 bytes of WebSocket, 22 of TLS and 86 of TCP, IPv6 and
/// Ethernet. Without it, answers of a few bytes could take many times what an account may have.
pub const AROUND: usize = 112;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    BadGrant,
    Expired,
    SignInNeeded,
    Blocked,
    NotAllowed,
    SpaceOffline,
    /// This account has used what it may have here in a day. Another relay may have some left for it.
    ShareUsedUp,
    /// All accounts together have used what this relay may have.
    RelayUsedUp,
    // These end a connection before anybody has logged in.
    WrongKeyOrUrl,
    LoginFailed,
    OldProtocol,
    TooManyConnections,
}

impl Refusal {
    pub const ALL: [Self; 12] = [
        BadGrant,
        Expired,
        SignInNeeded,
        Blocked,
        NotAllowed,
        SpaceOffline,
        ShareUsedUp,
        RelayUsedUp,
        WrongKeyOrUrl,
        LoginFailed,
        OldProtocol,
        TooManyConnections,
    ];

    /// `docs/interfaces.md` promises these: to clients those up to `relay-used-up`, and all of them
    /// as reasons in the totals.
    pub fn code(self) -> &'static str {
        match self {
            BadGrant => "bad-grant",
            Expired => "expired",
            SignInNeeded => "sign-in-needed",
            Blocked => "blocked",
            NotAllowed => "not-allowed",
            SpaceOffline => "space-offline",
            ShareUsedUp => "share-used-up",
            RelayUsedUp => "relay-used-up",
            WrongKeyOrUrl => "wrong-key-or-url",
            LoginFailed => "login-failed",
            OldProtocol => "old-protocol",
            TooManyConnections => "too-many-connections",
        }
    }
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        match error {
            Error::Expired => Expired,
            _ => BadGrant,
        }
    }
}

/// Whether a connection may send this frame. `only` is the one endpoint that a device may reach, its
/// Space. A Space has no such limit.
pub fn may_send(only: Option<&[u8; 32]>, frame: &[u8]) -> bool {
    let Some(only) = only else { return true };
    // The type is a QUIC varint. From 0x40 on its first byte starts a longer form, which hides
    // the type and moves what follows. No client needs that.
    match frame.first() {
        // Packets for the endpoint in the next 32 bytes.
        Some(4 | 5) => frame.get(1..33) == Some(only),
        kind => kind.is_some_and(|kind| *kind < 0x40),
    }
}

/// The seconds that a provisional grant is still of use. Whoever signed it chose the end. Later than
/// any honest one, it counts as that: the clock of the Space may be fast.
pub fn provisional_left(now: u64, expires_at: u64) -> u64 {
    expires_at.saturating_sub(now).min(PROVISIONAL_SECONDS)
}

/// A public key of the sign-in service as an operator writes it, `NUMBER:KEY`, the key as 64
/// hexadecimal digits.
pub fn account_key(
    text: &str,
) -> Result<(u8, VerifyingKey), Box<dyn std::error::Error + Send + Sync>> {
    let (number, key) = text.split_once(':').ok_or("expected NUMBER:KEY")?;
    let key = data_encoding::HEXLOWER_PERMISSIVE.decode(key.as_bytes())?;
    let key = key.try_into().map_err(|_| "a key has 64 digits")?;
    Ok((number.parse()?, VerifyingKey::from_bytes(&key)?))
}
