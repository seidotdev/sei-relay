//! What a Sei relay lets somebody in with: a signed text that says which Space they belong to.
//!
//! A relay checks it with public keys alone, so whoever breaks into a relay still cannot make one.
//! There are three kinds:
//!
//! | Kind | Shown by | Signed by | Ends |
//! |---|---|---|---|
//! | Space certificate | the Space, to a relay that wants an account | the sign-in service | never |
//! | Device grant | a paired device | the Space | never |
//! | Provisional grant | a device that is about to pair | the Space | after 5 minutes |
//!
//! The first two name the key of who shows them, so a copy is of no use without that key. A
//! provisional grant is made before the device is known and works for anybody who has it: keep it
//! out of logs, and close what it opened when it ends.
//!
//! # Layout, version 1
//!
//! Fixed fields one after another, with nothing between them. Numbers are big-endian. An endpoint
//! is the 32-byte Ed25519 public key of a Space or a device. A signature is Ed25519, 64 bytes.
//!
//! ```text
//! Space certificate, 114 bytes, 152 characters
//!   0  1  version = 1
//!   1  1  number of the sign-in service's key
//!   2 16  account
//!  18 32  endpoint of the Space
//!  50 64  signature by that key of the sign-in service
//!
//! Device grant, 129 bytes, 172 characters
//!   0  1  version = 1
//!   1 32  endpoint of the Space
//!  33 32  endpoint of the device
//!  65 64  signature by the Space
//!
//! Provisional grant, 105 bytes, 140 characters
//!   0  1  version = 1
//!   1 32  endpoint of the Space
//!  33  8  end, in seconds since 1970 UTC; from this second on it is refused
//!  41 64  signature by the Space
//! ```
//!
//! The length tells the kind. What is signed is the kind's purpose in ASCII, one zero byte, and
//! then everything before the signature. The purposes are `sei-relay-space-certificate-v1`,
//! `sei-relay-device-grant-v1` and `sei-relay-provisional-grant-v1`. Whatever else the same keys
//! sign must start differently.
//!
//! As text it is base64url (RFC 4648, section 5) without padding, which a URL parameter and an HTTP
//! header carry as it is. Every length above is a multiple of three, so there is exactly one text
//! for the same bytes.
//!
//! A change to any of this needs a new version, and relays must know that version before a Space
//! uses it.

use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::{Signature, ed25519::signature::Signer as _};
pub use ed25519_dalek::{SigningKey, VerifyingKey};

/// How long a provisional grant lasts.
pub const PROVISIONAL_SECONDS: u64 = 5 * 60;

/// The most characters a grant has.
pub const MAX_LEN: usize = 172;

const VERSION: u8 = 1;
const SPACE_CERTIFICATE: &str = "sei-relay-space-certificate-v1";
const DEVICE_GRANT: &str = "sei-relay-device-grant-v1";
const PROVISIONAL_GRANT: &str = "sei-relay-provisional-grant-v1";

/// Whom a grant lets in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verified {
    /// The peer is a Space of this account.
    Space { account: [u8; 16] },
    /// The peer is a device that this Space has paired.
    Device { space: [u8; 32] },
    /// The peer may reach this Space until `expires_at`, in seconds since 1970, to pair with it.
    Provisional { space: [u8; 32], expires_at: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the grant is longer than any grant")]
    TooLong,
    #[error("this is not a grant")]
    Malformed,
    #[error("the grant has a version that is not known here")]
    UnknownVersion,
    #[error("the certificate is signed with a key that is not known here")]
    UnknownKey,
    #[error("the signature of the grant is wrong")]
    BadSignature,
    #[error("the grant is for somebody else")]
    WrongPeer,
    #[error("the grant has ended")]
    Expired,
}

/// The sign-in service says that `space` belongs to `account`. `number` tells its keys apart.
pub fn space_certificate(
    service: &SigningKey,
    number: u8,
    account: &[u8; 16],
    space: &[u8; 32],
) -> String {
    issue(service, SPACE_CERTIFICATE, &[&[number], account, space])
}

/// A Space says that `device` is paired with it.
pub fn device_grant(space: &SigningKey, device: &[u8; 32]) -> String {
    let endpoint = space.verifying_key().to_bytes();
    issue(space, DEVICE_GRANT, &[&endpoint, device])
}

/// A Space lets whoever has this in for [`PROVISIONAL_SECONDS`] from `now`, in seconds since 1970.
pub fn provisional_grant(space: &SigningKey, now: u64) -> String {
    let endpoint = space.verifying_key().to_bytes();
    let expires_at = now.saturating_add(PROVISIONAL_SECONDS).to_be_bytes();
    issue(space, PROVISIONAL_GRANT, &[&endpoint, &expires_at])
}

/// Checks the grant that `peer` shows. `peer` is the endpoint whose key the connection has already
/// proved, `now` is in seconds since 1970, and `keys` are those of the sign-in service with their
/// numbers. A relay without accounts has none.
///
/// Whether the Space is connected, and whether its account is blocked, is for the relay to know.
pub fn verify(
    grant: &str,
    peer: &[u8; 32],
    now: u64,
    keys: &[(u8, VerifyingKey)],
) -> Result<Verified, Error> {
    let grant = decode(grant)?;
    let (fields, signature) = grant[1..].split_last_chunk().ok_or(Error::Malformed)?;
    // Strict: a plain check accepts signatures that anybody can make for some weak keys.
    let signed = |by: &VerifyingKey, purpose| {
        by.verify_strict(
            &statement(purpose, fields),
            &Signature::from_bytes(signature),
        )
        .map_err(|_| Error::BadSignature)
    };
    let signed_by_space = |space, purpose| {
        let key = VerifyingKey::from_bytes(space).map_err(|_| Error::BadSignature)?;
        signed(&key, purpose)
    };
    match fields.len() {
        49 => {
            let (&[number], rest) = split(fields)?;
            let (&account, space) = split(rest)?;
            let (_, key) = keys
                .iter()
                .find(|(known, _)| *known == number)
                .ok_or(Error::UnknownKey)?;
            signed(key, SPACE_CERTIFICATE)?;
            if space != peer {
                return Err(Error::WrongPeer);
            }
            Ok(Verified::Space { account })
        }
        64 => {
            let (&space, device) = split(fields)?;
            signed_by_space(&space, DEVICE_GRANT)?;
            if device != peer {
                return Err(Error::WrongPeer);
            }
            Ok(Verified::Device { space })
        }
        40 => {
            let (&space, rest) = split(fields)?;
            let (&expires_at, _) = split(rest)?;
            signed_by_space(&space, PROVISIONAL_GRANT)?;
            let expires_at = u64::from_be_bytes(expires_at);
            if now >= expires_at {
                return Err(Error::Expired);
            }
            Ok(Verified::Provisional { space, expires_at })
        }
        _ => Err(Error::Malformed),
    }
}

/// The Space that a certificate names, or `None` when it is no certificate. It says nothing about
/// who signed it: a Space has no key for that, and looks only whether it got its own.
pub fn space_of(certificate: &str) -> Option<[u8; 32]> {
    let certificate = decode(certificate).ok()?;
    let (fields, _) = certificate[1..].split_last_chunk::<64>()?;
    let fields: &[u8; 49] = fields.try_into().ok()?;
    fields.last_chunk().copied()
}

/// The endpoint that a certificate or a device grant is for. `None` for a provisional grant, which
/// works for anybody, and for what is no grant. It says nothing about who signed it.
///
/// A relay that has to find the Space before the peer has proved its key gives this to [`verify`],
/// and compares it with the proven key later.
pub fn peer_of(grant: &str) -> Option<[u8; 32]> {
    let grant = decode(grant).ok()?;
    let (fields, _) = grant[1..].split_last_chunk::<64>()?;
    if fields.len() == 40 {
        return None;
    }
    fields.last_chunk().copied()
}

/// The bytes of a grant of the version that is known here.
fn decode(grant: &str) -> Result<Vec<u8>, Error> {
    // Before anything is decoded: a stranger chose this text.
    if grant.len() > MAX_LEN {
        return Err(Error::TooLong);
    }
    let grant = BASE64URL_NOPAD
        .decode(grant.as_bytes())
        .map_err(|_| Error::Malformed)?;
    match grant.first() {
        Some(&VERSION) => Ok(grant),
        Some(_) => Err(Error::UnknownVersion),
        None => Err(Error::Malformed),
    }
}

fn split<const N: usize>(fields: &[u8]) -> Result<(&[u8; N], &[u8]), Error> {
    fields.split_first_chunk().ok_or(Error::Malformed)
}

fn issue(by: &SigningKey, purpose: &str, fields: &[&[u8]]) -> String {
    let fields = fields.concat();
    let signature = by.sign(&statement(purpose, &fields)).to_bytes();
    BASE64URL_NOPAD.encode(&[&[VERSION], &fields[..], &signature].concat())
}

fn statement(purpose: &str, fields: &[u8]) -> Vec<u8> {
    [purpose.as_bytes(), &[0, VERSION], fields].concat()
}
