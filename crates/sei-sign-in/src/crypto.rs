//! Keys, random values, and texts that only this service can have made.

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the platform has random numbers");
    bytes
}

pub fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    HEXLOWER.decode(text.as_bytes()).ok()?.try_into().ok()
}

/// A key that lasts has a number, so that another can follow it: `1:` and 64 hexadecimal digits.
pub fn numbered(text: &str) -> Option<(u8, [u8; 32])> {
    let (number, key) = text.trim().split_once(':')?;
    Some((number.parse().ok()?, unhex(key)?))
}

fn hmac(key: &[u8; 32], purpose: &str, data: &[u8]) -> Hmac<Sha256> {
    let mut hmac = Hmac::<Sha256>::new_from_slice(key).expect("an HMAC takes any key");
    hmac.update(purpose.as_bytes());
    hmac.update(&[0]);
    hmac.update(data);
    hmac
}

/// `purpose` has no zero byte, so no two purposes can stand for each other.
pub fn mac(key: &[u8; 32], purpose: &str, data: &[u8]) -> [u8; 32] {
    hmac(key, purpose, data).finalize().into_bytes().into()
}

/// A text for a cookie. Whoever has it can read `data`, but not change it.
pub fn seal(key: &[u8; 32], purpose: &str, expires: u64, data: &[u8]) -> String {
    let text = [&expires.to_be_bytes(), data].concat();
    BASE64URL_NOPAD.encode(&[&mac(key, purpose, &text)[..], &text].concat())
}

pub fn open(key: &[u8; 32], purpose: &str, now: u64, sealed: &str) -> Option<Vec<u8>> {
    let sealed = BASE64URL_NOPAD.decode(sealed.as_bytes()).ok()?;
    let (tag, text) = sealed.split_first_chunk::<32>()?;
    hmac(key, purpose, text).verify_slice(tag).ok()?;
    let (expires, data) = text.split_first_chunk()?;
    (now < u64::from_be_bytes(*expires)).then(|| data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_text_opens_only_as_it_was_made() {
        let sealed = seal(&[1; 32], "session", 100, b"who");
        assert_eq!(open(&[1; 32], "session", 99, &sealed).unwrap(), b"who");
        assert_eq!(open(&[1; 32], "session", 100, &sealed), None);
        assert_eq!(open(&[1; 32], "email", 99, &sealed), None);
        assert_eq!(open(&[2; 32], "session", 99, &sealed), None);
        assert_eq!(open(&[1; 32], "session", 99, ""), None);
        let bytes = BASE64URL_NOPAD.decode(sealed.as_bytes()).unwrap();
        for changed in 0..bytes.len() {
            let mut bytes = bytes.clone();
            bytes[changed] ^= 1;
            let sealed = BASE64URL_NOPAD.encode(&bytes);
            assert_eq!(open(&[1; 32], "session", 99, &sealed), None, "{changed}");
        }
    }
}
