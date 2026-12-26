//! What a Space and a relay ask for. `docs/interfaces.md` has the format.

use crate::{
    Answer, App, BLOCKED, CODE_SECONDS, Refused,
    crypto::{random, unhex},
    store::Outcome,
};
use data_encoding::HEXLOWER;
use ed25519_dalek::{Signature, VerifyingKey};
use sei_relay_grant::{SigningKey, space_certificate};
use serde::Deserialize;
use serde_json::json;
use worker::{Response, Url};

const REQUEST: &str = "sei-relay-login-request-v1";
const COLLECT: &str = "sei-relay-login-collect-v1";
/// Consonants, so that a code is never a word. 20 to the power of 8 is 25,600,000,000.
const LETTERS: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const LENGTH: usize = 8;
/// How far the clock of a Space may be off. A login stays known for longer than this lets the same
/// request in, so that nobody can send it again.
const CLOCK_SECONDS: u64 = 300;

const BAD_REQUEST: Refused = Refused(400, "bad-request", "");

#[derive(Deserialize)]
struct Asked {
    space: String,
    login: String,
    #[serde(default)]
    time: u64,
    signature: String,
}

/// Reads what a Space asks for and checks that this Space asks for it, here.
fn asked(app: &App, body: &[u8], purpose: &str) -> Answer<(Asked, [u8; 32])> {
    let asked: Asked = serde_json::from_slice(body).map_err(|_| BAD_REQUEST)?;
    let space: [u8; 32] = unhex(&asked.space).ok_or(BAD_REQUEST)?;
    let login: [u8; 16] = unhex(&asked.login).ok_or(BAD_REQUEST)?;
    let signature = unhex(&asked.signature).ok_or(BAD_REQUEST)?;
    let time = asked.time.to_be_bytes();
    let statement = [
        purpose.as_bytes(),
        &[0],
        &login,
        if purpose == REQUEST { &time } else { &[] },
        app.origin.as_bytes(),
    ]
    .concat();
    // Strict: a plain check accepts signatures that anybody can make for some weak keys.
    VerifyingKey::from_bytes(&space)
        .and_then(|key| key.verify_strict(&statement, &Signature::from_bytes(&signature)))
        .map_err(|_| Refused(401, "bad-signature", ""))?;
    Ok((asked, space))
}

pub async fn start(app: &App, body: &[u8]) -> Answer {
    let (asked, _) = asked(app, body, REQUEST)?;
    if app.now.abs_diff(asked.time) >= CLOCK_SECONDS {
        return Err(Refused(401, "wrong-clock", ""));
    }
    app.store
        .count("logins", &app.address, 20, CODE_SECONDS, app.now)
        .await?;
    let code = new_code();
    let expires = app.now + CODE_SECONDS;
    if !app
        .store
        .add_login(&asked.login, &asked.space, &code, expires)
        .await?
    {
        return Err(Refused(409, "used", ""));
    }
    Ok(Response::from_json(&json!({
        "code": shown(&code),
        "expires_in": CODE_SECONDS,
        "interval": 5,
    }))?)
}

pub async fn collect(app: &App, body: &[u8]) -> Answer {
    let (asked, space) = asked(app, body, COLLECT)?;
    match app
        .store
        .outcome(&asked.login, &asked.space, app.now)
        .await?
    {
        Outcome::Unknown => Err(Refused(404, "unknown", "")),
        Outcome::Waiting => Ok(Response::from_json(&json!({ "waiting": true }))?.with_status(202)),
        Outcome::Blocked => Err(BLOCKED),
        Outcome::Confirmed(account) => {
            let (number, key) = app.key("CERTIFICATE_KEY")?;
            let account = unhex(&account).ok_or_else(|| crate::wrong("account"))?;
            let certificate =
                space_certificate(&SigningKey::from_bytes(&key), number, &account, &space);
            Ok(Response::from_json(&json!({ "certificate": certificate }))?)
        }
    }
}

pub async fn blocked(app: &App, url: &Url) -> Answer {
    let after = url.query_pairs().find(|(name, _)| name == "after");
    let after = match after {
        Some((_, after)) => after.parse::<u32>().map_err(|_| BAD_REQUEST)?,
        None => return Err(BAD_REQUEST),
    };
    let blocked = app.store.blocked_after(after.into()).await?;
    Ok(Response::from_json(&json!({ "blocked": blocked }))?)
}

fn new_code() -> String {
    let mut code = String::new();
    while code.len() < LENGTH {
        let [byte] = random();
        // Without the last ones, which would make some letters likelier than others.
        if byte < 240 {
            code.push(LETTERS[usize::from(byte) % LETTERS.len()].into());
        }
    }
    code
}

/// `BCDF-GHJK`
pub fn shown(code: &str) -> String {
    let (left, right) = code.split_at(LENGTH / 2);
    format!("{left}-{right}")
}

/// A code as somebody typed it, or `None` when no code looks like this.
pub fn typed(text: &str) -> Option<String> {
    let code: String = text
        .chars()
        .filter(|letter| !letter.is_whitespace() && *letter != '-')
        .map(|letter| letter.to_ascii_uppercase())
        .collect();
    let valid = code.len() == LENGTH && code.bytes().all(|letter| LETTERS.contains(&letter));
    valid.then_some(code)
}

/// The endpoint of a Space in groups of four digits, as `sei relay login` shows it.
pub fn fingerprint(space: &str) -> String {
    let groups: Vec<_> = space
        .as_bytes()
        .chunks(4)
        .map(String::from_utf8_lossy)
        .collect();
    groups.join(" ")
}

/// Who signed in, as the only thing that is kept about them.
///
/// The number says with which key. shortcut: there is one key. Before another one follows, this must
/// also look for the digest by the old key, and replace it when its owner signs in. The old key must
/// stay for as long as a blocked account has a digest by it.
pub fn digest(app: &App, method: &str, who: &str) -> Answer<String> {
    let (number, key) = app.key("DIGEST_KEY")?;
    let digest = crate::crypto::mac(&key, method, who.as_bytes());
    Ok(format!("{number}:{}", HEXLOWER.encode(&digest)))
}
