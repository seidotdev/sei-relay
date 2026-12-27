//! The relay as a Cloudflare Worker. It lets in the same grants, speaks the same frames and refuses
//! with the same words as the relay that runs on a computer.
//!
//! This part checks a grant and finds the Space that it is about. Every Space has an object of its
//! own, which does the rest. `/ping` and `/healthz` are files in `public`.
//!
//! Never log an address, an endpoint, a URL or a grant.

mod ledger;
mod space;

use iroh_base::RelayUrl;
use sei_relay_grant::{Verified, peer_of, verify};
use sei_relay_rules::{Refusal, account_key, provisional_left};
use serde::{Deserialize, Serialize};
use worker::{
    Context, Date, Env, Headers, Method, Request, RequestInit, Response, Result, WebSocketPair,
};

type Key = [u8; 32];

/// The only version whose login names the relay, so that no relay can pass a login on to another.
const PROTOCOL: &str = "iroh-relay-v3";

/// Tells an object what the grant of a new connection says. Only this Worker reaches an object.
const CLAIM: &str = "sei-claim";

/// What a grant says, before its peer has proved to be the one that it is for.
#[derive(Clone, Serialize, Deserialize)]
struct Claim {
    #[serde(with = "serde_bytes")]
    space: Key,
    /// Whom the grant is for. A provisional one is for anybody.
    #[serde(with = "serde_bytes")]
    peer: Option<Key>,
    /// It is a Space certificate, and this is its account.
    account: Option<String>,
    /// When a provisional grant ends, in milliseconds since 1970.
    end: Option<u64>,
}

/// Milliseconds since 1970.
fn now() -> u64 {
    Date::now().as_millis()
}

fn wrong(name: &str) -> worker::Error {
    worker::console_error!("the variable {name} is missing or wrong");
    worker::Error::BindingError(name.into())
}

/// The address of this relay as it is signed in a login.
fn relay_url(env: &Env) -> Result<String> {
    let url = env.var("RELAY_URL")?.to_string().parse::<RelayUrl>().ok();
    url.and_then(|url| url.signature_canonical())
        .ok_or_else(|| wrong("RELAY_URL"))
}

fn claim(grant: Option<&str>, env: &Env) -> Result<std::result::Result<Claim, Refusal>> {
    let keys = env.var("ACCOUNT_KEYS")?.to_string();
    let keys: std::result::Result<Vec<_>, _> = keys.split_whitespace().map(account_key).collect();
    let keys = keys.map_err(|_| wrong("ACCOUNT_KEYS"))?;
    let Some(grant) = grant else {
        return Ok(Err(Refusal::SignInNeeded));
    };
    let peer = peer_of(grant);
    let now = now();
    let verified = match verify(grant, &peer.unwrap_or_default(), now / 1000, &keys) {
        Ok(verified) => verified,
        Err(error) => return Ok(Err(error.into())),
    };
    let (space, account, end) = match verified {
        Verified::Space { account } => {
            let account = data_encoding::HEXLOWER.encode(&account);
            (peer.unwrap_or_default(), Some(account), None)
        }
        Verified::Device { space } => (space, None, None),
        Verified::Provisional { space, expires_at } => {
            let left = provisional_left(now / 1000, expires_at);
            (space, None, Some(now + left * 1000))
        }
    };
    Ok(Ok(Claim {
        space,
        peer,
        account,
        end,
    }))
}

/// A program sends its grant in a header. A browser cannot, so there it is in the address.
fn grant(request: &Request) -> Result<Option<String>> {
    if let Some(header) = request.headers().get("Authorization")?
        && let Some((scheme, grant)) = header.split_once(' ')
        && scheme.eq_ignore_ascii_case("Bearer")
    {
        return Ok(Some(grant.to_owned()));
    }
    let url = request.url()?;
    let mut query = url.query_pairs();
    Ok(query
        .find(|(name, _)| name == "token")
        .map(|(_, grant)| grant.into_owned()))
}

async fn relay(request: Request, env: Env) -> Result<Response> {
    let header = |name| request.headers().get(name).map(Option::unwrap_or_default);
    let upgrade = header("Upgrade")?.eq_ignore_ascii_case("websocket");
    let versions = header("Sec-WebSocket-Protocol")?;
    if !upgrade || !versions.split(',').any(|name| name.trim() == PROTOCOL) {
        return Response::error("", 400);
    }
    let why = match claim(grant(&request)?.as_deref(), &env)? {
        Ok(claim) => {
            let headers = Headers::new();
            headers.set("Upgrade", "websocket")?;
            headers.set(CLAIM, &serde_json::to_string(&claim)?)?;
            let mut init = RequestInit::new();
            init.with_headers(headers);
            let name = data_encoding::HEXLOWER.encode(&claim.space);
            let object = env.durable_object("SPACES")?.get_by_name(&name)?;
            let request = Request::new_with_init("https://space/", &init)?;
            let mut answer = object.fetch_with_request(request).await?;
            if answer.status_code() != space::REFUSED {
                return Ok(answer);
            }
            answer.text().await?
        }
        Err(refusal) => refusal.code().to_owned(),
    };
    // The word goes where a client looks for it, in the answer to its login. That may come before the
    // challenge.
    let WebSocketPair { client, server } = WebSocketPair::new()?;
    server.accept()?;
    space::deny(&server, &why);
    open(client)
}

/// The answer that turns a request into a connection.
fn open(client: worker::WebSocket) -> Result<Response> {
    let mut response = Response::from_websocket(client)?;
    let headers = response.headers_mut();
    headers.set("Sec-WebSocket-Protocol", PROTOCOL)?;
    Ok(response)
}

/// What only whoever runs the relay may do.
async fn operator(request: Request, env: Env, what: &str) -> Result<Response> {
    let key = env.secret("OPERATOR_KEY").map(|key| key.to_string());
    let shown = request.headers().get("Authorization")?.unwrap_or_default();
    // Comparing hashes takes the same time whatever is different.
    let good = key.is_ok_and(|key| {
        key.len() >= 32
            && blake3::hash(format!("Bearer {key}").as_bytes()) == blake3::hash(shown.as_bytes())
    });
    if !good || request.method() != Method::Post || !["accounts", "end"].contains(&what) {
        return Response::error("", 404);
    }
    ledger::ask(ledger::stub(&env)?, what, None).await
}

#[worker::event(fetch)]
async fn fetch(request: Request, env: Env, _: Context) -> Result<Response> {
    let path = request.path();
    match path.strip_prefix("/operator/") {
        Some(what) => operator(request, env, what).await,
        None if path == "/relay" => relay(request, env).await,
        None => Response::error("", 404),
    }
}
