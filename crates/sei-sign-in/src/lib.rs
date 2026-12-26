//! The sign-in service of the official relay. An owner signs in once for a Space, and the Space
//! gets a certificate that the relay lets it in with. README.md says how to set the service up.
//!
//! Never log what a person or a Space sent, who it is, or a code.

mod crypto;
mod login;
mod pages;
mod providers;
mod store;

use futures_util::StreamExt;
use worker::{Context, Date, Env, Method, Request, Response, ScheduleContext, ScheduledEvent};

/// How long a login code, a code by mail and a sign-in at a provider last.
const CODE_SECONDS: u64 = 10 * 60;
/// The most bytes that a request to this service has.
const MAX_BODY: usize = 4096;

/// Why something is refused: an HTTP status, a word for a program and a sentence for a person.
struct Refused(u16, &'static str, &'static str);
type Answer<T = Response> = std::result::Result<T, Refused>;

const BLOCKED: Refused = Refused(
    403,
    "blocked",
    "This account is blocked. It can neither be used nor deleted.",
);
const TOO_MANY: Refused = Refused(
    429,
    "too-many",
    "Those were too many tries. Start again later. It takes an hour at most.",
);
const NOT_FOUND: Refused = Refused(404, "not-found", "There is no such page.");

impl From<worker::Error> for Refused {
    fn from(error: worker::Error) -> Self {
        // Only its kind: the rest may say who asked for what.
        worker::console_error!("failed: {}", <&'static str>::from(&error));
        Refused(
            500,
            "failed",
            "Something went wrong here. Try again in a while.",
        )
    }
}

/// One request, and what is needed to answer it.
struct App {
    env: Env,
    store: store::Store,
    session_key: [u8; 32],
    origin: String,
    /// The source address. An IPv6 /64 counts as one.
    address: String,
    cookies: String,
    now: u64,
}

impl App {
    fn new(request: &Request, env: Env) -> Answer<Self> {
        let header = |name| request.headers().get(name).map(Option::unwrap_or_default);
        let session_key = var(&env, "SESSION_KEY")?;
        let session_key = crypto::unhex(session_key.trim()).ok_or_else(|| wrong("SESSION_KEY"))?;
        Ok(Self {
            store: store::Store::new(env.d1("DB")?, session_key),
            session_key,
            origin: var(&env, "ORIGIN")?,
            address: source(&header("CF-Connecting-IP")?),
            cookies: header("Cookie")?,
            now: now(),
            env,
        })
    }

    fn var(&self, name: &str) -> Answer<String> {
        var(&self.env, name)
    }

    /// A key that has a number.
    fn key(&self, name: &str) -> Answer<(u8, [u8; 32])> {
        crypto::numbered(&self.var(name)?).ok_or_else(|| wrong(name))
    }
}

/// A variable or a secret: for a Worker they are the same.
fn var(env: &Env, name: &str) -> Answer<String> {
    Ok(env.var(name)?.to_string())
}

fn wrong(name: &str) -> Refused {
    worker::Error::BindingError(name.into()).into()
}

fn now() -> u64 {
    Date::now().as_millis() / 1000
}

fn source(address: &str) -> String {
    match address.parse::<std::net::Ipv6Addr>() {
        Ok(address) => format!("{:?}", &address.segments()[..4]),
        Err(_) => address.to_owned(),
    }
}

/// Reads a body, but not more than [`MAX_BODY`].
async fn body(request: &mut Request) -> Answer<Vec<u8>> {
    let mut bytes = vec![];
    let mut stream = request.stream()?;
    while let Some(chunk) = stream.next().await {
        bytes.extend(chunk?);
        if bytes.len() > MAX_BODY {
            return Err(Refused(413, "bad-request", "That is too long."));
        }
    }
    Ok(bytes)
}

async fn answer(mut request: Request, env: Env) -> Response {
    let path = request.path();
    let method = request.method();
    let for_programs = path.starts_with("/v1/");
    let result = async {
        let app = App::new(&request, env)?;
        match (&method, path.as_str()) {
            (Method::Post, "/v1/login") => login::start(&app, &body(&mut request).await?).await,
            (Method::Post, "/v1/certificate") => {
                login::collect(&app, &body(&mut request).await?).await
            }
            (Method::Get, "/v1/blocked") => login::blocked(&app, &request.url()?).await,
            _ if for_programs => Err(NOT_FOUND),
            _ => pages::answer(&app, &method, &path, &mut request).await,
        }
    }
    .await;
    let response = result.or_else(|Refused(status, word, text)| {
        if for_programs {
            let body = serde_json::json!({ "error": word });
            Response::from_json(&body).map(|response| response.with_status(status))
        } else {
            pages::notice(status, text)
        }
    });
    let mut response = response.expect("a text is an answer");
    let headers = response.headers_mut();
    for (name, value) in [
        ("Cache-Control", "no-store"),
        (
            "Content-Security-Policy",
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        (
            "Permissions-Policy",
            "camera=(), geolocation=(), microphone=()",
        ),
        // Not `no-referrer`: browsers would then hide the origin of our own forms too.
        ("Referrer-Policy", "same-origin"),
        ("Strict-Transport-Security", "max-age=63072000"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("X-Robots-Tag", "noindex"),
    ] {
        headers.set(name, value).expect("this header is valid");
    }
    response
}

#[worker::event(fetch)]
async fn fetch(request: Request, env: Env, _: Context) -> worker::Result<Response> {
    Ok(answer(request, env).await)
}

#[worker::event(scheduled)]
async fn scheduled(_: ScheduledEvent, env: Env, _: ScheduleContext) {
    if let Ok(db) = env.d1("DB")
        && let Err(error) = store::expire(&db, now()).await
    {
        let _ = Refused::from(error);
    }
}
