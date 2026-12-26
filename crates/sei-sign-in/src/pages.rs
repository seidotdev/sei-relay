//! The pages for the owner of a Space.

use crate::{
    Answer, App, BLOCKED, CODE_SECONDS, NOT_FOUND, Refused,
    crypto::{mac, open, random, seal},
    login::{digest, fingerprint, shown, typed},
    providers::{Provider, send},
    store::Outcome,
};
use data_encoding::HEXLOWER;
use serde_json::json;
use worker::{Method, Request, Response};

/// How long somebody stays signed in here. It is only for confirming a login or deleting an account.
const SESSION_SECONDS: u64 = 15 * 60;
/// Wrong codes that one account, or the asker for one code by mail, may enter.
const TRIES: u32 = 5;

const NO_SUCH_CODE: Refused = Refused(
    400,
    "code",
    "No computer waits with this code. Codes last ten minutes and work once. Check it, or run \
     \"sei relay login\" again.",
);
const WRONG_MAIL_CODE: Refused = Refused(
    400,
    "code",
    "This is not the code from the last message, or it is too old. Go back and check it, or start \
     again.",
);

pub async fn answer(app: &App, method: &Method, path: &str, request: &mut Request) -> Answer {
    let mut form = Form(vec![]);
    if *method == Method::Post {
        // Browsers say with every form which site it is on. So no other site can use a session.
        if request.headers().get("Origin")?.as_ref() != Some(&app.origin) {
            return Err(Refused(
                403,
                "origin",
                "This form came from another website, so nothing was done.",
            ));
        }
        form = Form(crate::body(request).await?);
    }
    match (method, path) {
        (Method::Get, "/style.css") => {
            let mut response = Response::ok(include_str!("style.css"))?;
            response.headers_mut().set("Content-Type", "text/css")?;
            Ok(response)
        }
        (Method::Get, "/") => match session(app) {
            Some(_) => page("Connect a Space", CODE),
            None => page("Sign in", &sign_in(app)?),
        },
        (Method::Get, "/email") => page("Check your mail", MAIL_CODE),
        (Method::Post, "/email") => send_mail_code(app, &form).await,
        (Method::Post, "/email/code") => check_mail_code(app, &form).await,
        (Method::Post, "/code") => {
            let digest = signed_in(app)?;
            let (code, space) = waiting(app, &digest, &form).await?;
            page("Is this your Space?", &confirm(&code, &space))
        }
        (Method::Post, "/confirm") => {
            let digest = signed_in(app)?;
            let (code, _) = waiting(app, &digest, &form).await?;
            let new = HEXLOWER.encode(&random::<16>());
            match app.store.confirm(&code, &digest, &new, app.now).await? {
                Outcome::Confirmed(_) => page("Done", DONE),
                Outcome::Blocked => Err(BLOCKED),
                _ => Err(NO_SUCH_CODE),
            }
        }
        (Method::Get, "/account") => {
            signed_in(app)?;
            page("Delete your account", DELETE)
        }
        (Method::Post, "/account/delete") => {
            let digest = signed_in(app)?;
            if app.store.is_blocked(&digest).await? {
                return Err(BLOCKED);
            }
            app.store.delete(&digest).await?;
            let response = page("Your account is deleted", DELETED)?;
            set_cookie(response, "session", "", 0)
        }
        (Method::Post, "/sign-out") => set_cookie(redirect("/")?, "session", "", 0),
        (Method::Get, _) => {
            if let Some(provider) = path.strip_prefix("/sign-in/").and_then(Provider::named) {
                let (url, cookie) = provider.start(app)?;
                return set_cookie(redirect(url.as_str())?, "provider", &cookie, CODE_SECONDS);
            }
            if let Some(provider) = path.strip_prefix("/callback/").and_then(Provider::named) {
                let cookie = cookie(app, "provider");
                let user = provider.finish(app, &request.url()?, cookie).await?;
                let response = begin(app, digest(app, provider.name(), &user)?).await?;
                return set_cookie(response, "provider", "", 0);
            }
            Err(NOT_FOUND)
        }
        _ => Err(NOT_FOUND),
    }
}

/// The body of a form.
struct Form(Vec<u8>);

impl Form {
    fn get(&self, wanted: &str) -> String {
        url::form_urlencoded::parse(&self.0)
            .find(|(name, _)| name == wanted)
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    }
}

/// Signs somebody in, unless their account is blocked.
async fn begin(app: &App, digest: String) -> Answer {
    if app.store.is_blocked(&digest).await? {
        return Err(BLOCKED);
    }
    let expires = app.now + SESSION_SECONDS;
    let session = seal(&app.session_key, "session", expires, digest.as_bytes());
    set_cookie(redirect("/")?, "session", &session, SESSION_SECONDS)
}

/// The digest of who is signed in. Whether they have an account, or a blocked one, is another
/// question.
fn session(app: &App) -> Option<String> {
    let session = open(&app.session_key, "session", app.now, cookie(app, "session"))?;
    String::from_utf8(session).ok()
}

fn signed_in(app: &App) -> Answer<String> {
    session(app).ok_or(Refused(401, "sign-in", "Sign in first."))
}

/// The code in the form and the Space that waits with it. Wrong ones are counted, so that nobody
/// finds one by trying.
async fn waiting(app: &App, digest: &str, form: &Form) -> Answer<(String, String)> {
    let (store, now) = (&app.store, app.now);
    store
        .count("code-address", &app.address, 30, CODE_SECONDS, now)
        .await?;
    store
        .count("code-account", digest, TRIES, CODE_SECONDS, now)
        .await?;
    let code = typed(&form.get("code")).ok_or(NO_SUCH_CODE)?;
    let space = store.space(&code, now).await?.ok_or(NO_SUCH_CODE)?;
    // Only this try. Whoever tries codes has right ones too: those of their own computer.
    store.uncount("code-account", digest).await?;
    Ok((code, space))
}

/// Sends a code by mail. The answer is the same for every address, known or not.
async fn send_mail_code(app: &App, form: &Form) -> Answer {
    let address = mail_address(&form.get("email")).ok_or(Refused(
        400,
        "email",
        "This does not look like a mail address.",
    ))?;
    let hour = 60 * 60;
    app.store
        .count("mail-address", &app.address, 20, hour, app.now)
        .await?;
    app.store
        .count("mail-to", &address, TRIES, hour, app.now)
        .await?;
    let id: [u8; 16] = random();
    let code = mail_code(app, &id);
    let message = json!({
        "from": app.var("MAIL_FROM")?,
        "to": address,
        "subject": "Your Sei sign-in code",
        "text": format!(
            "{} {} is your code for {}. It works for ten minutes, in the browser that asked for \
             it.\n\nIf that was not you, ignore this message, and give the code to nobody.\n",
            &code[..4], &code[4..], app.origin
        ),
    });
    let token = format!("Bearer {}", app.var("MAIL_TOKEN")?);
    let headers = [
        ("Authorization", token.as_str()),
        ("Content-Type", "application/json"),
    ];
    let url = app.var("MAIL_URL")?;
    send(Method::Post, &url, &headers, Some(message.to_string())).await?;
    // The address itself, which whoever asks has typed. Its digest is for who has proved that the
    // address is theirs.
    let data = [&id, address.as_bytes()].concat();
    let sealed = seal(&app.session_key, "mail", app.now + CODE_SECONDS, &data);
    set_cookie(redirect("/email")?, "mail", &sealed, CODE_SECONDS)
}

async fn check_mail_code(app: &App, form: &Form) -> Answer {
    let data = open(&app.session_key, "mail", app.now, cookie(app, "mail"));
    let data = data.ok_or(WRONG_MAIL_CODE)?;
    let (id, address) = data.split_first_chunk::<16>().ok_or(WRONG_MAIL_CODE)?;
    let name = HEXLOWER.encode(id);
    app.store
        .count("mail-code", &name, TRIES, CODE_SECONDS, app.now)
        .await?;
    let typed: String = form.get("code").split_whitespace().collect();
    if typed != mail_code(app, id) {
        return Err(WRONG_MAIL_CODE);
    }
    // Once.
    let used = app
        .store
        .count("mail-code-used", &name, 1, CODE_SECONDS, app.now);
    used.await.map_err(|_| WRONG_MAIL_CODE)?;
    let digest = digest(app, "email", &String::from_utf8_lossy(address))?;
    set_cookie(begin(app, digest).await?, "mail", "", 0)
}

/// Eight digits that only this service can tell from `id`.
fn mail_code(app: &App, id: &[u8; 16]) -> String {
    let mac = mac(&app.session_key, "mail-code", id);
    let number = u64::from_be_bytes(*mac.first_chunk().expect("an HMAC has 32 bytes"));
    format!("{:08}", number % 100_000_000)
}

/// An address in the one form that its account is found by: small letters, nothing else changed.
/// Addresses beyond ASCII are refused.
fn mail_address(text: &str) -> Option<String> {
    let address = text.trim().to_ascii_lowercase();
    let (name, domain) = address.split_once('@')?;
    let plain = |byte: u8| byte.is_ascii_graphic() && !b"\"(),:;<>@[\\]".contains(&byte);
    let valid = address.len() <= 254
        && !name.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && name.bytes().chain(domain.bytes()).all(plain);
    valid.then_some(address)
}

fn cookie<'a>(app: &'a App, name: &str) -> &'a str {
    let name = format!("__Host-{name}=");
    app.cookies
        .split("; ")
        .find_map(|cookie| cookie.strip_prefix(&name))
        .unwrap_or_default()
}

/// `__Host-` keeps other sites under the same domain from setting it.
fn set_cookie(mut response: Response, name: &str, value: &str, seconds: u64) -> Answer {
    let cookie =
        format!("__Host-{name}={value}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Lax");
    response.headers_mut().append("Set-Cookie", &cookie)?;
    Ok(response)
}

fn redirect(to: &str) -> Answer {
    let mut response = Response::empty()?.with_status(303);
    response.headers_mut().set("Location", to)?;
    Ok(response)
}

/// `body` is HTML. Never put what somebody typed into it.
fn html(status: u16, title: &str, body: &str) -> worker::Result<Response> {
    let page = format!(
        "<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title} · Sei</title>\n<link rel=\"stylesheet\" href=\"/style.css\">\n\
         <main>\n<h1>{title}</h1>\n{body}\n</main>\n</html>\n"
    );
    Ok(Response::from_html(page)?.with_status(status))
}

fn page(title: &str, body: &str) -> Answer {
    Ok(html(200, title, body)?)
}

pub fn notice(status: u16, text: &str) -> worker::Result<Response> {
    let body = format!("<p>{text}</p>\n<p><a href=\"/\">Back to the start</a></p>");
    html(status, "That did not work", &body)
}

fn sign_in(app: &App) -> Answer<String> {
    Ok(format!(
        r#"<p>Sign in to use the official relay with your Space. You do this once for each Space. Your phone and other devices never sign in.</p>
<nav>
<a class="button" href="/sign-in/google">Continue with Google</a>
<a class="button" href="/sign-in/github">Continue with GitHub</a>
<a class="button" href="/sign-in/apple">Continue with Apple</a>
</nav>
<form method="post" action="/email">
<label for="email">Or get a code by mail</label>
<input id="email" name="email" type="email" autocomplete="email" maxlength="254" required>
<button>Send the code</button>
</form>
<p class="small">Each way to sign in is an account of its own. We keep no name and no mail address: see the <a href="{}">privacy policy</a>.</p>"#,
        app.var("PRIVACY_URL")?
    ))
}

const MAIL_CODE: &str = r#"<p>We sent a code of eight digits to the address you gave. It works for ten minutes, in this browser.</p>
<form method="post" action="/email/code">
<label for="code">Code from the message</label>
<input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required autofocus>
<button>Sign in</button>
</form>
<p class="small">Nothing came? Look in the folder for unwanted mail, or <a href="/">start again</a>.</p>"#;

const CODE: &str = r#"<p>Run <kbd>sei relay login</kbd> on the computer with your Space, and enter the code that it shows.</p>
<form method="post" action="/code">
<label for="code">Code</label>
<input id="code" name="code" class="code" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="20" placeholder="XXXX-XXXX" required autofocus>
<button>Next</button>
</form>
<p class="small">Enter only a code that you got from your own computer just now. If somebody sent it to you, they want to use your account.</p>
<form method="post" action="/sign-out" class="small"><a href="/account">Delete your account</a> <button class="link">Sign out</button></form>"#;

fn confirm(code: &str, space: &str) -> String {
    format!(
        r#"<p>Compare both with what your computer shows. Go on only if they are the same, and if you started this yourself.</p>
<dl>
<dt>Code</dt><dd class="code">{}</dd>
<dt>Fingerprint of the Space</dt><dd class="fingerprint">{}</dd>
</dl>
<form method="post" action="/confirm">
<input type="hidden" name="code" value="{code}">
<button>Yes, connect this Space</button>
</form>
<p><a href="/">No, this is not mine</a></p>"#,
        shown(code),
        fingerprint(space)
    )
}

const DONE: &str = "<p>Your Space can use the official relay now. Your computer notices by itself in a few seconds. You can close this page.</p>";

const DELETE: &str = r#"<p>All Spaces that signed in with this account leave the official relay in about a minute. What is on your computers stays, and so do your paired devices. At home, over Tailscale and with a relay of your own they work as before.</p>
<p>This cannot be undone. You can sign in again later, with a new account.</p>
<form method="post" action="/account/delete"><button class="danger">Delete my account</button></form>
<p><a href="/">Keep it</a></p>"#;

const DELETED: &str = "<p>Nothing here leads to you any more. A random number stays on the list of ended accounts, so that relays refuse its certificates.</p>";
