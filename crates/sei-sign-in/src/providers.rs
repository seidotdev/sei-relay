//! Signing in at Google, GitHub or Apple. Only the number of the user there is asked for: no name
//! and no address.

use crate::{
    Answer, App, CODE_SECONDS, Refused,
    crypto::{mac, random},
    now,
};
use data_encoding::BASE64URL_NOPAD as BASE64;
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::DecodePrivateKey,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest, Sha256};
use worker::{Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Url};

#[derive(Clone, Copy, PartialEq)]
pub enum Provider {
    Google,
    GitHub,
    Apple,
}
use Provider::*;

const UNFINISHED: Refused = Refused(
    400,
    "sign-in",
    "The sign-in did not finish. Start again, in this browser.",
);

impl Provider {
    pub fn named(name: &str) -> Option<Self> {
        [Google, GitHub, Apple]
            .into_iter()
            .find(|provider| provider.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Google => "google",
            GitHub => "github",
            Apple => "apple",
        }
    }

    fn var(self, app: &App, name: &str) -> Answer<String> {
        app.var(&format!("{}_{name}", self.name().to_uppercase()))
    }

    /// Always ours, whatever the request says.
    fn redirect(self, app: &App) -> String {
        format!("{}/callback/{}", app.origin, self.name())
    }

    /// Where to send the browser, and the cookie that ties the way back to this browser.
    pub fn start(self, app: &App) -> Answer<(Url, String)> {
        let secret: [u8; 32] = random();
        let state = state(app, &secret);
        let mut url = Url::parse(&self.var(app, "AUTHORIZE_URL")?).map_err(worker::Error::from)?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.var(app, "CLIENT_ID")?)
            .append_pair("redirect_uri", &self.redirect(app))
            .append_pair("response_type", "code")
            .append_pair("state", &state);
        // Each has one way to tie its answer to this sign-in.
        match self {
            Google => url
                .query_pairs_mut()
                .append_pair("scope", "openid")
                .append_pair("nonce", &state),
            GitHub => url
                .query_pairs_mut()
                .append_pair("code_challenge", &challenge(&secret))
                .append_pair("code_challenge_method", "S256"),
            Apple => url
                .query_pairs_mut()
                .append_pair("response_mode", "query")
                .append_pair("nonce", &state),
        };
        let data = [&secret, self.name().as_bytes()].concat();
        let expires = app.now + CODE_SECONDS;
        let cookie = crate::crypto::seal(&app.session_key, "provider", expires, &data);
        Ok((url, cookie))
    }

    /// The number of the user, from the way back.
    pub async fn finish(self, app: &App, url: &Url, cookie: &str) -> Answer<String> {
        let data =
            crate::crypto::open(&app.session_key, "provider", app.now, cookie).ok_or(UNFINISHED)?;
        let (secret, name) = data.split_first_chunk::<32>().ok_or(UNFINISHED)?;
        let given = |wanted| {
            url.query_pairs()
                .find(|(name, _)| name == wanted)
                .map(|(_, value)| value.into_owned())
        };
        let state = state(app, secret);
        if name != self.name().as_bytes() || given("state").as_ref() != Some(&state) {
            return Err(UNFINISHED);
        }
        // Without a code somebody said no there.
        let code = given("code").ok_or(UNFINISHED)?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code),
            ("redirect_uri", self.redirect(app)),
            ("client_id", self.var(app, "CLIENT_ID")?),
            ("client_secret", self.secret(app)?),
        ];
        if self == GitHub {
            form.push(("code_verifier", BASE64.encode(secret)));
        }
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let token = self.var(app, "TOKEN_URL")?;
        let headers = [("Content-Type", "application/x-www-form-urlencoded")];
        if self == GitHub {
            #[derive(Deserialize)]
            struct Token {
                access_token: String,
            }
            #[derive(Deserialize)]
            struct User {
                id: u64,
            }
            let token: Token = ask(Method::Post, &token, &headers, Some(form)).await?;
            let bearer = format!("Bearer {}", token.access_token);
            let headers = [("Authorization", bearer.as_str())];
            let user: User = ask(Method::Get, &self.var(app, "USER_URL")?, &headers, None).await?;
            return Ok(user.id.to_string());
        }
        #[derive(Deserialize)]
        struct Token {
            id_token: String,
        }
        let token: Token = ask(Method::Post, &token, &headers, Some(form)).await?;
        self.user(&token.id_token, &self.var(app, "CLIENT_ID")?, &state)
            .ok_or(UNFINISHED)
    }

    /// Checks an ID token. It came from the provider itself over TLS, so its signature adds nothing
    /// (OpenID Connect Core 1.0, section 3.1.3.7, number 6).
    fn user(self, token: &str, client: &str, nonce: &str) -> Option<String> {
        #[derive(Deserialize)]
        struct Claims {
            iss: String,
            aud: String,
            exp: u64,
            nonce: String,
            sub: String,
        }
        let claims = BASE64.decode(token.split('.').nth(1)?.as_bytes()).ok()?;
        let claims: Claims = serde_json::from_slice(&claims).ok()?;
        let issuer = match self {
            Apple => claims.iss == "https://appleid.apple.com",
            _ => ["https://accounts.google.com", "accounts.google.com"]
                .contains(&claims.iss.as_str()),
        };
        let valid = issuer
            && claims.aud == client
            && claims.exp > now()
            && claims.nonce == nonce
            && !claims.sub.is_empty();
        valid.then_some(claims.sub)
    }

    fn secret(self, app: &App) -> Answer<String> {
        if self != Apple {
            return self.var(app, "CLIENT_SECRET");
        }
        // Apple wants a text that is signed with a key, and that ends.
        let key = SigningKey::from_pkcs8_pem(&self.var(app, "PRIVATE_KEY")?)
            .map_err(|_| crate::wrong("APPLE_PRIVATE_KEY"))?;
        let header = json!({ "alg": "ES256", "kid": self.var(app, "KEY_ID")? });
        let claims = json!({
            "iss": self.var(app, "TEAM_ID")?,
            "iat": app.now,
            "exp": app.now + CODE_SECONDS,
            "aud": "https://appleid.apple.com",
            "sub": self.var(app, "CLIENT_ID")?,
        });
        let text = [header, claims].map(|part| BASE64.encode(part.to_string().as_bytes()));
        let text = text.join(".");
        let signature: Signature = key.sign(text.as_bytes());
        Ok(format!("{text}.{}", BASE64.encode(&signature.to_bytes())))
    }
}

/// What comes back in the URL. It does not tell the secret in the cookie.
fn state(app: &App, secret: &[u8; 32]) -> String {
    BASE64.encode(&mac(&app.session_key, "state", secret))
}

fn challenge(secret: &[u8; 32]) -> String {
    BASE64.encode(&Sha256::digest(BASE64.encode(secret)))
}

/// Asks another service. It never follows a redirect, because it has secrets with it.
pub async fn send(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> Answer<worker::Response> {
    let all = Headers::new();
    all.set("Accept", "application/json")?;
    all.set("User-Agent", "sei-sign-in")?;
    for (name, value) in headers {
        all.set(name, value)?;
    }
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(all)
        .with_redirect(RequestRedirect::Manual)
        .with_body(body.map(Into::into));
    let response = Fetch::Request(Request::new_with_init(url, &init)?)
        .send()
        .await?;
    if response.status_code() / 100 != 2 {
        worker::console_error!("another service answered {}", response.status_code());
        return Err(Refused(
            502,
            "failed",
            "Another service that this needs did not answer. Start again in a while.",
        ));
    }
    Ok(response)
}

async fn ask<T: DeserializeOwned>(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> Answer<T> {
    let mut response = send(method, url, headers, body).await?;
    // An error of GitHub has status 200 too, and then no token.
    response.json().await.map_err(|_| UNFINISHED)
}
