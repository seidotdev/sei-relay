//! What the service talks to. They refuse what the real ones refuse.

use axum::{
    Form, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use data_encoding::BASE64URL_NOPAD as BASE64;
use p256::{
    ecdsa::{Signature, SigningKey, signature::Verifier},
    pkcs8::EncodePrivateKey,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

fn apple_key() -> SigningKey {
    SigningKey::from_slice(&[66; 32]).unwrap()
}

pub fn certificate_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[33; 32])
}

/// What an ID token says that it should not.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Twist {
    None,
    Nonce,
    Audience,
    Issuer,
    Expired,
}

#[derive(Default)]
struct Shared {
    user: String,
    twist: Option<Twist>,
    codes: usize,
    /// By code: what the browser came with, and who said yes.
    given: HashMap<String, (HashMap<String, String>, String)>,
    mail: Vec<Value>,
}

#[derive(Clone)]
pub struct Others {
    pub url: String,
    shared: Arc<Mutex<Shared>>,
}

type Fields = HashMap<String, String>;

impl Others {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let others = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            shared: Arc::default(),
        };
        let router = Router::new()
            .route("/{provider}/authorize", get(authorize))
            .route("/{provider}/token", post(token))
            .route("/github/user", get(user))
            .route("/mail", post(mail))
            .with_state(others.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        others
    }

    /// Variables and secrets for the service. All are made up.
    pub fn settings(&self) -> String {
        let url = &self.url;
        let mut text = String::new();
        for name in ["google", "github", "apple"] {
            let upper = name.to_uppercase();
            text += &format!("{upper}_CLIENT_ID={name}-client\n");
            text += &format!("{upper}_CLIENT_SECRET={name}-secret\n");
            text += &format!("{upper}_AUTHORIZE_URL={url}/{name}/authorize\n");
            text += &format!("{upper}_TOKEN_URL={url}/{name}/token\n");
        }
        text += &format!("GITHUB_USER_URL={url}/github/user\n");
        text += "APPLE_TEAM_ID=TEAM\nAPPLE_KEY_ID=KEY\n";
        let key = p256::SecretKey::from(apple_key())
            .to_pkcs8_pem(Default::default())
            .unwrap();
        text += &format!("APPLE_PRIVATE_KEY=\"{}\"\n", key.trim());
        text += &format!("MAIL_URL={url}/mail\nMAIL_FROM=Sei <sign-in@example.com>\n");
        text += "MAIL_TOKEN=mail-secret\n";
        text += &format!("CERTIFICATE_KEY=3:{}\n", "21".repeat(32));
        text += &format!("DIGEST_KEY=1:{}\n", "44".repeat(32));
        text += &format!("SESSION_KEY={}\n", "55".repeat(32));
        text
    }

    /// Who sits at the browser now.
    pub fn user(&self, user: &str) {
        self.shared.lock().unwrap().user = user.into();
    }

    pub fn twist(&self, twist: Twist) {
        self.shared.lock().unwrap().twist = Some(twist);
    }

    pub fn mails(&self) -> usize {
        self.shared.lock().unwrap().mail.len()
    }

    /// The code in the last message to this address.
    pub fn mail_code(&self, to: &str) -> String {
        let shared = self.shared.lock().unwrap();
        let to = to.to_lowercase();
        let mail = shared.mail.iter().rev().find(|mail| mail["to"] == to);
        let text = mail.expect("a message")["text"].as_str().unwrap();
        text[..9].to_owned()
    }
}

fn no(why: impl std::fmt::Display) -> Response {
    (StatusCode::BAD_REQUEST, format!("the provider says: {why}")).into_response()
}

async fn authorize(
    State(others): State<Others>,
    Path(provider): Path<String>,
    Query(asked): Query<Fields>,
) -> Response {
    // Only the address that is registered, letter by letter.
    let redirect = format!("https://id.sei.dev/callback/{provider}");
    if asked["redirect_uri"] != redirect {
        return no("this address is not registered");
    }
    if asked["client_id"] != format!("{provider}-client") || asked["response_type"] != "code" {
        return no("who are you?");
    }
    let tied = match provider.as_str() {
        "github" => asked["code_challenge_method"] == "S256" && !asked.contains_key("scope"),
        "google" => asked["scope"] == "openid" && asked.contains_key("nonce"),
        _ => asked["response_mode"] == "query" && !asked.contains_key("scope"),
    };
    if !tied {
        return no("wrong parameters");
    }
    let mut shared = others.shared.lock().unwrap();
    shared.codes += 1;
    let code = format!("private-code-{}.", shared.codes);
    let back = format!("{redirect}?code={code}&state={}", asked["state"]);
    let user = shared.user.clone();
    shared.given.insert(code, (asked, user));
    (StatusCode::SEE_OTHER, [(header::LOCATION, back)]).into_response()
}

async fn token(
    State(others): State<Others>,
    Path(provider): Path<String>,
    Form(form): Form<Fields>,
) -> Response {
    let mut shared = others.shared.lock().unwrap();
    // A code works once.
    let Some((asked, user)) = shared.given.remove(&form["code"]) else {
        // As GitHub does it.
        return Json(json!({ "error": "bad_verification_code" })).into_response();
    };
    if form["redirect_uri"] != asked["redirect_uri"]
        || form["client_id"] != asked["client_id"]
        || form["grant_type"] != "authorization_code"
    {
        return no("not what was asked for");
    }
    let secret = &form["client_secret"];
    let known = match provider.as_str() {
        "apple" => apple_secret(secret).is_some(),
        _ => *secret == format!("{provider}-secret"),
    };
    if !known {
        return no("wrong secret");
    }
    if provider == "github" {
        let hash = Sha256::digest(form["code_verifier"].as_bytes());
        if BASE64.encode(&hash) != asked["code_challenge"] {
            return no("wrong verifier");
        }
        return Json(json!({ "access_token": user, "token_type": "bearer" })).into_response();
    }
    let twist = shared.twist.unwrap_or(Twist::None);
    let issuer = match provider.as_str() {
        "apple" => "https://appleid.apple.com",
        _ => "https://accounts.google.com",
    };
    let or =
        |twisted, wrong: &str, right: &str| if twist == twisted { wrong } else { right }.to_owned();
    let claims = json!({
        "iss": or(Twist::Issuer, "https://example.com", issuer),
        "aud": or(Twist::Audience, "another-client", &form["client_id"]),
        "exp": if twist == Twist::Expired { super::now() - 1 } else { super::now() + 3600 },
        "nonce": or(Twist::Nonce, "of-another-sign-in", &asked["nonce"]),
        "sub": user,
        "email": "private.name@example.com",
    });
    let claims = BASE64.encode(claims.to_string().as_bytes());
    Json(json!({ "id_token": format!("e30.{claims}.c2ln") })).into_response()
}

/// Checks the text that Apple takes for a secret.
fn apple_secret(secret: &str) -> Option<()> {
    let (text, signature) = secret.rsplit_once('.')?;
    let signature = BASE64.decode(signature.as_bytes()).ok()?;
    let signature = Signature::from_slice(&signature).ok()?;
    let key = apple_key();
    key.verifying_key()
        .verify(text.as_bytes(), &signature)
        .ok()?;
    let (header, claims) = text.split_once('.')?;
    let json = |part: &str| -> Option<Value> {
        serde_json::from_slice(&BASE64.decode(part.as_bytes()).ok()?).ok()
    };
    let (header, claims) = (json(header)?, json(claims)?);
    let right = header["alg"] == "ES256"
        && header["kid"] == "KEY"
        && claims["iss"] == "TEAM"
        && claims["sub"] == "apple-client"
        && claims["aud"] == "https://appleid.apple.com"
        && claims["exp"].as_u64()? > super::now();
    right.then_some(())
}

async fn user(headers: HeaderMap) -> Response {
    let token = headers[header::AUTHORIZATION].to_str().unwrap();
    // GitHub refuses requests without this.
    assert!(headers.contains_key(header::USER_AGENT));
    let id: u64 = token["Bearer ".len()..].parse().unwrap();
    Json(json!({ "id": id, "login": "private-name", "email": "private.name@example.com" }))
        .into_response()
}

async fn mail(
    State(others): State<Others>,
    headers: HeaderMap,
    Json(mail): Json<Value>,
) -> StatusCode {
    if headers[header::AUTHORIZATION] != "Bearer mail-secret" {
        return StatusCode::UNAUTHORIZED;
    }
    others.shared.lock().unwrap().mail.push(mail);
    StatusCode::ACCEPTED
}
