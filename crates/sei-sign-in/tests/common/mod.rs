//! The real Worker as `wrangler` runs it on this computer, and what it talks to: made-up identity
//! providers and a made-up mail service.

mod others;

pub use others::{Others, Twist};

use data_encoding::HEXLOWER;
use ed25519_dalek::{Signer, SigningKey};
use reqwest::{Client, Method, StatusCode, Url, header::HeaderMap, redirect::Policy};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::{Child, Command},
};

pub const ORIGIN: &str = "https://id.sei.dev";
const HERE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../sei-sign-in");

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Below the ones that the system hands out: it could give one of those to a connection before the
/// program that is to listen there starts.
fn free_port() -> u16 {
    use std::hash::{BuildHasher, RandomState};
    loop {
        let port = 10_000 + (RandomState::new().hash_one(0) % 20_000) as u16;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn wrangler(args: &[&str]) -> Command {
    let mut command = Command::new("node");
    command
        .args(["node_modules/wrangler/bin/wrangler.js"])
        .args(args)
        .current_dir(HERE)
        // Nothing here may use an account or report anything.
        .env_remove("CLOUDFLARE_API_TOKEN")
        .env("WRANGLER_SEND_METRICS", "false")
        .env("CI", "1")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

pub struct Service {
    /// Where it listens. It takes itself to be at [`ORIGIN`].
    pub url: String,
    pub others: Others,
    pub output: Arc<Mutex<String>>,
    pub state: tempfile::TempDir,
    child: Child,
}

impl Drop for Service {
    fn drop(&mut self) {
        // Its whole group: `wrangler` runs the Worker in a process of its own.
        if let Some(pid) = self.child.id() {
            let group = format!("-{pid}");
            std::process::Command::new("kill")
                .args(["-TERM", "--", &group])
                .status()
                .ok();
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

impl Service {
    pub async fn start() -> Self {
        // For plain HTTP on this computer: any will do.
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let installed = Path::new(HERE).join("node_modules/wrangler").exists();
        assert!(installed, "run `npm ci --ignore-scripts` in {HERE}");
        let state = tempfile::tempdir().unwrap();
        let path = state.path().to_str().unwrap();
        let others = Others::start().await;
        let env = state.path().join("env");
        std::fs::write(&env, others.settings()).unwrap();
        let migrate = [
            "d1",
            "migrations",
            "apply",
            "sei-sign-in",
            "--local",
            "--persist-to",
            path,
        ];
        let migrated = wrangler(&migrate).output().await.unwrap();
        assert!(migrated.status.success(), "{migrated:?}");
        let port = free_port().to_string();
        let mut child = wrangler(&[
            "dev",
            "--local",
            "--ip",
            "127.0.0.1",
            "--port",
            &port,
            "--inspector-port",
            "0",
            "--persist-to",
            path,
            "--env-file",
            env.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .expect("node runs `wrangler`");
        let output = Arc::new(Mutex::new(String::new()));
        tokio::spawn(collect(child.stdout.take().unwrap(), output.clone()));
        tokio::spawn(collect(child.stderr.take().unwrap(), output.clone()));
        let mut service = Self {
            url: format!("http://127.0.0.1:{port}"),
            others,
            output,
            state,
            child,
        };
        // The first start compiles the Worker.
        for _ in 0..1200 {
            if service.output.lock().unwrap().contains("Ready on") {
                return service;
            }
            if service.child.try_wait().unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("no start: {}", service.output.lock().unwrap());
    }

    /// Runs SQL as the operator does, and gives the rows.
    pub async fn sql(&self, sql: &str) -> Value {
        let path = self.state.path().to_str().unwrap();
        let done = wrangler(&[
            "d1",
            "execute",
            "sei-sign-in",
            "--local",
            "--persist-to",
            path,
            "--json",
            "--command",
            sql,
        ])
        .output()
        .await
        .unwrap();
        assert!(done.status.success(), "{done:?}");
        let mut result: Value = serde_json::from_slice(&done.stdout).unwrap();
        result[0]["results"].take()
    }

    /// Makes everything that is not kept this much older.
    pub async fn age(&self, seconds: u64) {
        self.sql(&format!("UPDATE logins SET expires = expires - {seconds}"))
            .await;
        self.sql(&format!(
            "UPDATE counters SET expires = expires - {seconds}"
        ))
        .await;
    }

    pub async fn block_list(&self, after: u64) -> Value {
        let url = format!("{}/v1/blocked?after={after}", self.url);
        let answer = reqwest::get(url).await.unwrap();
        assert_eq!(answer.status(), 200);
        answer.json::<Value>().await.unwrap()["blocked"].take()
    }

    pub async fn post(&self, path: &str, body: Value, from: &str) -> (u16, Value) {
        let answer = Client::new()
            .post(format!("{}{path}", self.url))
            .header("CF-Connecting-IP", from)
            .json(&body)
            .send()
            .await
            .unwrap();
        (answer.status().as_u16(), answer.json().await.unwrap())
    }

    pub fn browser(&self) -> Browser<'_> {
        Browser {
            service: self,
            http: Client::builder().redirect(Policy::none()).build().unwrap(),
            cookies: HashMap::new(),
            address: "192.0.2.1".into(),
        }
    }
}

async fn collect(from: impl AsyncRead + Unpin, to: Arc<Mutex<String>>) {
    let mut lines = BufReader::new(from).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        *to.lock().unwrap() += &format!("{line}\n");
    }
}

/// A Space that signs in as `docs/interfaces.md` says.
pub struct Space {
    pub key: SigningKey,
    pub login: [u8; 16],
    pub code: String,
}

impl Space {
    pub fn new(n: u8) -> Self {
        Self {
            key: SigningKey::from_bytes(&[n; 32]),
            login: [n; 16],
            code: String::new(),
        }
    }

    pub fn endpoint(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn request(&self, time: u64, origin: &str) -> Value {
        let statement = [
            b"sei-relay-login-request-v1\0",
            &self.login[..],
            &time.to_be_bytes(),
            origin.as_bytes(),
        ];
        let mut request = self.signed(&statement.concat());
        request["time"] = time.into();
        request
    }

    pub fn collection(&self, origin: &str) -> Value {
        let statement = [
            b"sei-relay-login-collect-v1\0",
            &self.login[..],
            origin.as_bytes(),
        ];
        self.signed(&statement.concat())
    }

    fn signed(&self, statement: &[u8]) -> Value {
        json!({
            "space": HEXLOWER.encode(&self.endpoint()),
            "login": HEXLOWER.encode(&self.login),
            "signature": HEXLOWER.encode(&self.key.sign(statement).to_bytes()),
        })
    }

    /// Asks for a code.
    pub async fn start(service: &Service, n: u8) -> Self {
        let mut space = Self::new(n);
        let request = space.request(now(), ORIGIN);
        let from = format!("198.51.100.{n}");
        let (status, answer) = service.post("/v1/login", request, &from).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["expires_in"], 600);
        space.code = answer["code"].as_str().unwrap().to_owned();
        space
    }

    pub async fn collect(&self, service: &Service) -> (u16, Value) {
        let collection = self.collection(ORIGIN);
        service
            .post("/v1/certificate", collection, "198.51.100.9")
            .await
    }

    /// The account in the certificate that this Space gets now.
    pub async fn account(&self, service: &Service) -> String {
        let (status, answer) = self.collect(service).await;
        assert_eq!(status, 200, "{answer}");
        let keys = [(3, others::certificate_key().verifying_key())];
        let certificate = answer["certificate"].as_str().unwrap();
        match sei_relay_grant::verify(certificate, &self.endpoint(), now(), &keys) {
            Ok(sei_relay_grant::Verified::Space { account }) => HEXLOWER.encode(&account),
            other => panic!("{other:?}"),
        }
    }
}

pub struct Page {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
}

impl Page {
    #[track_caller]
    pub fn shows(&self, status: u16, text: &str) {
        assert_eq!(self.status, status, "{}", self.text);
        assert!(self.text.contains(text), "no {text:?} in {}", self.text);
    }
}

#[derive(Clone)]
pub struct Browser<'a> {
    pub service: &'a Service,
    http: Client,
    pub cookies: HashMap<String, String>,
    pub address: String,
}

impl Browser<'_> {
    pub fn cookie_header(&self) -> String {
        let cookies = self.cookies.iter();
        let cookies: Vec<_> = cookies
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        cookies.join("; ")
    }

    /// One request, without following where it leads.
    pub async fn once(
        &mut self,
        method: Method,
        url: &str,
        form: &[(&str, &str)],
        origin: Option<&str>,
    ) -> Page {
        let ours = url
            .strip_prefix(ORIGIN)
            .or(url.starts_with('/').then_some(url));
        let mut request = match ours {
            Some(path) => self
                .http
                .request(method.clone(), format!("{}{path}", self.service.url))
                .header("CF-Connecting-IP", &self.address)
                .header("Cookie", self.cookie_header()),
            None => self.http.request(method.clone(), url),
        };
        if let Some(origin) = origin {
            request = request.header("Origin", origin);
        }
        if method == Method::POST {
            request = request.form(form);
        }
        let answer = request.send().await.unwrap();
        for cookie in answer.headers().get_all("Set-Cookie") {
            let (cookie, rest) = cookie.to_str().unwrap().split_once("; ").unwrap();
            let (name, value) = cookie.split_once('=').unwrap();
            assert!(name.starts_with("__Host-"), "{name}");
            assert!(
                rest.starts_with("Path=/; ") && rest.ends_with("; Secure; HttpOnly; SameSite=Lax"),
                "{rest}"
            );
            if rest.contains("Max-Age=0;") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.into(), value.into());
            }
        }
        Page {
            status: answer.status(),
            headers: answer.headers().clone(),
            text: answer.text().await.unwrap(),
        }
    }

    async fn follow(&mut self, mut page: Page) -> Page {
        while page.status == 303 {
            let to = page.headers["Location"].to_str().unwrap().to_owned();
            page = self.once(Method::GET, &to, &[], None).await;
        }
        page
    }

    pub async fn get(&mut self, url: &str) -> Page {
        let page = self.once(Method::GET, url, &[], None).await;
        self.follow(page).await
    }

    pub async fn post(&mut self, path: &str, form: &[(&str, &str)]) -> Page {
        let page = self.once(Method::POST, path, form, Some(ORIGIN)).await;
        self.follow(page).await
    }

    /// Goes to the provider and stops before coming back.
    pub async fn way_back(&mut self, provider: &str) -> Url {
        let to = self
            .once(Method::GET, &format!("/sign-in/{provider}"), &[], None)
            .await;
        let to = to.headers["Location"].to_str().unwrap().to_owned();
        let back = self.once(Method::GET, &to, &[], None).await;
        assert_eq!(back.status, 303, "{}", back.text);
        back.headers["Location"].to_str().unwrap().parse().unwrap()
    }

    /// `user` signs in with a provider, or by mail when `how` is `email`.
    pub async fn sign_in(&mut self, how: &str, user: &str) -> Page {
        if how != "email" {
            self.service.others.user(user);
            return self.get(&format!("/sign-in/{how}")).await;
        }
        let page = self.post("/email", &[("email", user)]).await;
        page.shows(200, "We sent a code");
        let code = self.service.others.mail_code(user);
        self.post("/email/code", &[("code", &code)]).await
    }

    pub async fn connect(&mut self, space: &Space) -> Page {
        self.post("/code", &[("code", &space.code)]).await;
        self.post("/confirm", &[("code", &space.code)]).await
    }
}
