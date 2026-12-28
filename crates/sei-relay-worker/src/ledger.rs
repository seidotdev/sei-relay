//! The one object that knows what every account has used today, and who is blocked.
//!
//! A Space takes messages from here before it uses them, so the limits of a day hold for all
//! Spaces together. Days are those of UTC, because the allowance of the platform is.
//!
//! It does not store which Space an account has, only the platform's own number of its object. It
//! keeps that while the Space or its devices are here, and when it does not hear that an account has
//! left, until the second midnight.

use crate::now;
use sei_relay_rules::Refusal;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use worker::{
    DurableObject, Env, Fetch, Method, Request, RequestInit, Response, Result, SqlStorage,
    SqlStorageValue, State, Stub, durable_object, js_sys, wasm_bindgen,
};

/// Milliseconds.
pub const DAY: u64 = 24 * 60 * 60 * 1000;
const POLL: i64 = 60 * 1000;
/// How many days it keeps what was used.
const KEPT: u64 = 7;
/// Messages a day when the variables make no sense.
const RELAY: u32 = 1_200_000;
const ACCOUNT: u32 = 300_000;

/// Whose use a row counts when it is that of all accounts.
const ALL: &str = "";

const TABLES: &str = "
CREATE TABLE IF NOT EXISTS spent (day INTEGER, account TEXT, messages INTEGER NOT NULL,
  PRIMARY KEY (day, account)) WITHOUT ROWID;
-- Where the Spaces are, with each account that they use at the same time.
CREATE TABLE IF NOT EXISTS present (object TEXT, account TEXT, day INTEGER NOT NULL,
  PRIMARY KEY (object, account)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocked (number INTEGER PRIMARY KEY, account TEXT NOT NULL);
-- Has a row once the whole list of blocked accounts was read.
CREATE TABLE IF NOT EXISTS complete (once INTEGER PRIMARY KEY);
";

/// The table before that one, where a Space had one account at most.
const BEFORE: &str = "
INSERT OR IGNORE INTO present SELECT object, account, day FROM here;
DROP TABLE here;
";

/// What a Space asks for.
#[derive(Serialize, Deserialize)]
pub struct Take {
    pub account: String,
    /// The number of its object.
    pub object: String,
    /// All accounts that it uses now. A Space of the version before does not say it.
    #[serde(default)]
    pub here: BTreeSet<String>,
    pub messages: u32,
    /// When a login is over, in milliseconds since 1970.
    pub until: Option<u64>,
}

/// Who is not at the object with this number any more.
#[derive(Serialize, Deserialize)]
pub struct Left {
    pub object: String,
    /// Nobody is, without one.
    pub account: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub enum Answer {
    /// So many messages, on this day.
    Taken {
        messages: u32,
        day: u64,
    },
    Refused(String),
    /// Nothing was taken: it had to read who is blocked first, and whoever asks may have left
    /// meanwhile. Or the login is over.
    AskAgain,
    /// Nothing is left until this time, in milliseconds since 1970.
    UsedUp {
        until: u64,
        /// For nobody. Otherwise only for this account, also when it does not say.
        #[serde(default)]
        all: bool,
    },
}

/// What a client gets to read when nothing is left before `until`.
pub fn used_up(until: u64, all: bool) -> String {
    let date = js_sys::Date::new(&(until as f64).into()).to_iso_string();
    let date = String::from(date);
    let word = match all {
        true => Refusal::RelayUsedUp,
        false => Refusal::ShareUsedUp,
    };
    let word = word.code();
    format!("{word}: open again on {}", &date[..10])
}

/// Asks an object that `path` be done.
pub async fn ask(stub: Stub, path: &str, body: Option<&str>) -> Result<Response> {
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(body.map(Into::into));
    let request = Request::new_with_init(&format!("https://object/{path}"), &init)?;
    let answer = stub.fetch_with_request(request).await?;
    if answer.status_code() == 200 {
        return Ok(answer);
    }
    Err(format!("an object answers {}", answer.status_code()).into())
}

pub fn stub(env: &Env) -> Result<Stub> {
    env.durable_object("LEDGER")?.get_by_name("ledger")
}

#[derive(Deserialize)]
struct Page {
    blocked: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    number: i64,
    account: String,
}

#[derive(Deserialize)]
struct Number {
    n: i64,
}

#[derive(Deserialize)]
struct Here {
    object: String,
    account: String,
}

#[derive(Serialize, Deserialize)]
struct Spent {
    day: u64,
    account: String,
    messages: u64,
}

#[durable_object]
pub struct Ledger {
    state: State,
    env: Env,
    sql: SqlStorage,
}

impl DurableObject for Ledger {
    fn new(state: State, env: Env) -> Self {
        let sql = state.storage().sql();
        sql.exec(TABLES, None).expect("the tables can be made");
        let ledger = Self { state, env, sql };
        ledger
            .bring_up_to_date()
            .expect("the old table can be read");
        ledger
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        match request.path().as_str() {
            "/take" => Response::from_json(&self.take(request.json().await?).await?),
            "/left" => {
                let Left { object, account } = request.json().await?;
                match account {
                    Some(account) => self.forget(&object, &account)?,
                    None => {
                        self.run("DELETE FROM present WHERE object = ?", [object.into()])?;
                    }
                }
                Response::ok("")
            }
            "/accounts" => {
                let all = "SELECT day, account, messages FROM spent ORDER BY day, messages DESC";
                Response::from_json(&self.sql.exec(all, None)?.to_array::<Spent>()?)
            }
            "/end" => {
                self.end("SELECT object, account FROM present", "end")
                    .await?;
                Response::ok("")
            }
            _ => Response::error("", 404),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        let today = now() / DAY;
        // A Space that is here takes something every day, so these were lost.
        self.run("DELETE FROM present WHERE day + 1 < ?", [number(today)])?;
        self.run(
            "DELETE FROM spent WHERE day + ? < ?",
            [number(KEPT), number(today)],
        )?;
        self.pull().await;
        let blocked = "SELECT object, account FROM present \
                       WHERE account IN (SELECT account FROM blocked)";
        let ended = self.end(blocked, "block").await;
        // It asks for the list only while somebody is here.
        if self.count("SELECT count(*) AS n FROM present", [])? > 0 {
            self.state.storage().set_alarm(POLL).await?;
        }
        ended?;
        Response::empty()
    }
}

impl Ledger {
    fn bring_up_to_date(&self) -> Result<()> {
        let old = "SELECT count(*) AS n FROM sqlite_master WHERE name = 'here'";
        if self.count(old, [])? == 0 {
            return Ok(());
        }
        let storage = self.state.storage();
        storage.transaction_sync(|| self.sql.exec(BEFORE, None).map(drop))
    }

    fn forget(&self, object: &str, account: &str) -> Result<()> {
        self.run(
            "DELETE FROM present WHERE object = ? AND account = ?",
            [object.into(), account.into()],
        )
    }

    async fn take(&self, take: Take) -> Result<Answer> {
        let storage = self.state.storage();
        let complete = "SELECT count(*) AS n FROM complete";
        if self.env.var("BLOCK_LIST").is_ok() && self.count(complete, [])? == 0 {
            // Nobody gets in before it is known who is blocked, also not while another one waits.
            self.try_pull().await?;
            return Ok(Answer::AskAgain);
        }
        let blocked = "SELECT count(*) AS n FROM blocked WHERE account = ?";
        if self.count(blocked, [(*take.account).into()])? > 0 {
            return Ok(Answer::Refused(Refusal::Blocked.code().into()));
        }
        // Nobody would use what it takes. From here to the end of the transaction nothing waits.
        if take.until.is_some_and(|until| until <= now()) {
            return Ok(Answer::AskAgain);
        }
        let day = now() / DAY;
        let limit = |name, or| {
            let set = self.env.var(name).ok();
            i64::from(
                set.and_then(|set| set.to_string().parse().ok())
                    .unwrap_or(or),
            )
        };
        // The account goes first: a client may try another relay when this one has nothing for anybody.
        let limits = [
            (&*take.account, limit("ACCOUNT_MESSAGES", ACCOUNT)),
            (ALL, limit("RELAY_MESSAGES", RELAY)),
        ];
        // Both or none.
        let taken = storage.transaction_sync(|| {
            let mut messages = i64::from(take.messages);
            for (who, limit) in limits {
                let spent = "SELECT coalesce(sum(messages), 0) AS n FROM spent \
                             WHERE day = ? AND account = ?";
                let spent = self.count(spent, [number(day), who.into()])?;
                messages = messages.min(limit - spent);
                if messages <= 0 {
                    return Ok(Err(who == ALL));
                }
            }
            for (who, _) in limits {
                self.run(
                    "INSERT INTO spent VALUES (?, ?, ?) ON CONFLICT \
                     DO UPDATE SET messages = messages + excluded.messages",
                    [number(day), who.into(), messages.into()],
                )?;
            }
            self.run(
                "INSERT OR REPLACE INTO present VALUES (?, ?, ?)",
                [(*take.object).into(), (*take.account).into(), number(day)],
            )?;
            // Only the newest connection there takes something. Others with another account stay known.
            // One that has left does not. It is not deleted: this may come late, after a new login.
            for account in &take.here {
                self.run(
                    "UPDATE present SET day = ?1 WHERE object = ?2 AND account = ?3 AND day < ?1",
                    [number(day), (*take.object).into(), (**account).into()],
                )?;
            }
            Ok(Ok(messages as u32))
        })?;
        // Without an alarm nobody has asked for the list lately. It is renewed at once, but the
        // login does not wait for that: the sign-in service may be away.
        if taken.is_ok() && storage.get_alarm().await?.is_none() {
            storage.set_alarm(0).await?;
        }
        Ok(match taken {
            Ok(messages) => Answer::Taken { messages, day },
            Err(all) => Answer::UsedUp {
                until: (day + 1) * DAY,
                all,
            },
        })
    }

    /// Asks the sign-in service who else is blocked. After an error it goes on with what it knows.
    async fn pull(&self) {
        if let Err(error) = self.try_pull().await {
            worker::console_error!("no block list: {error}");
        }
    }

    async fn try_pull(&self) -> Result<()> {
        let Ok(url) = self.env.var("BLOCK_LIST") else {
            return Ok(());
        };
        let newest = "SELECT coalesce(max(number), 0) AS n FROM blocked";
        loop {
            let after = self.count(newest, [])?;
            let page = Fetch::Url(format!("{url}?after={after}").parse()?);
            let signal = worker::web_sys::AbortSignal::timeout_with_u32(10_000);
            let mut page = page.send_with_signal(&signal.into()).await?;
            if page.status_code() != 200 {
                return Err(format!("status {}", page.status_code()).into());
            }
            let page: Page = page.json().await?;
            if page.blocked.is_empty() {
                return self.run("INSERT OR IGNORE INTO complete VALUES (1)", []);
            }
            let mut last = after;
            for entry in &page.blocked {
                let id = data_encoding::HEXLOWER.decode(entry.account.as_bytes());
                if entry.number <= last || !id.is_ok_and(|id| id.len() == 16) {
                    return Err("it makes no sense".into());
                }
                last = entry.number;
            }
            for entry in page.blocked {
                let row = [entry.number.into(), entry.account.into()];
                self.run("INSERT OR IGNORE INTO blocked VALUES (?, ?)", row)?;
            }
        }
    }

    /// Asks the objects in `which` for `path`, which ends all their connections. One that fails does not keep
    /// the others.
    async fn end(&self, which: &str, path: &str) -> Result<()> {
        let mut result = Ok(());
        let all: Vec<Here> = self.sql.exec(which, None)?.to_array()?;
        for Here { object, account } in all {
            // It can have left while another one was asked.
            let still = "SELECT count(*) AS n FROM present WHERE object = ? AND account = ?";
            if self.count(still, [(*object).into(), (*account).into()])? == 0 {
                continue;
            }
            let spaces = self.env.durable_object("SPACES")?;
            let space = spaces.id_from_string(&object)?.get_stub()?;
            match ask(space, path, Some(&account)).await {
                Ok(_) => self.forget(&object, &account)?,
                Err(error) => result = Err(error),
            }
        }
        result
    }

    fn run<const N: usize>(&self, query: &str, values: [SqlStorageValue; N]) -> Result<()> {
        self.sql.exec(query, Some(values.to_vec())).map(drop)
    }

    fn count<const N: usize>(&self, query: &str, values: [SqlStorageValue; N]) -> Result<i64> {
        let row: Number = self.sql.exec(query, Some(values.to_vec()))?.one()?;
        Ok(row.n)
    }
}

fn number(n: u64) -> SqlStorageValue {
    (n as i64).into()
}
