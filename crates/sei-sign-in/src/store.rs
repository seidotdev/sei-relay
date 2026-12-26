//! What is kept. `migrations/` has the tables.

use crate::{Answer, TOO_MANY, crypto::mac};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use worker::{D1Database, query};

pub struct Store {
    db: D1Database,
    key: [u8; 32],
}

/// What a Space gets for its login.
pub enum Outcome {
    /// Nobody asked for this login, or it has expired, or its account is gone.
    Unknown,
    Waiting,
    Blocked,
    Confirmed(String),
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    number: u64,
    account: String,
}

#[derive(Deserialize)]
struct Account {
    account: Option<String>,
}

impl Store {
    pub fn new(db: D1Database, key: [u8; 32]) -> Self {
        Self { db, key }
    }

    /// Codes and counted addresses are kept like this. A copy of the tables does not tell them.
    fn hidden(&self, purpose: &str, value: &str) -> String {
        HEXLOWER.encode(&mac(&self.key, purpose, value.as_bytes()))
    }

    /// Counts one more `what` of `whose`, and refuses it when there were `most` in `seconds`.
    /// Then it writes nothing.
    pub async fn count(
        &self,
        what: &str,
        whose: &str,
        most: u32,
        seconds: u64,
        now: u64,
    ) -> Answer<()> {
        let counted = query!(
            &self.db,
            "INSERT INTO counters (name, count, expires) VALUES (?1, 1, ?2)
             ON CONFLICT (name) DO UPDATE SET
               count = CASE WHEN expires <= ?3 THEN 1 ELSE count + 1 END,
               expires = CASE WHEN expires <= ?3 THEN ?2 ELSE expires END
             WHERE expires <= ?3 OR count < ?4
             RETURNING count",
            self.hidden(what, whose),
            now + seconds,
            now,
            most
        )?
        .first::<u32>(Some("count"))
        .await?;
        counted.map(|_| ()).ok_or(TOO_MANY)
    }

    /// Takes back one that was counted.
    pub async fn uncount(&self, what: &str, whose: &str) -> Answer<()> {
        let name = self.hidden(what, whose);
        query!(
            &self.db,
            "UPDATE counters SET count = count - 1 WHERE name = ?1 AND count > 0",
            name
        )?
        .run()
        .await?;
        Ok(())
    }

    /// False when this login has been here already.
    pub async fn add_login(
        &self,
        login: &str,
        space: &str,
        code: &str,
        expires: u64,
    ) -> Answer<bool> {
        let added = query!(
            &self.db,
            "INSERT INTO logins (login, space, code, expires) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT DO NOTHING RETURNING login",
            login,
            space,
            self.hidden("login-code", code),
            expires
        )?
        .first::<String>(Some("login"))
        .await?;
        Ok(added.is_some())
    }

    /// The Space that waits with this code.
    pub async fn space(&self, code: &str, now: u64) -> Answer<Option<String>> {
        let space = query!(
            &self.db,
            "SELECT space FROM logins WHERE code = ?1 AND account IS NULL AND expires > ?2",
            self.hidden("login-code", code),
            now
        )?
        .first(Some("space"))
        .await?;
        Ok(space)
    }

    /// Puts the Space that waits with this code on the account of `digest`, which begins to exist
    /// here. `new` is its name then. One statement looks and writes, so of two people at the same
    /// moment one gets it.
    pub async fn confirm(&self, code: &str, digest: &str, new: &str, now: u64) -> Answer<Outcome> {
        let code = self.hidden("login-code", code);
        let results = self
            .db
            .batch(vec![
                query!(
                    &self.db,
                    "INSERT INTO accounts (account, digest, created_at) SELECT ?1, ?2, ?3
                     WHERE EXISTS (SELECT 1 FROM logins
                                   WHERE code = ?4 AND account IS NULL AND expires > ?3)
                     ON CONFLICT (digest) DO NOTHING",
                    new,
                    digest,
                    now,
                    &code
                )?,
                query!(
                    &self.db,
                    "UPDATE logins SET account =
                       (SELECT account FROM accounts WHERE digest = ?1 AND blocked_at IS NULL)
                     WHERE code = ?2 AND account IS NULL AND expires > ?3 RETURNING account",
                    digest,
                    &code,
                    now
                )?,
            ])
            .await?;
        let changed: Vec<Account> = match results.last() {
            Some(result) => result.results()?,
            None => vec![],
        };
        Ok(match changed.into_iter().next() {
            None => Outcome::Unknown,
            Some(Account { account: None }) => Outcome::Blocked,
            Some(Account {
                account: Some(account),
            }) => Outcome::Confirmed(account),
        })
    }

    pub async fn outcome(&self, login: &str, space: &str, now: u64) -> Answer<Outcome> {
        #[derive(Deserialize)]
        struct Row {
            confirmed: u8,
            account: Option<String>,
            blocked: u8,
        }
        let row = query!(
            &self.db,
            "SELECT logins.account IS NOT NULL AS confirmed, accounts.account,
                    accounts.blocked_at IS NOT NULL AS blocked
             FROM logins LEFT JOIN accounts ON accounts.account = logins.account
             WHERE login = ?1 AND space = ?2 AND expires > ?3",
            login,
            space,
            now
        )?
        .first::<Row>(None)
        .await?;
        Ok(match row {
            None => Outcome::Unknown,
            Some(row) if row.confirmed == 0 => Outcome::Waiting,
            Some(row) if row.blocked == 1 => Outcome::Blocked,
            Some(row) => row.account.map_or(Outcome::Unknown, Outcome::Confirmed),
        })
    }

    pub async fn is_blocked(&self, digest: &str) -> Answer<bool> {
        let blocked = query!(
            &self.db,
            "SELECT account FROM accounts WHERE digest = ?1 AND blocked_at IS NOT NULL",
            digest
        )?
        .first::<String>(Some("account"))
        .await?;
        Ok(blocked.is_some())
    }

    /// Deletes the account of `digest` unless it is blocked. The table puts it on the block list.
    pub async fn delete(&self, digest: &str) -> Answer<()> {
        query!(
            &self.db,
            "DELETE FROM accounts WHERE digest = ?1 AND blocked_at IS NULL",
            digest
        )?
        .run()
        .await?;
        Ok(())
    }

    pub async fn blocked_after(&self, number: u64) -> Answer<Vec<Entry>> {
        let entries = query!(
            &self.db,
            "SELECT number, account FROM blocked WHERE number > ?1 ORDER BY number LIMIT 1000",
            number
        )?
        .all()
        .await?;
        Ok(entries.results()?)
    }
}

pub async fn expire(db: &D1Database, now: u64) -> worker::Result<()> {
    db.batch(vec![
        query!(db, "DELETE FROM logins WHERE expires <= ?1", now)?,
        query!(db, "DELETE FROM counters WHERE expires <= ?1", now)?,
    ])
    .await?;
    Ok(())
}
