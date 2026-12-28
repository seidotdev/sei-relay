//! How many messages each account has sent today, and how many it may.
//!
//! An account can use several relays, and none of them asks another. So each has a fixed share of what
//! the account may have in a day, and nobody lends any.

use crate::{
    Result,
    limits::lock,
    month::{save, today},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};
use time::Date;

pub type Account = [u8; 16];

#[derive(Debug)]
pub struct Share {
    used: AtomicU64,
    /// 0 for no limit.
    limit: u64,
}

impl Share {
    /// Takes one message, unless none is left.
    pub fn take(&self) -> bool {
        self.used.fetch_add(1, Relaxed) < self.limit || self.limit == 0
    }

    pub fn is_used_up(&self) -> bool {
        self.limit > 0 && self.used() >= self.limit
    }

    pub fn used(&self) -> u64 {
        self.used.load(Relaxed)
    }
}

/// What is kept over a restart.
#[derive(Serialize, Deserialize)]
struct Kept {
    /// `2027-01-31`, in UTC.
    day: String,
    /// By account, as hexadecimal digits.
    messages: HashMap<String, u64>,
}

#[derive(Debug)]
pub struct Shares {
    file: Option<PathBuf>,
    limit: u64,
    today: Mutex<(String, HashMap<Account, Arc<Share>>)>,
}

impl Shares {
    pub fn open(file: Option<PathBuf>, limit: u64) -> Result<Self> {
        let day = today().to_string();
        let mut shares = Self {
            file,
            limit,
            today: Mutex::new((day, HashMap::new())),
        };
        let Some(file) = &shares.file else {
            return Ok(shares);
        };
        let kept: Kept = match std::fs::read(file) {
            Ok(text) => serde_json::from_slice(&text)
                .map_err(|error| format!("{}: {error}", file.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(shares),
            Err(error) => return Err(error.into()),
        };
        let mut accounts = HashMap::new();
        for (account, used) in kept.messages {
            let account = data_encoding::HEXLOWER.decode(account.as_bytes()).ok();
            let account = account.and_then(|account| Account::try_from(account).ok());
            let account = account.ok_or_else(|| format!("{}: no account", file.display()))?;
            accounts.insert(account, Arc::new(shares.share(used)));
        }
        shares.today = Mutex::new((kept.day, accounts));
        shares.turn(today());
        Ok(shares)
    }

    fn share(&self, used: u64) -> Share {
        Share {
            used: used.into(),
            limit: self.limit,
        }
    }

    pub fn of(&self, account: Account) -> Arc<Share> {
        let mut today = lock(&self.today);
        let new = || Arc::new(self.share(0));
        today.1.entry(account).or_insert_with(new).clone()
    }

    /// Gives everybody a whole share again on a later day than before. A clock may be set back.
    pub fn turn(&self, day: Date) {
        let day = day.to_string();
        let mut today = lock(&self.today);
        if day > today.0 {
            today.0 = day;
            today.1.retain(|_, share| {
                share.used.store(0, Relaxed);
                Arc::strong_count(share) > 1
            });
        }
    }

    // shortcut: a crash forgets what was used since the last time, which is a minute at most. Take
    // some ahead, as the Worker does, if that is ever too much.
    pub fn save(&self) -> Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        let today = lock(&self.today);
        let messages = today.1.iter();
        let messages = messages
            .map(|(account, share)| (data_encoding::HEXLOWER.encode(account), share.used()))
            .collect();
        let day = today.0.clone();
        save(file, &Kept { day, messages })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_outlives_a_restart_and_not_the_day() {
        let folder = std::env::temp_dir().join(format!("sei-relay-share-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let open = || Shares::open(Some(folder.join("day.json")), 3).unwrap();
        let shares = open();
        let one = shares.of([1; 16]);
        assert!(one.take() && one.take() && !one.is_used_up());
        shares.save().unwrap();
        let shares = open();
        let one = shares.of([1; 16]);
        assert!(one.take() && one.is_used_up() && !one.take());
        assert!(!shares.of([2; 16]).is_used_up());
        shares.turn(today().previous_day().unwrap());
        assert!(one.is_used_up(), "a clock that was set back gives nothing");
        shares.turn(today().next_day().unwrap());
        assert!(one.take() && shares.of([1; 16]).used() == 1);

        // Not 0 for a file that cannot be read.
        std::fs::write(folder.join("day.json"), "{").unwrap();
        assert!(Shares::open(Some(folder.join("day.json")), 3).is_err());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
