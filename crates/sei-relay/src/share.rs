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
    sync::{Arc, Mutex, MutexGuard},
};
use time::Date;

pub type Account = [u8; 16];

/// So many messages are written down before an account sends them, as at the Worker. A crash can only
/// count too many then.
const AHEAD: u64 = 2000;

/// What one account may send today.
#[derive(Debug, Clone)]
pub struct Share {
    all: Arc<Shares>,
    account: Account,
}

impl Share {
    /// Takes one message, unless none is left.
    pub fn take(&self) -> bool {
        self.all.take(self.account, today())
    }

    pub fn is_used_up(&self) -> bool {
        self.all.limit > 0 && self.used() >= self.all.limit
    }

    pub fn used(&self) -> u64 {
        self.all.used(self.account, today())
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

#[derive(Debug, Default)]
struct Count {
    used: u64,
    /// What the file says, if there is a limit.
    written: u64,
}

#[derive(Debug)]
struct Today {
    day: String,
    messages: HashMap<Account, Count>,
}

#[derive(Debug)]
pub struct Shares {
    file: Option<PathBuf>,
    /// 0 for none.
    limit: u64,
    today: Mutex<Today>,
}

impl Shares {
    pub fn open(file: Option<PathBuf>, limit: u64) -> Result<Arc<Self>> {
        let mut now = Today {
            day: today().to_string(),
            messages: HashMap::new(),
        };
        let text = file.as_ref().map(std::fs::read);
        match (&file, text) {
            (Some(file), Some(Ok(text))) => {
                let kept: Kept = serde_json::from_slice(&text)
                    .map_err(|error| format!("{}: {error}", file.display()))?;
                now.day = kept.day;
                for (account, used) in kept.messages {
                    let account = data_encoding::HEXLOWER.decode(account.as_bytes()).ok();
                    let account = account.and_then(|account| Account::try_from(account).ok());
                    let account =
                        account.ok_or_else(|| format!("{}: no account", file.display()))?;
                    let written = used;
                    now.messages.insert(account, Count { used, written });
                }
            }
            (_, Some(Err(error))) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error.into());
            }
            _ => {}
        }
        Ok(Arc::new(Self {
            file,
            limit,
            today: Mutex::new(now),
        }))
    }

    pub fn of(self: &Arc<Self>, account: Account) -> Share {
        let all = self.clone();
        Share { all, account }
    }

    /// Everybody has a whole share again on a later day than before. A clock may be set back.
    fn on(&self, day: Date) -> MutexGuard<'_, Today> {
        let day = day.to_string();
        let mut today = lock(&self.today);
        if day > today.day {
            today.day = day;
            today.messages.clear();
        }
        today
    }

    fn used(&self, account: Account, day: Date) -> u64 {
        let today = self.on(day);
        today.messages.get(&account).map_or(0, |count| count.used)
    }

    // shortcut: all accounts wait for each write, once in AHEAD messages of any. Give each account a
    // file or a lock of its own if that ever takes too long.
    fn take(&self, account: Account, day: Date) -> bool {
        let mut today = self.on(day);
        let count = today.messages.entry(account).or_default();
        if self.limit > 0 && count.used >= self.limit {
            return false;
        }
        if self.limit > 0 && count.used >= count.written {
            let before = count.written;
            count.written = (count.used + AHEAD).min(self.limit);
            // Nobody gets what could be forgotten. The next look at the file, in a minute at most,
            // raises the alarm.
            if self.write(&today).is_err() {
                today.messages.entry(account).or_default().written = before;
                return false;
            }
        }
        today.messages.entry(account).or_default().used += 1;
        true
    }

    fn write(&self, today: &Today) -> Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        let messages = today.messages.iter();
        let messages = messages
            .map(|(account, count)| {
                let most = count.used.max(count.written);
                (data_encoding::HEXLOWER.encode(account), most)
            })
            .collect();
        let day = today.day.clone();
        save(file, &Kept { day, messages })
    }

    pub fn save(&self) -> Result<()> {
        self.write(&lock(&self.today))
    }

    /// Gives back what was written down and not used. Nobody may send any more by then.
    pub fn close(&self) -> Result<()> {
        let mut today = lock(&self.today);
        for count in today.messages.values_mut() {
            count.written = count.used;
        }
        self.write(&today)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: Account = [1; 16];

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("sei-relay-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn a_share_outlives_a_restart_and_not_the_day() {
        let folder = folder("share");
        let file = folder.join("day.json");
        let open = || Shares::open(Some(file.clone()), 3).unwrap();
        let shares = open();
        let one = shares.of(ONE);
        assert!(one.take() && one.take() && !one.is_used_up());
        shares.close().unwrap();
        let shares = open();
        let one = shares.of(ONE);
        assert!(one.take() && one.is_used_up() && !one.take());
        assert!(!shares.of([2; 16]).is_used_up());
        let yesterday = today().previous_day().unwrap();
        assert!(!shares.take(ONE, yesterday), "a clock that was set back");
        // Nothing but the first message says that it is another day.
        let tomorrow = today().next_day().unwrap();
        assert!(shares.take(ONE, tomorrow) && shares.used(ONE, tomorrow) == 1);

        // Not 0 for a file that cannot be read.
        std::fs::write(&file, "{").unwrap();
        assert!(Shares::open(Some(file), 3).is_err());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_crash_gives_nobody_a_message_more() {
        let folder = folder("crash");
        let limit = 2 * AHEAD + 10;
        let mut sent = 0;
        // What is not closed is what a crash leaves.
        for _ in 0..4 {
            let one = Shares::open(Some(folder.join("day.json")), limit).unwrap();
            let one = one.of(ONE);
            sent += (0..AHEAD - 1).filter(|_| one.take()).count() as u64;
        }
        assert!(sent > AHEAD && sent <= limit, "{sent}");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn nobody_gets_what_cannot_be_written_down() {
        let folder = folder("full");
        let shares = Shares::open(Some(folder.join("day.json")), 2 * AHEAD).unwrap();
        let one = shares.of(ONE);
        assert!(one.take());
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!((0..AHEAD).filter(|_| one.take()).count() as u64, AHEAD - 1);
        assert!(!one.is_used_up(), "it is not the share");
        assert!(!shares.of([2; 16]).take() && shares.save().is_err());
        // And goes on when it can be again.
        std::fs::create_dir_all(&folder).unwrap();
        assert!(one.take());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
