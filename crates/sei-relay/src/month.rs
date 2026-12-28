//! What this computer has sent this month, and the line at which the relay closes.
//!
//! It reads the counter of the network interface, because that is what a provider bills: with
//! headers, lost packets and everything else on the computer.

use crate::{Result, log};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use time::{Date, OffsetDateTime};

const EVERY_INTERFACE: &str = "/proc/net/dev";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Sent {
    /// `2027-01`, in UTC.
    month: String,
    bytes: u64,
    /// What the interface said when `bytes` was right.
    counter: u64,
}

impl Sent {
    /// Adds what was sent since the last look. A restart of the computer starts the counter again.
    /// Only a later month starts at 0: a clock may be set back.
    fn advance(&mut self, month: String, counter: u64) {
        let more = counter.checked_sub(self.counter).unwrap_or(counter);
        if month > self.month {
            (self.month, self.bytes) = (month, 0);
        }
        self.bytes += more;
        self.counter = counter;
    }
}

#[derive(Debug)]
pub struct Meter {
    file: PathBuf,
    interface: String,
    line: u64,
    sent: Sent,
}

impl Meter {
    pub fn open(state: &Path, interface: Option<String>, line: u64) -> Result<Self> {
        let interface = match interface {
            Some(name) => name,
            None => default_interface()?,
        };
        let file = state.join("month.json");
        let counter = sent_by(&interface)?;
        let month = month(today());
        let sent = match std::fs::read(&file) {
            // Not 0 for a file that cannot be read: that could pass the line a second time.
            Ok(text) => serde_json::from_slice(&text)
                .map_err(|error| format!("{}: {error}", file.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                log(format!(
                    "no {} yet: this month starts at 0 bytes",
                    file.display()
                ));
                Sent {
                    month: month.clone(),
                    bytes: 0,
                    counter,
                }
            }
            Err(error) => return Err(error.into()),
        };
        let mut meter = Self {
            file,
            interface,
            line,
            sent,
        };
        meter.sent.advance(month, counter);
        meter.save()?;
        Ok(meter)
    }

    /// The bytes sent this month and, at the line, the day on which the relay opens again.
    pub fn read(&mut self) -> Result<(u64, Option<String>)> {
        let today = today();
        self.sent.advance(month(today), sent_by(&self.interface)?);
        let reopens = (self.sent.bytes >= self.line).then(|| first_of_next_month(today));
        Ok((self.sent.bytes, reopens))
    }

    pub fn save(&self) -> Result<()> {
        save(&self.file, &self.sent)
    }
}

/// Replaces the file at once, so that a crash leaves the old one or the new one, and the new one after
/// this returned.
pub fn save(file: &Path, value: &impl Serialize) -> Result<()> {
    let new = file.with_extension("new");
    let mut out = std::fs::File::create(&new)?;
    serde_json::to_writer(&mut out, value)?;
    out.sync_all()?;
    std::fs::rename(new, file)?;
    let folder = file.parent().unwrap_or(Path::new("."));
    Ok(std::fs::File::open(folder)?.sync_all()?)
}

pub fn today() -> Date {
    OffsetDateTime::now_utc().date()
}

fn month(day: Date) -> String {
    format!("{}-{:02}", day.year(), u8::from(day.month()))
}

fn first_of_next_month(day: Date) -> String {
    let year = day.year() + i32::from(day.month() == time::Month::December);
    format!("{year}-{:02}-01", u8::from(day.month().next()))
}

fn sent_by(interface: &str) -> Result<u64> {
    let text = std::fs::read_to_string(EVERY_INTERFACE)
        .map_err(|error| format!("a limit for the month needs {EVERY_INTERFACE}: {error}"))?;
    // `name: received-bytes and 7 more columns, then sent-bytes`
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim() == interface)
        .and_then(|(_, columns)| columns.split_whitespace().nth(8)?.parse().ok())
        .ok_or_else(|| format!("no network interface {interface}").into())
}

fn default_interface() -> Result<String> {
    let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    routes
        .lines()
        .find_map(|line| {
            let mut columns = line.split_whitespace();
            let name = columns.next()?;
            (columns.next()? == "00000000").then(|| name.to_owned())
        })
        .ok_or_else(|| "no default route: name the interface with --month-interface".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_month_adds_up_over_restarts_and_ends() {
        let sent = |month: &str, bytes, counter| Sent {
            month: month.into(),
            bytes,
            counter,
        };
        let mut meter = sent("2026-12", 700, 1000);
        meter.advance("2026-12".into(), 1500);
        assert_eq!(meter, sent("2026-12", 1200, 1500));
        // The computer started again: its counter did too.
        meter.advance("2026-12".into(), 40);
        assert_eq!(meter, sent("2026-12", 1240, 40));
        meter.advance("2027-01".into(), 100);
        assert_eq!(meter, sent("2027-01", 60, 100));
        // A clock that was set back, over the turn of a year too, does not start it again.
        meter.advance("2026-12".into(), 150);
        assert_eq!(meter, sent("2027-01", 110, 150));
    }

    #[test]
    fn it_opens_again_on_the_first() {
        let day = |year, month, day| Date::from_calendar_date(year, month, day).unwrap();
        assert_eq!(
            first_of_next_month(day(2026, time::Month::December, 31)),
            "2027-01-01"
        );
        assert_eq!(
            first_of_next_month(day(2027, time::Month::January, 31)),
            "2027-02-01"
        );
    }
}
