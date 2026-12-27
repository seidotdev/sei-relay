//! The accounts that the sign-in service has blocked. `docs/interfaces.md` has the format.

use crate::{Result, month::save, relay::now};
use data_encoding::HEXLOWER;
use iroh_relay::tls::{CaTlsConfig, default_provider};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, Default, Serialize, Deserialize)]
struct Known {
    /// The number of the newest entry.
    after: u64,
    accounts: Vec<String>,
    /// When the last good answer came, in seconds since 1970. An older relay did not note it.
    #[serde(default)]
    read: u64,
}

#[derive(Debug, Deserialize)]
struct Page {
    blocked: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    number: u64,
    account: String,
}

pub struct BlockList {
    url: reqwest::Url,
    http: reqwest::Client,
    file: PathBuf,
    known: Known,
}

/// Whoever can change the answer can lock everybody out, so it must come over TLS.
pub fn url(text: &str) -> Result<reqwest::Url> {
    let url: reqwest::Url = text.parse()?;
    let here = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    if url.scheme() == "https" || url.scheme() == "http" && here {
        return Ok(url);
    }
    Err("expected an https URL".into())
}

impl BlockList {
    pub fn open(url: reqwest::Url, state: &Path) -> Result<Self> {
        let file = state.join("blocked.json");
        let known: Known = match std::fs::read(&file) {
            Ok(text) => serde_json::from_slice(&text)
                .map_err(|error| format!("{}: {error}", file.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Known::default(),
            Err(error) => return Err(error.into()),
        };
        // It would never ask for the missing ones again.
        if known.after > 0 && known.accounts.is_empty() {
            return Err(format!("{}: the accounts are missing", file.display()).into());
        }
        // The roots are built in: a small container has none.
        let tls = CaTlsConfig::embedded().client_config(default_provider())?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            url,
            http,
            file,
            known,
        })
    }

    /// Asks for what is new. An error leaves what is known as it is.
    pub async fn pull(&mut self) -> Result<()> {
        loop {
            let mut url = self.url.clone();
            url.query_pairs_mut()
                .append_pair("after", &self.known.after.to_string());
            let page: Page = async {
                self.http
                    .get(url)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await
            }
            .await
            .map_err(reqwest::Error::without_url)?;
            if page.blocked.is_empty() {
                self.known.read = now();
                return save(&self.file, &self.known);
            }
            for entry in page.blocked {
                if entry.number <= self.known.after {
                    return Err("the block list is out of order".into());
                }
                account(&entry.account)?;
                self.known.after = entry.number;
                self.known.accounts.push(entry.account);
            }
            save(&self.file, &self.known)?;
        }
    }

    /// When the last good answer came. 0 when that is not known.
    pub fn read(&self) -> u64 {
        self.known.read
    }

    pub fn accounts(&self) -> Result<HashSet<[u8; 16]>> {
        self.known
            .accounts
            .iter()
            .map(|text| account(text))
            .collect()
    }
}

fn account(text: &str) -> Result<[u8; 16]> {
    let bytes = HEXLOWER.decode(text.as_bytes())?;
    Ok(bytes.try_into().map_err(|_| "an account has 32 digits")?)
}
