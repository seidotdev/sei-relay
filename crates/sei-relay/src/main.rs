/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 * Source: https://github.com/apache/maka/blob/aefb39758f375844f7e1596a45becc546d7fd380/products/maka/cli/src/relay.rs
 * Modified by Sei.
 */

//! A relay for Sei. The README says how to run one.

mod blocked;
mod limits;
mod listen;
mod month;
mod relay;
mod share;

use clap::Parser;
use ipnet::IpNet;
use iroh_base::{EndpointId, RelayUrl};
use sei_relay_grant::VerifyingKey;
use sei_relay_rules::account_key;
use std::{
    io::Write as _,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

const DEFAULT_QUIC_PORT: u16 = 7842;

/// A relay for Sei: it introduces a Space and its devices, and passes their encrypted traffic on.
///
/// A limit of 0 means no limit.
#[derive(Debug, Parser)]
#[command(version)]
pub struct Args {
    /// An address of this relay as devices write it, with its port unless that is the usual one
    /// (repeatable). A device that uses any other address is refused.
    #[arg(long = "url", required = true)]
    urls: Vec<RelayUrl>,
    /// Listen here without TLS: in a trusted network, or behind a proxy that does TLS.
    #[arg(long, required_unless_present = "https")]
    http: Option<SocketAddr>,
    /// Listen here with TLS. `[::]:443` serves IPv4 and IPv6.
    #[arg(long, requires = "tls_cert")]
    https: Option<SocketAddr>,
    /// Listen here on UDP and tell devices their public address, which direct connections need.
    /// [default: port 7842 beside --https]
    #[arg(long, requires = "tls_cert")]
    quic: Option<SocketAddr>,
    #[arg(long, conflicts_with = "quic")]
    no_quic: bool,
    /// The certificate and those that lead to its root, as PEM. Read at the start only.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// The address or the network of a proxy in front of this relay (repeatable). Its
    /// `X-Forwarded-For` says who connects.
    #[arg(long = "trusted-proxy", value_name = "ADDRESS[/BITS]", value_parser = network)]
    trusted_proxies: Vec<IpNet>,

    /// Serve only this Space and its devices (repeatable). [default: every Space]
    #[arg(long = "allow-space")]
    allowed_spaces: Vec<EndpointId>,
    /// Serve only Spaces with an account. NUMBER:KEY is a public key of the sign-in service, the
    /// key as 64 hexadecimal digits (repeatable).
    #[arg(long = "account-key", value_name = "NUMBER:KEY", value_parser = account_key, requires = "state")]
    account_keys: Vec<(u8, VerifyingKey)>,
    /// Where the sign-in service lists blocked accounts.
    #[arg(long, value_name = "URL", requires = "account_keys", value_parser = blocked::url)]
    block_list: Option<reqwest::Url>,
    /// Seconds between two looks at that list.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    block_list_every: u64,
    /// A directory for what must outlive a restart: the blocked accounts, this month's traffic
    /// and what each account used today.
    #[arg(long, value_name = "DIRECTORY")]
    state: Option<PathBuf>,

    /// Bytes a second that the relay sends for one account, or for one Space when there are no
    /// accounts. [default: 524288 with --account-key, else 0]
    #[arg(long)]
    account_egress: Option<u32>,
    /// Messages that one account may send in a day (UTC), with all its Spaces and their devices. If it
    /// can use another relay too, this is its share here: the shares together are what it may have.
    /// [default: 0]
    #[arg(long, default_value_t = 0, requires = "state")]
    account_messages: u64,
    /// Bytes a second that the relay sends to one source address. An IPv6 /64 counts as one.
    /// [default: 2097152 with --account-key, else 0]
    #[arg(long)]
    ip_egress: Option<u32>,
    /// Open connections from one source address.
    #[arg(long, default_value_t = 1000)]
    ip_connections: u32,
    /// New connections a second from one source address, after 300 at once.
    #[arg(long, default_value_t = 10)]
    ip_logins: u32,
    /// Seconds in which a connection must log in.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=3600))]
    login_seconds: u64,
    /// Bytes this computer may send in a calendar month (UTC). Then the relay closes until the
    /// next one. [default: 9000000000000 with --account-key, else 0]
    #[arg(long)]
    month_egress: Option<u64>,
    /// The network interface whose sent bytes count. [default: that of the default route]
    #[arg(long)]
    month_interface: Option<String>,

    /// Serve totals here at /metrics, for Prometheus, and at /accounts what each account uses. That
    /// names accounts: listen on 127.0.0.1, and do not open it to others.
    #[arg(long)]
    metrics: Option<SocketAddr>,
    /// Seconds that open connections get to end by themselves when the relay stops.
    #[arg(long, default_value_t = 1)]
    drain_seconds: u64,
}

fn network(text: &str) -> Result<IpNet> {
    match text.parse::<IpAddr>() {
        Ok(ip) => Ok(ip.into()),
        Err(_) => Ok(text.parse()?),
    }
}

impl Args {
    /// A relay with accounts serves strangers, so it has limits unless told otherwise.
    fn limit<T: Default>(&self, given: Option<T>, with_accounts: T) -> T {
        match given {
            Some(limit) => limit,
            None if self.account_keys.is_empty() => T::default(),
            None => with_accounts,
        }
    }

    fn quic(&self) -> Option<SocketAddr> {
        if self.no_quic {
            return None;
        }
        self.quic.or_else(|| {
            let mut addr = self.https?;
            if addr.port() != 0 {
                addr.set_port(DEFAULT_QUIC_PORT);
            }
            Some(addr)
        })
    }
}

/// Writes a line to the log. Never pass an address, an endpoint, a URL or a grant of somebody else.
pub fn log(line: impl std::fmt::Display) {
    // Not `eprintln`: that panics when nobody reads the log any more.
    let _ = writeln!(std::io::stderr(), "{line}");
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let drain = Duration::from_secs(args.drain_seconds);
    let server = listen::Server::start(args).await?;
    println!("{}", server.ready());
    tokio::select! {
        _ = stop.recv() => {}
        result = tokio::signal::ctrl_c() => result?,
    }
    log("stopping");
    server.stop(drain).await
}
