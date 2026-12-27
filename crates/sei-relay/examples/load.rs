//! Measures one Space of a relay: devices send, the Space receives. It is a tool for whoever builds
//! or runs a relay, and no part of the program.
//!
//! ```sh
//! ACCOUNT_KEY=1:<SEED> cargo run --release -p sei-relay --example load -- \
//!   https://relay.example --senders 4 --seconds 30 --size 1200 --rate 524288
//! ```
//!
//! `ACCOUNT_KEY` is a private key that the relay takes certificates from, NUMBER:SEED, the seed as 64
//! hexadecimal digits. A relay without accounts needs none. `SPACE_KEY` is the seed of the Space.
//! Without it, each run has a new one.

use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use iroh::{RelayUrl, SecretKey};
use iroh_relay::{
    client::{Client, ClientBuilder},
    http::ProtocolVersion,
    protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg},
    tls::{CaTlsConfig, default_provider},
};
use sei_relay_grant::{SigningKey, device_grant, space_certificate};
use std::time::{Duration, Instant};
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// How long packets that are on their way when the senders stop may take.
const LATE: Duration = Duration::from_secs(3);
/// Around the packet in a frame: the type, an endpoint and the congestion bits.
const FRAME: usize = 34;

#[derive(Parser)]
struct Args {
    url: RelayUrl,
    /// Devices that send at the same time.
    #[arg(long, default_value_t = 1)]
    senders: u32,
    #[arg(long, default_value_t = 10)]
    seconds: u64,
    /// Bytes of each frame, at least 50.
    #[arg(long, default_value_t = 1200, value_parser = clap::value_parser!(u16).range(50..))]
    size: u16,
    /// Bytes a second of all senders together, in frames of that size. 0 is as fast as they can.
    #[arg(long, default_value_t = 524_288)]
    rate: u64,
}

fn seed(text: &str) -> Result<[u8; 32]> {
    let seed = data_encoding::HEXLOWER_PERMISSIVE.decode(text.trim().as_bytes())?;
    Ok(seed.try_into().map_err(|_| "a seed has 64 digits")?)
}

async fn connect(url: &RelayUrl, key: SecretKey, grant: Option<String>) -> Result<Client> {
    let tls = CaTlsConfig::embedded().client_config(default_provider())?;
    let mut builder = ClientBuilder::new(url.clone(), key, iroh::dns::DnsResolver::new())
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3);
    if let Some(grant) = grant {
        builder = builder.auth_token(grant);
    }
    Ok(timeout(Duration::from_secs(20), builder.connect()).await??)
}

/// Sends until the time is over, and says how many frames.
async fn send(client: Client, to: SecretKey, args: (u64, u16, f64), clock: Instant) -> Result<u64> {
    let (seconds, size, rate) = args;
    let (mut stream, mut sink) = client.split();
    // Nothing is for it, but its connection has to be read.
    tokio::spawn(async move { while let Some(Ok(_)) = stream.next().await {} });
    let mut tick = interval(Duration::from_millis(5));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (start, mut sent) = (Instant::now(), 0);
    let mut packet = vec![0; usize::from(size) - FRAME];
    while start.elapsed() < Duration::from_secs(seconds) {
        let due = if rate > 0.0 {
            tick.tick().await;
            (rate * start.elapsed().as_secs_f64() / f64::from(size)) as u64
        } else {
            sent + 16
        };
        while sent < due {
            packet[..8].copy_from_slice(&(clock.elapsed().as_micros() as u64).to_be_bytes());
            sink.feed(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: to.public(),
                datagrams: Datagrams::from(&packet),
            })
            .await?;
            sent += 1;
        }
        sink.flush().await?;
    }
    Ok(sent)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let space = match std::env::var("SPACE_KEY") {
        Ok(text) => SigningKey::from_bytes(&seed(&text)?),
        Err(_) => SigningKey::from_bytes(&SecretKey::generate().to_bytes()),
    };
    let key = SecretKey::from_bytes(&space.to_bytes());
    let certificate = match std::env::var("ACCOUNT_KEY") {
        Ok(text) => {
            let (number, text) = text.split_once(':').ok_or("ACCOUNT_KEY is NUMBER:SEED")?;
            let service = SigningKey::from_bytes(&seed(text)?);
            let public = data_encoding::HEXLOWER.encode(service.verifying_key().as_bytes());
            println!("the relay has to know the public key {number}:{public}");
            let peer = key.public();
            let account = &[1; 16];
            let text = space_certificate(&service, number.parse()?, account, peer.as_bytes());
            Some(text)
        }
        Err(_) => None,
    };
    let start = Instant::now();
    let mut receiver = connect(&args.url, key.clone(), certificate).await?;
    println!("logged in after {:?}", start.elapsed());

    let clock = Instant::now();
    let mut senders = tokio::task::JoinSet::new();
    let each = args.rate as f64 / f64::from(args.senders);
    for _ in 0..args.senders {
        let device = SecretKey::generate();
        let grant = device_grant(&space, device.public().as_bytes());
        let client = connect(&args.url, device, Some(grant)).await?;
        let what = (args.seconds, args.size, each);
        senders.spawn(send(client, key.clone(), what, clock));
    }
    let start = Instant::now();
    let (mut bytes, mut sent, mut last) = (0, 0, Duration::ZERO);
    let mut delays = vec![];
    let end = sleep(Duration::MAX);
    tokio::pin!(end);
    let mut ping = interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            () = &mut end => break,
            _ = ping.tick() => receiver.send(ClientToRelayMsg::Ping([0; 8])).await?,
            Some(done) = senders.join_next() => {
                sent += done??;
                if senders.is_empty() {
                    end.as_mut().reset(tokio::time::Instant::now() + LATE);
                }
            }
            message = receiver.next() => {
                let message = message.ok_or("the relay ended the connection of the Space")??;
                if let RelayToClientMsg::Datagrams { datagrams, .. } = message {
                    let packet = datagrams.contents;
                    let at = u64::from_be_bytes(packet[..8].try_into()?);
                    delays.push(clock.elapsed().as_micros() as u64 - at);
                    bytes += packet.len() + FRAME;
                    last = start.elapsed();
                }
            }
        }
    }
    delays.sort_unstable();
    let received = delays.len();
    let seconds = last.as_secs_f64().max(0.001);
    println!(
        "sent {sent} frames, received {received} in {seconds:.1} s: {:.0} frames/s, {:.0} bytes/s",
        received as f64 / seconds,
        bytes as f64 / seconds,
    );
    println!(
        "lost {} ({:.2}%)",
        sent - received as u64,
        100.0 - 100.0 * received as f64 / sent as f64
    );
    if received > 0 {
        let at = |part: f64| delays[(part * (received - 1) as f64) as usize] as f64 / 1000.0;
        println!("delay p50 {:.1} ms, p99 {:.1} ms", at(0.5), at(0.99));
    }
    Ok(())
}
