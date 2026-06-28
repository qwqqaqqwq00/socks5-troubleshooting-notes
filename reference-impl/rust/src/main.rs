//! Entry point for the `socks-channel-service` binary.
//!
//! Two subcommands:
//!   - `front` — TLS terminator + SOCKS5 client to a back service
//!   - `back`  — SOCKS5 server that forwards to an upstream plain-TCP target

use anyhow::Result;
use tracing_subscriber::EnvFilter;

mod config;
mod mode_back;
mod mode_front;
mod relay;
mod socks5;
mod tls;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .init();

    let cfg = config::load();
    match cfg.mode {
        config::Mode::Front(f) => mode_front::run(f).await,
        config::Mode::Back(b) => mode_back::run(b).await,
    }
}