//! TCP relay with `tokio::select!` + `tokio::time::timeout` for the idle timer.
//!
//! This is the "Scenario-1 60s tunnel idle" fix: the relay must terminate the
//! tunnel after a configurable idle period, but it must also keep streaming
//! while there is actual data. `tokio::select!` lets us wait for either side
//! to produce data or hit EOF; the outer `timeout` enforces idle.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tracing::trace;

use crate::socks5::SocksError;

const BUF: usize = 16 * 1024;

pub async fn relay<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> Result<(), SocksError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf_a = vec![0u8; BUF];
    let mut buf_b = vec![0u8; BUF];

    loop {
        let result = timeout(idle_timeout, async {
            tokio::select! {
                biased;
                r = a.read(&mut buf_a) => Ok(("a->b", r)),
                r = b.read(&mut buf_b) => Ok(("b->a", r)),
            }
        })
        .await;

        let (label, read) = match result {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err(SocksError::Io(e)),
            Err(_) => return Err(SocksError::IdleTimeout),
        };

        let n = read?;
        if n == 0 {
            trace!(direction = label, "relay: EOF, closing");
            return Ok(());
        }
        trace!(direction = label, n, "relay: forwarding bytes");

        if label == "a->b" {
            b.write_all(&buf_a[..n]).await?;
            b.flush().await?;
        } else {
            a.write_all(&buf_b[..n]).await?;
            a.flush().await?;
        }
    }
}