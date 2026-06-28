//! "Front" mode: TLS terminator + SOCKS5 client to a back service.
//!
//! Inbound: TLS-wrapped TCP. We do the TLS handshake, then read SOCKS5 from
//! the decrypted stream and forward the request over a plain TCP connection
//! to the back service. Then we relay bytes between the TLS-decrypted stream
//! and the upstream socket.
//!
//! Critical properties (Scenario-1 fix):
//!   - TCP_NODELAY and SO_KEEPALIVE are set on the listener, on every
//!     accepted connection, and on every upstream connection BEFORE any
//!     SOCKS5 byte is sent.
//!   - SOCKS5 reads use `read_exact`. The client offer is restricted to
//!     {0x00, 0x02}; we never send the non-standard 0x23 byte.
//!   - Strict reply validation: REP must be 0x00, otherwise the tunnel is
//!     dropped.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{anyhow, Result};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::config::FrontConfig;
use crate::relay::relay;
use crate::socks5::{
    encode_greeting, is_standard_method, read_exact, read_exact_into, write_all, ConnectTarget,
    SocksError, ADDR_DOMAIN, ADDR_IPV4, ADDR_IPV6, CMD_CONNECT,
    METHOD_NO_ACCEPTABLE, METHOD_NO_AUTH, METHOD_USER_PASS, REP_ATYP_UNSUPPORTED,
    REP_GENERAL_FAILURE, REP_NET_UNREACHABLE, REP_REFUSED, REP_SUCCESS, REP_TTL_EXPIRED, RSV,
};
use crate::tls::load_server_config;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run(cfg: FrontConfig) -> Result<()> {
    let listener = bind_listener(&cfg.listen, cfg.port).await?;
    let actual = listener.local_addr()?;
    let server_cfg = load_server_config(&cfg.tls_cert, &cfg.tls_key)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    info!(addr = %actual, "front: TLS terminator listening");

    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let cfg = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_front(stream, peer, acceptor, cfg).await {
                warn!(%peer, "front: connection error: {e}");
            }
        });
    }
}

async fn bind_listener(host: &str, port: u16) -> Result<TcpListener> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    sock.set_reuse_address(true)?;
    sock.set_nodelay(true)?;
    sock.set_keepalive(true)?;
    let addr: SocketAddr = format!("{host}:{port}").parse()?;
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    sock.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener)?;
    Ok(listener)
}

async fn handle_front(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    cfg: FrontConfig,
) -> Result<()> {
    apply_socket_opts(&stream);
    info!(%peer, "front: accepted, TLS handshake...");

    let tls_stream = match timeout(
        Duration::from_secs(cfg.idle_timeout_secs),
        acceptor.accept(stream),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(anyhow!("tls handshake: {e}")),
        Err(_) => {
            return Err(anyhow!(
                "tls handshake idle timeout after {}s",
                cfg.idle_timeout_secs
            ))
        }
    };

    debug!(%peer, "front: TLS up");
    let idle = Duration::from_secs(cfg.idle_timeout_secs);

    let mut tls_stream = tls_stream;

    let head = read_exact_tls(&mut tls_stream, 2).await?;
    if head[0] != 0x05 {
        return Err(SocksError::BadVer(head[0]).into());
    }
    let nmethods = head[1] as usize;
    let offered = read_exact_tls(&mut tls_stream, nmethods).await?;
    let chosen = if offered.iter().any(|m| *m == METHOD_NO_AUTH) {
        METHOD_NO_AUTH
    } else {
        METHOD_NO_ACCEPTABLE
    };
    write_all_tls(&mut tls_stream, &[0x05, chosen]).await?;
    if chosen == METHOD_NO_ACCEPTABLE {
        return Err(SocksError::MethodNotAcceptable(0xFF).into());
    }
    if !is_standard_method(chosen) {
        return Err(SocksError::NonStandardMethod(chosen).into());
    }

    let req = read_exact_tls(&mut tls_stream, 4).await?;
    if req[0] != 0x05 || req[1] != CMD_CONNECT || req[2] != RSV {
        write_all_tls(&mut tls_stream, &[0x05, REP_GENERAL_FAILURE, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Err(SocksError::BadCmd(req[1]).into());
    }
    let atyp = req[3];
    let target = match atyp {
        ADDR_IPV4 => {
            let mut buf = [0u8; 4];
            read_exact_into_tls(&mut tls_stream, &mut buf).await?;
            let host = buf
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(".");
            let mut port_b = [0u8; 2];
            read_exact_into_tls(&mut tls_stream, &mut port_b).await?;
            let port = u16::from_be_bytes(port_b);
            ConnectTarget {
                atyp,
                host,
                port,
            }
        }
        ADDR_DOMAIN => {
            let l = read_exact_tls(&mut tls_stream, 1).await?[0] as usize;
            let b = read_exact_tls(&mut tls_stream, l).await?;
            let host = String::from_utf8_lossy(&b).to_string();
            let mut port_b = [0u8; 2];
            read_exact_into_tls(&mut tls_stream, &mut port_b).await?;
            let port = u16::from_be_bytes(port_b);
            ConnectTarget {
                atyp,
                host,
                port,
            }
        }
        ADDR_IPV6 => {
            let mut buf = [0u8; 16];
            read_exact_into_tls(&mut tls_stream, &mut buf).await?;
            let groups: Vec<String> = buf
                .chunks(2)
                .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
                .collect();
            let host = groups.join(":");
            let mut port_b = [0u8; 2];
            read_exact_into_tls(&mut tls_stream, &mut port_b).await?;
            let port = u16::from_be_bytes(port_b);
            ConnectTarget {
                atyp,
                host,
                port,
            }
        }
        _ => {
            write_all_tls(
                &mut tls_stream,
                &[0x05, REP_ATYP_UNSUPPORTED, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
            )
            .await?;
            return Err(SocksError::BadAtyp(atyp).into());
        }
    };

    debug!(?target, "front: open upstream SOCKS5 tunnel to back");
    let mut upstream = match timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect(cfg.back_addr.as_str()),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            write_all_tls(
                &mut tls_stream,
                &[0x05, REP_NET_UNREACHABLE, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
            )
            .await?;
            return Err(anyhow!("upstream connect: {e}"));
        }
        Err(_) => {
            write_all_tls(
                &mut tls_stream,
                &[0x05, REP_TTL_EXPIRED, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
            )
            .await?;
            return Err(SocksError::IdleTimeout.into());
        }
    };
    apply_socket_opts(&upstream);

    let up_greeting = encode_greeting(&[METHOD_NO_AUTH]);
    write_all(&mut upstream, &up_greeting).await?;
    let up_head = read_exact(&mut upstream, 2).await?;
    if up_head[0] != 0x05 {
        return Err(SocksError::BadVer(up_head[0]).into());
    }
    if up_head[1] == METHOD_NO_ACCEPTABLE {
        return Err(SocksError::MethodNotAcceptable(up_head[1]).into());
    }

    let up_req = target.encode_request();
    write_all(&mut upstream, &up_req).await?;
    let up_reply_head = read_exact(&mut upstream, 4).await?;
    let up_atyp = up_reply_head[3];
    let extra = match up_atyp {
        ADDR_IPV4 => 4 + 2,
        ADDR_DOMAIN => {
            let l = read_exact(&mut upstream, 1).await?[0] as usize;
            l + 2
        }
        ADDR_IPV6 => 16 + 2,
        _ => {
            write_all_tls(
                &mut tls_stream,
                &[0x05, REP_ATYP_UNSUPPORTED, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
            )
            .await?;
            return Err(SocksError::BadAtyp(up_atyp).into());
        }
    };
    let mut up_tail = vec![0u8; extra];
    read_exact_into(&mut upstream, &mut up_tail).await?;
    let full_reply = [up_reply_head.as_slice(), up_tail.as_slice()].concat();

    if full_reply.len() < 2 || full_reply[0] != 0x05 || full_reply[1] != REP_SUCCESS {
        let rep = full_reply.get(1).copied().unwrap_or(0xFF);
        let encoded = encode_simple_reply(rep);
        write_all_tls(&mut tls_stream, &encoded).await?;
        return Err(SocksError::UpstreamReplyNotSuccess(
            full_reply.first().copied().unwrap_or(0xFF),
            rep,
        )
        .into());
    }

    write_all_tls(&mut tls_stream, &full_reply).await?;
    info!(%peer, dest = %target.host, port = target.port, "front: tunnel up, relaying");

    let _ = relay(&mut tls_stream, &mut upstream, idle).await;
    Ok(())
}

fn encode_simple_reply(rep: u8) -> Vec<u8> {
    if rep == REP_SUCCESS {
        return vec![0x05, REP_SUCCESS, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    }
    match rep {
        REP_REFUSED => vec![0x05, REP_REFUSED, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
        _ => vec![0x05, REP_GENERAL_FAILURE, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
    }
}

fn apply_socket_opts(stream: &TcpStream) {
    let sock_ref = SockRef::from(stream);
    let _ = sock_ref.set_nodelay(true);
    let _ = sock_ref.set_keepalive(true);
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let params = TcpKeepalive::new()
            .with_time(std::time::Duration::from_secs(60))
            .with_interval(std::time::Duration::from_secs(10));
        let _ = sock_ref.set_tcp_keepalive(&params);
    }
}

async fn read_exact_tls<R>(reader: &mut R, n: usize) -> Result<Vec<u8>, SocksError>
where
    R: AsyncReadExt + Unpin,
{
    let mut buf = vec![0u8; n];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => SocksError::Incomplete {
                expected: n,
                got: 0,
            },
            _ => SocksError::Io(e),
        })?;
    Ok(buf)
}

async fn read_exact_into_tls<R>(reader: &mut R, buf: &mut [u8]) -> Result<(), SocksError>
where
    R: AsyncReadExt + Unpin,
{
    reader
        .read_exact(buf)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => SocksError::Incomplete {
                expected: buf.len(),
                got: 0,
            },
            _ => SocksError::Io(e),
        })?;
    Ok(())
}

async fn write_all_tls<W>(writer: &mut W, data: &[u8]) -> Result<(), SocksError>
where
    W: AsyncWriteExt + Unpin,
{
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}