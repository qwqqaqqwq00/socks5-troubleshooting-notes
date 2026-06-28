//! "Back" mode: a SOCKS5 server bound on `listen:port`. This is the
//! upstream SOCKS5 endpoint that the channel-front dials out to.
//!
//! Hand-rolled state machine. Reads use `read_exact` only. Method offer is
//! restricted to {0x00, 0x02}; reply is restricted to {0x00, 0x02, 0xFF}.
//! 0x23 must never appear as a method byte on the wire.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::config::BackConfig;
use crate::relay::relay;
use crate::socks5::{
    is_standard_method,
    read_exact, read_exact_into, write_all, ConnectTarget, SocksError, ADDR_DOMAIN, ADDR_IPV4,
    ADDR_IPV6, AUTH_FAILURE, AUTH_SUCCESS, AUTH_VERSION, CMD_CONNECT, METHOD_NO_ACCEPTABLE,
    METHOD_NO_AUTH, METHOD_USER_PASS, REP_ATYP_UNSUPPORTED,
    REP_GENERAL_FAILURE,
    REP_NET_UNREACHABLE, REP_REFUSED, REP_SUCCESS,
    REP_TTL_EXPIRED, RSV,
};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run(cfg: BackConfig) -> Result<()> {
    let listener = bind_listener(&cfg.listen, cfg.port).await?;
    let actual = listener.local_addr()?;
    info!(addr = %actual, "back: SOCKS5 server listening");

    loop {
        let (stream, peer) = listener.accept().await?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_back(stream, peer, cfg).await {
                warn!(%peer, "back: connection error: {e}");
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

async fn handle_back(mut stream: TcpStream, peer: SocketAddr, cfg: BackConfig) -> Result<()> {
    apply_socket_opts(&stream);
    info!(%peer, "back: accepted");

    let idle = Duration::from_secs(cfg.idle_timeout_secs);
    let greeting = read_exact(&mut stream, 2).await?;
    if greeting[0] != 0x05 {
        return Err(SocksError::BadVer(greeting[0]).into());
    }
    let nmethods = greeting[1] as usize;
    let offered = read_exact(&mut stream, nmethods).await?;

    let chosen = if offered.iter().any(|m| *m == METHOD_NO_AUTH) {
        METHOD_NO_AUTH
    } else if offered.iter().any(|m| *m == METHOD_USER_PASS) {
        METHOD_USER_PASS
    } else {
        METHOD_NO_ACCEPTABLE
    };

    write_all(&mut stream, &[0x05, chosen]).await?;

    if chosen == METHOD_NO_ACCEPTABLE {
        return Err(SocksError::MethodNotAcceptable(0xFF).into());
    }
    if !is_standard_method(chosen) {
        return Err(SocksError::NonStandardMethod(chosen).into());
    }

    if chosen == METHOD_USER_PASS {
        let head = read_exact(&mut stream, 2).await?;
        if head[0] != AUTH_VERSION {
            write_all(&mut stream, &[AUTH_VERSION, AUTH_FAILURE]).await?;
            return Err(SocksError::BadVer(head[0]).into());
        }
        let ulen = head[1] as usize;
        let mut creds = vec![0u8; ulen + 1];
        read_exact_into(&mut stream, &mut creds).await?;
        let plen = creds[ulen] as usize;
        let mut pbytes = vec![0u8; plen];
        read_exact_into(&mut stream, &mut pbytes).await?;
        write_all(&mut stream, &[AUTH_VERSION, AUTH_SUCCESS]).await?;
    }

    let req = read_exact(&mut stream, 4).await?;
    if req[0] != 0x05 || req[1] != CMD_CONNECT || req[2] != RSV {
        send_reply(&mut stream, REP_GENERAL_FAILURE, "0.0.0.0", 0).await?;
        return Err(SocksError::BadCmd(req[1]).into());
    }
    let atyp = req[3];
    let target = match atyp {
        ADDR_IPV4 => {
            let mut buf = [0u8; 4];
            read_exact_into(&mut stream, &mut buf).await?;
            let host = buf
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(".");
            let mut port_b = [0u8; 2];
            read_exact_into(&mut stream, &mut port_b).await?;
            let port = u16::from_be_bytes(port_b);
            ConnectTarget {
                atyp,
                host,
                port,
            }
        }
        ADDR_DOMAIN => {
            let l = read_exact(&mut stream, 1).await?[0] as usize;
            let b = read_exact(&mut stream, l).await?;
            let host = String::from_utf8_lossy(&b).to_string();
            let mut port_b = [0u8; 2];
            read_exact_into(&mut stream, &mut port_b).await?;
            let port = u16::from_be_bytes(port_b);
            ConnectTarget {
                atyp,
                host,
                port,
            }
        }
        ADDR_IPV6 => {
            let mut buf = [0u8; 16];
            read_exact_into(&mut stream, &mut buf).await?;
            let groups: Vec<String> = buf
                .chunks(2)
                .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
                .collect();
            let host = groups.join(":");
            let mut port_b = [0u8; 2];
            read_exact_into(&mut stream, &mut port_b).await?;
            let port = u16::from_be_bytes(port_b);
            ConnectTarget {
                atyp,
                host,
                port,
            }
        }
        _ => {
            send_reply(&mut stream, REP_ATYP_UNSUPPORTED, "0.0.0.0", 0).await?;
            return Err(SocksError::BadAtyp(atyp).into());
        }
    };

    debug!(?target, "back: connect upstream");
    let upstream = match timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((cfg.upstream_host.as_str(), cfg.upstream_port_start.max(target.port))),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            send_reply(&mut stream, REP_REFUSED, "0.0.0.0", target.port).await?;
            return Err(SocksError::Upstream(format!("refused: {e}")).into());
        }
        Ok(Err(e)) => {
            send_reply(&mut stream, REP_NET_UNREACHABLE, "0.0.0.0", target.port).await?;
            return Err(SocksError::Upstream(format!("io: {e}")).into());
        }
        Err(_) => {
            send_reply(&mut stream, REP_TTL_EXPIRED, "0.0.0.0", target.port).await?;
            return Err(SocksError::IdleTimeout.into());
        }
    };
    apply_socket_opts(&upstream);

    let bnd = upstream.local_addr().unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
    send_reply(&mut stream, REP_SUCCESS, &bnd.ip().to_string(), bnd.port()).await?;
    info!(%peer, dest = %target.host, port = target.port, "back: tunnel established, relaying");

    let _ = relay(&mut stream, &mut { upstream }, idle).await;
    info!(%peer, "back: relay finished");
    Ok(())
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

pub async fn send_reply(
    stream: &mut TcpStream,
    rep: u8,
    bnd_host: &str,
    bnd_port: u16,
) -> Result<(), SocksError> {
    let mut out = vec![0x05, rep, RSV];
    let parts: Vec<u8> = bnd_host
        .split('.')
        .filter_map(|p| p.parse::<u8>().ok())
        .collect();
    if parts.len() == 4 {
        out.push(ADDR_IPV4);
        out.extend_from_slice(&parts);
    } else {
        out.push(ADDR_DOMAIN);
        let b = bnd_host.as_bytes();
        let len = b.len().min(255) as u8;
        out.push(len);
        out.extend_from_slice(&b[..len as usize]);
    }
    out.extend_from_slice(&bnd_port.to_be_bytes());
    write_all(stream, &out).await
}