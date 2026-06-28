//! SOCKS5 protocol codec. Hand-rolled, no third-party SOCKS library.
//!
//! Critical design properties:
//!   - All reads use `read_exact` loops. No partial-read assumptions.
//!   - Method offer is restricted to the standard set {0x00, 0x02}; 0x23 is never sent.
//!   - Strict success predicate: `reply[0] == 0x05 && reply[1] == 0x00`.
//!   - The server only ever writes {0x00, 0x02, 0xFF} as a method byte.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_USER_PASS: u8 = 0x02;
pub const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

pub const AUTH_VERSION: u8 = 0x01;
pub const AUTH_SUCCESS: u8 = 0x00;
pub const AUTH_FAILURE: u8 = 0x01;

pub const ADDR_IPV4: u8 = 0x01;
pub const ADDR_DOMAIN: u8 = 0x03;
pub const ADDR_IPV6: u8 = 0x04;

pub const CMD_CONNECT: u8 = 0x01;
pub const RSV: u8 = 0x00;

pub const REP_SUCCESS: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_NET_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_CMD_UNSUPPORTED: u8 = 0x07;
pub const REP_ATYP_UNSUPPORTED: u8 = 0x08;

#[derive(Debug, thiserror::Error)]
pub enum SocksError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("incomplete read: expected {expected} got {got}")]
    Incomplete { expected: usize, got: usize },
    #[error("bad socks5 greeting: VER=0x{0:02x}")]
    BadVer(u8),
    #[error("bad ATYP 0x{0:02x}")]
    BadAtyp(u8),
    #[error("bad CMD 0x{0:02x}")]
    BadCmd(u8),
    #[error("method 0x{0:02x} not acceptable")]
    MethodNotAcceptable(u8),
    #[error("auth failed status=0x{0:02x}")]
    AuthFailed(u8),
    #[error("upstream connect failed: {0}")]
    Upstream(String),
    #[error("upstream reply not success: VER=0x{0:02x} REP=0x{1:02x}")]
    UpstreamReplyNotSuccess(u8, u8),
    #[error("idle timeout")]
    IdleTimeout,
    #[error("non-standard method 0x{0:02x} rejected")]
    NonStandardMethod(u8),
}

pub async fn read_exact(stream: &mut TcpStream, n: usize) -> Result<Vec<u8>, SocksError> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => SocksError::Incomplete {
            expected: n,
            got: n.saturating_sub(0),
        },
        _ => SocksError::Io(e),
    })?;
    Ok(buf)
}

pub async fn read_exact_into(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), SocksError> {
    stream.read_exact(buf).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => SocksError::Incomplete {
            expected: buf.len(),
            got: 0,
        },
        _ => SocksError::Io(e),
    })?;
    Ok(())
}

pub fn encode_greeting(methods: &[u8]) -> Vec<u8> {
    let mut clean: Vec<u8> = methods
        .iter()
        .copied()
        .filter(|m| *m == METHOD_NO_AUTH || *m == METHOD_USER_PASS)
        .collect();
    if clean.is_empty() {
        clean.push(METHOD_NO_AUTH);
    }
    let mut out = vec![0x05u8, clean.len() as u8];
    out.extend_from_slice(&clean);
    out
}

pub fn is_standard_method(m: u8) -> bool {
    m == METHOD_NO_AUTH || m == METHOD_USER_PASS
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectTarget {
    pub atyp: u8,
    pub host: String,
    pub port: u16,
}

impl ConnectTarget {
    pub fn encode_request(&self) -> Vec<u8> {
        let mut out = vec![0x05, CMD_CONNECT, RSV, self.atyp];
        match self.atyp {
            ADDR_IPV4 => {
                let parts: Vec<u8> = self
                    .host
                    .split('.')
                    .filter_map(|p| p.parse::<u8>().ok())
                    .collect();
                if parts.len() == 4 {
                    out.extend_from_slice(&parts);
                } else {
                    out.extend_from_slice(&[0, 0, 0, 0]);
                }
            }
            ADDR_DOMAIN => {
                let b = self.host.as_bytes();
                let len = b.len().min(255) as u8;
                out.push(len);
                out.extend_from_slice(&b[..len as usize]);
            }
            ADDR_IPV6 => {
                let mut bytes = [0u8; 16];
                let _ = parse_ipv6(&self.host, &mut bytes);
                out.extend_from_slice(&bytes);
            }
            _ => {}
        }
        out.extend_from_slice(&self.port.to_be_bytes());
        out
    }
}

fn parse_ipv6(host: &str, out: &mut [u8; 16]) -> std::io::Result<()> {
    use std::net::Ipv6Addr;
    let addr: Ipv6Addr = host
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    *out = addr.octets();
    Ok(())
}

pub async fn write_all(stream: &mut TcpStream, data: &[u8]) -> Result<(), SocksError> {
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_strips_nonstandard_methods() {
        let g = encode_greeting(&[0x23, 0x00, 0x02, 0x99]);
        assert_eq!(g, vec![0x05, 0x02, 0x00, 0x02]);
        for b in &g[2..] {
            assert!(is_standard_method(*b), "non-standard byte 0x{b:02x}");
        }
    }

    #[test]
    fn greeting_only_contains_standard_bytes() {
        let g = encode_greeting(&[0x00]);
        assert_eq!(g, vec![0x05, 0x01, 0x00]);
    }

    #[test]
    fn greeting_only_userpass() {
        let g = encode_greeting(&[0x02]);
        assert_eq!(g, vec![0x05, 0x01, 0x02]);
    }

    #[test]
    fn is_standard_method_filter() {
        assert!(is_standard_method(0x00));
        assert!(is_standard_method(0x02));
        assert!(!is_standard_method(0x23));
        assert!(!is_standard_method(0xFF));
    }

    #[test]
    fn connect_target_ipv4_roundtrip() {
        let t = ConnectTarget {
            atyp: ADDR_IPV4,
            host: "192.0.2.7".to_string(),
            port: 9050,
        };
        let bytes = t.encode_request();
        assert_eq!(bytes[0], 0x05);
        assert_eq!(bytes[1], CMD_CONNECT);
        assert_eq!(bytes[2], RSV);
        assert_eq!(bytes[3], ADDR_IPV4);
        assert_eq!(&bytes[4..8], &[192, 0, 2, 7]);
        assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 9050);
    }

    #[test]
    fn connect_target_domain_roundtrip() {
        let t = ConnectTarget {
            atyp: ADDR_DOMAIN,
            host: "example.com".to_string(),
            port: 80,
        };
        let bytes = t.encode_request();
        assert_eq!(bytes[3], ADDR_DOMAIN);
        assert_eq!(bytes[4], 11);
        assert_eq!(&bytes[5..16], b"example.com");
        assert_eq!(u16::from_be_bytes([bytes[16], bytes[17]]), 80);
    }
}