//! TLS plumbing: load a self-signed cert from PEM files (generated at test
//! time by `conftest.py` via the `cryptography` package).

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pemfile::{certs, pkcs8_private_keys};

pub fn load_server_config(cert_path: &str, key_path: &str) -> Result<Arc<ServerConfig>> {
    let certs = load_certs(cert_path).with_context(|| format!("loading cert {cert_path}"))?;
    let key = load_pkcs8_key(key_path).with_context(|| format!("loading key {key_path}"))?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow!("tls server config: {e}"))?;
    Ok(Arc::new(cfg))
}

pub fn load_dangerous_client_config(ca_cert_path: &str) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let ca = load_certs(ca_cert_path).with_context(|| format!("loading ca {ca_cert_path}"))?;
    for c in ca {
        roots.add(c).map_err(|e| anyhow!("add ca: {e}"))?;
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub fn server_name(host: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid server name {host}"))
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let f = File::open(path)?;
    let mut r = BufReader::new(f);
    let v = certs(&mut r).collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

fn load_pkcs8_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let f = File::open(path)?;
    let mut r = BufReader::new(f);
    let mut keys = pkcs8_private_keys(&mut r).collect::<Result<Vec<_>, _>>()?;
    let key = keys
        .pop()
        .ok_or_else(|| anyhow!("no PKCS8 key found in {path}"))?;
    Ok(PrivateKeyDer::Pkcs8(key))
}