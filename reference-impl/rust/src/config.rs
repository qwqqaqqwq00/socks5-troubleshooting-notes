use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug, Clone)]
#[command(name = "socks-channel-service", about = "SOCKS5 channel service: front (TLS terminator) and back (upstream SOCKS5 client)")]
pub struct Config {
    #[command(subcommand)]
    pub mode: Mode,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Mode {
    Front(FrontConfig),
    Back(BackConfig),
}

#[derive(clap::Args, Debug, Clone)]
pub struct FrontConfig {
    #[arg(long, default_value = "127.0.0.1")]
    pub listen: String,

    #[arg(long, default_value_t = 7443)]
    pub port: u16,

    #[arg(long)]
    pub tls_cert: String,

    #[arg(long)]
    pub tls_key: String,

    #[arg(long, default_value_t = 60)]
    pub idle_timeout_secs: u64,

    #[arg(long, default_value = "127.0.0.1:9050")]
    pub back_addr: String,

    #[arg(long, value_enum, default_value_t = TlsVerify::DangerNoVerify)]
    pub tls_client_auth: TlsVerify,
}

#[derive(clap::Args, Debug, Clone)]
pub struct BackConfig {
    #[arg(long, default_value = "127.0.0.1")]
    pub listen: String,

    #[arg(long, default_value_t = 9050)]
    pub port: u16,

    #[arg(long, default_value = "127.0.0.1")]
    pub upstream_host: String,

    #[arg(long, default_value_t = 0)]
    pub upstream_port_start: u16,

    #[arg(long, default_value_t = 60)]
    pub idle_timeout_secs: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum TlsVerify {
    NoClientCert,
    DangerNoVerify,
}

pub fn load() -> Config {
    Config::parse()
}