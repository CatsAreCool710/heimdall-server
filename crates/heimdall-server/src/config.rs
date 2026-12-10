//! The server's config file, `heimdall.toml`.
//!
//! Unknown keys are an error, so a typo is caught at startup instead of
//! being silently ignored.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub server: ServerSection,
    #[serde(default)]
    pub database: DatabaseSection,
    #[serde(default)]
    pub talk: TalkSection,
    #[serde(default)]
    pub push: PushSection,
    #[serde(default)]
    pub quic: QuicSection,
    #[serde(default)]
    pub logging: LoggingSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// The domain users are addressed under, as in `kim@example.org`. Pick
    /// it once: it is part of every address, and other servers will use it
    /// to find this one when federation lands.
    pub domain: String,
    /// Where to listen. Keep it on 127.0.0.1 behind nginx.
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// The address clients connect to, published at
    /// `https://DOMAIN/.well-known/heimdall`. Needed when the server is on
    /// another host than the domain: `wss://heimdall.example.org/ws` for
    /// users addressed as `kim@example.org`.
    #[serde(default)]
    pub websocket_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSection {
    /// SQLite file. Relative paths are relative to the config file.
    #[serde(default = "default_db_path")]
    pub path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TalkSection {
    /// Longest a single talk turn may last, in seconds.
    #[serde(default = "default_max_seconds")]
    pub max_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushSection {
    /// Send push notifications (UnifiedPush / Web Push) to devices that
    /// asked for them.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// How push services can reach the admin, sent with every push
    /// (RFC 8292): a `mailto:` or `https:` URL. Defaults to
    /// `https://DOMAIN`.
    #[serde(default)]
    pub contact: Option<String>,
}

impl Default for PushSection {
    fn default() -> Self {
        PushSection {
            enabled: true,
            contact: None,
        }
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicSection {
    /// Take QUIC connections, the clients' first choice. Off, they use the
    /// WebSocket.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// UDP address to listen on, `[::]:7373` by default: every address,
    /// IPv6 and IPv4. QUIC does not go through nginx: open this port in
    /// the firewall.
    #[serde(default = "default_quic_bind")]
    pub bind: SocketAddr,
    /// The host clients reach QUIC at, when not the WebSocket's host.
    #[serde(default)]
    pub host: Option<String>,
    /// Certificate chain and key, PEM, such as Let's Encrypt's
    /// fullchain.pem and privkey.pem. Without them the server makes its
    /// own, which clients trust through the discovery document.
    #[serde(default)]
    pub cert: Option<PathBuf>,
    #[serde(default)]
    pub key: Option<PathBuf>,
}

impl Default for QuicSection {
    fn default() -> Self {
        QuicSection {
            enabled: true,
            bind: default_quic_bind(),
            host: None,
            cert: None,
            key: None,
        }
    }
}

/// Every address, IPv6 and IPv4 (IPv4 alone where IPv6 is off).
fn default_quic_bind() -> SocketAddr {
    SocketAddr::from(([0u16; 8], heimdall_proto::DEFAULT_PORT))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// Which log lines carry the client's IP address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogAddresses {
    /// Every login, sign-up and failed login.
    All,
    /// Only failed logins, for tools such as fail2ban.
    #[default]
    Failures,
    /// None at all.
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingSection {
    /// A level (`info`, `debug`, ...) or a full filter such as
    /// `info,heimdall_server=debug`. `RUST_LOG` overrides it.
    #[serde(default = "default_level")]
    pub level: String,
    /// Also write logs to files in this directory, one per day, keeping
    /// the last 14. Logs always go to standard error too, which systemd
    /// sends to the journal.
    #[serde(default)]
    pub directory: Option<PathBuf>,
    #[serde(default)]
    pub format: LogFormat,
    #[serde(default)]
    pub addresses: LogAddresses,
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], heimdall_proto::DEFAULT_PORT))
}
fn default_db_path() -> PathBuf {
    PathBuf::from("heimdall.db")
}
fn default_max_seconds() -> u64 {
    heimdall_proto::MAX_TALK_SECONDS
}
fn default_level() -> String {
    "info".into()
}

impl Default for DatabaseSection {
    fn default() -> Self {
        DatabaseSection {
            path: default_db_path(),
        }
    }
}
impl Default for TalkSection {
    fn default() -> Self {
        TalkSection {
            max_seconds: default_max_seconds(),
        }
    }
}
impl Default for LoggingSection {
    fn default() -> Self {
        LoggingSection {
            level: default_level(),
            directory: None,
            format: LogFormat::Text,
            addresses: LogAddresses::Failures,
        }
    }
}

impl FileConfig {
    /// Reads, parses and checks a config file. Relative paths inside it are
    /// made relative to the file's own folder.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!(
                "reading config file {}. Create one with: heimdall-server --config {} config init --domain YOUR.DOMAIN",
                path.display(),
                path.display()
            )
        })?;
        let mut config =
            Self::parse(&text).with_context(|| format!("in config file {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        for path in [&mut config.quic.cert, &mut config.quic.key]
            .into_iter()
            .flatten()
        {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
        if config.database.path.is_relative() {
            config.database.path = base.join(&config.database.path);
        }
        if let Some(dir) = &config.logging.directory
            && dir.is_relative()
        {
            config.logging.directory = Some(base.join(dir));
        }
        Ok(config)
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut config: FileConfig = toml::from_str(text)?;
        config.server.domain = heimdall_proto::validate_domain(&config.server.domain)
            .map_err(|e| anyhow::anyhow!("server.domain: {e}"))?;
        if let Some(url) = &config.server.websocket_url
            && !(url.starts_with("wss://") || url.starts_with("ws://"))
        {
            bail!(
                "server.websocket_url must start with wss:// (or ws:// for testing), like wss://heimdall.example.org/ws"
            );
        }
        if config.quic.cert.is_some() != config.quic.key.is_some() {
            bail!("quic.cert and quic.key go together: set both, or neither");
        }
        if let Some(contact) = &config.push.contact
            && !(contact.starts_with("mailto:") || contact.starts_with("https://"))
        {
            bail!("push.contact must be a mailto: or https:// URL");
        }
        if config.talk.max_seconds == 0 || config.talk.max_seconds > 600 {
            bail!("talk.max_seconds must be between 1 and 600");
        }
        tracing_subscriber::EnvFilter::try_new(&config.logging.level)
            .map_err(|e| anyhow::anyhow!("logging.level: {e}"))?;
        Ok(config)
    }

    /// The settings the running server needs.
    pub fn runtime(&self) -> crate::Config {
        crate::Config {
            domain: self.server.domain.clone(),
            max_talk: Duration::from_secs(self.talk.max_seconds),
            websocket_url: self.server.websocket_url.clone(),
            push_enabled: self.push.enabled,
            push_contact: self.push.contact.clone(),
            push_allow_local: false,
            log_addresses: self.logging.addresses,
            quic: self.quic.enabled.then(|| crate::QuicConfig {
                bind: self.quic.bind,
                host: self.quic.host.clone(),
                cert: self.quic.cert.clone(),
                key: self.quic.key.clone(),
            }),
            send_budget: crate::SEND_BUDGET,
            total_send_budget: crate::TOTAL_SEND_BUDGET,
            write_timeout: crate::WRITE_TIMEOUT,
            session_check: crate::SESSION_CHECK,
        }
    }
}

/// A commented starting config.
pub fn sample(domain: &str) -> String {
    format!(
        r#"# Heimdall server configuration.

[server]
# The domain users are addressed under, as in kim@{domain}.
# Choose it once: it is part of every address, and other servers will use
# it to find this one when federation arrives.
domain = "{domain}"

# Where to listen. Keep 127.0.0.1 and let nginx handle TLS in front.
bind = "127.0.0.1:{port}"

# Where clients connect. Clients find it at https://{domain}/.well-known/heimdall,
# so users only type their address. Set it when the server runs on another
# host than the domain, for example users as kim@{domain} but the server on
# heimdall.{domain}. Left out, it is wss:// plus whichever host answered.
# websocket_url = "wss://heimdall.{domain}/ws"

[database]
# SQLite file. A relative path is relative to this config file.
path = "heimdall.db"

[talk]
# Longest a single talk turn may last, in seconds.
max_seconds = {max}

[push]
# Push notifications (UnifiedPush / Web Push) for phones that are not
# connected: someone talking in their channels, a missed call, a contact
# request. Payloads are encrypted to each device.
enabled = true
# How push services can contact you, sent with each push.
# contact = "mailto:admin@{domain}"

[logging]
# A level (error, warn, info, debug, trace) or a filter such as
# "info,heimdall_server=debug". The RUST_LOG environment variable wins.
level = "info"
# Logs always go to standard error (the journal under systemd). Set a
# directory to also keep daily log files there (the last 14 days).
# directory = "/var/log/heimdall"
# "text" or "json".
format = "text"
# Which lines carry the client's IP address: "all" (logins, sign-ups and
# failures), "failures" (failed logins only, for fail2ban) or "none".
# Conversations are never logged.
addresses = "failures"

[quic]
# QUIC (UDP) is what the apps try first: lost audio is skipped instead of
# holding up the rest, and phones keep their connection when switching
# networks. They fall back to the WebSocket when UDP is blocked.
enabled = true
# It does not go through nginx: open this UDP port in the firewall.
# "[::]" is every address, IPv6 and IPv4 (IPv4 only where IPv6 is off).
bind = "[::]:{port}"
# The host the apps reach it at, if not the WebSocket's host.
# host = "heimdall.{domain}"
# A certificate, such as Let's Encrypt's. Renewals are picked up by
# themselves. The files must be readable by the heimdall user (see the
# README). Without these, the server makes its own certificate and the
# apps trust it through the discovery document.
# cert = "/etc/heimdall/tls/fullchain.pem"
# key = "/etc/heimdall/tls/privkey.pem"
"#,
        port = heimdall_proto::DEFAULT_PORT,
        max = heimdall_proto::MAX_TALK_SECONDS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_parses() {
        let c = FileConfig::parse(&sample("PTT.example.org")).unwrap();
        assert_eq!(c.server.domain, "ptt.example.org");
        assert_eq!(c.server.bind, default_bind());
        assert_eq!(c.talk.max_seconds, 60);
        assert_eq!(c.logging.format, LogFormat::Text);
        assert_eq!(c.runtime().domain, "ptt.example.org");
        assert_eq!(c.quic.bind, default_quic_bind());
        assert_eq!(c.quic.bind.to_string(), "[::]:7373");
    }

    #[test]
    fn websocket_url() {
        let c = FileConfig::parse(
            "[server]
domain = \"example.net\"
websocket_url = \"wss://heimdall.example.net/ws\"
",
        )
        .unwrap();
        assert_eq!(
            c.runtime().websocket_url.as_deref(),
            Some("wss://heimdall.example.net/ws")
        );
        assert!(
            FileConfig::parse(
                "[server]
domain = \"a.org\"
websocket_url = \"https://a.org/ws\"
"
            )
            .is_err()
        );
    }

    #[test]
    fn minimal_config_uses_defaults() {
        let c = FileConfig::parse("[server]\ndomain = \"example.org\"\n").unwrap();
        assert_eq!(c.database.path, PathBuf::from("heimdall.db"));
        assert_eq!(c.logging.level, "info");
        assert!(c.logging.directory.is_none());
    }

    #[test]
    fn mistakes_are_caught() {
        // Missing domain.
        assert!(FileConfig::parse("[server]\n").is_err());
        // Typo in a key.
        assert!(
            FileConfig::parse("[server]\ndomain = \"a.org\"\n[talk]\nmax_secnds = 5\n").is_err()
        );
        // Bad values.
        assert!(FileConfig::parse("[server]\ndomain = \"not a domain\"\n").is_err());
        assert!(
            FileConfig::parse("[server]\ndomain = \"a.org\"\n[talk]\nmax_seconds = 0\n").is_err()
        );
        assert!(
            FileConfig::parse("[server]\ndomain = \"a.org\"\n[logging]\nformat = \"xml\"\n")
                .is_err()
        );
    }

    #[test]
    fn relative_paths_follow_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("heimdall.toml");
        std::fs::write(
            &path,
            "[server]\ndomain = \"a.org\"\n[logging]\ndirectory = \"logs\"\n",
        )
        .unwrap();
        let c = FileConfig::load(&path).unwrap();
        assert_eq!(c.database.path, dir.path().join("heimdall.db"));
        assert_eq!(c.logging.directory, Some(dir.path().join("logs")));
    }
}
