//! Connections over QUIC (quinn), the clients' first choice: one stream
//! carries the same messages as the WebSocket, and audio goes as datagrams,
//! so a lost frame is skipped instead of holding up the ones behind it, and
//! a phone that moves from Wi-Fi to mobile data keeps its connection.
//!
//! QUIC reaches the server directly on its own UDP port, not through
//! nginx, so the server does its TLS itself, with either:
//! - certificate files, such as Let's Encrypt's (`quic.cert`, `quic.key`):
//!   clients check them against the system's roots like any HTTPS site,
//!   and renewed files are picked up without a restart; or
//! - with none set, a certificate the server makes for itself and keeps in
//!   the database. Clients learn its SHA-256 from the discovery document
//!   (served over HTTPS) and accept only that certificate.
//!
//! Everything said is end-to-end encrypted inside this anyway.
//!
//! Before anything else, every new connection is sent a QUIC Retry, which
//! costs one round trip: the client must show it receives packets at the
//! address it claims, so a forged address cannot make the server do a
//! handshake or count against someone else. Connections not logged in yet
//! are capped per address (an IPv6 /64 counts as one) and in all, and must
//! finish the handshake and log in within [`LOGIN_TIMEOUT`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use base64::Engine;
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use heimdall_proto::{FRAME_BINARY, FRAME_TEXT, MAX_FRAME, QUIC_ALPN};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};
use tracing::Instrument;

use crate::hub::{Outbound, out_queue};
use crate::{AppState, INBOUND_QUEUE, Inbound, LOGIN_TIMEOUT, QuicConfig, run_session};

/// The settings the certificate and its key are kept under (DER, base64).
const CERT_SETTING: &str = "quic_cert";
const KEY_SETTING: &str = "quic_key";
/// A connection that has sent nothing, not even a keep-alive, this long is
/// gone.
const IDLE: Duration = Duration::from_secs(90);
const KEEP_ALIVE: Duration = Duration::from_secs(25);
/// A stream message waits this long after the last datagram, so the end of
/// a turn cannot overtake the turn's last audio.
const AFTER_AUDIO: Duration = Duration::from_millis(60);

/// When a stream message waits for audio sent just before it
/// ([`AFTER_AUDIO`]). Only the first message after audio waits, and the
/// writer waits at most half the time, so text sent among audio cannot
/// push the rest ever later.
#[derive(Default)]
struct AudioGap {
    /// When the last datagram went.
    audio: Option<tokio::time::Instant>,
    /// When the last wait ended.
    waited: Option<tokio::time::Instant>,
}

impl AudioGap {
    fn audio_sent(&mut self, now: tokio::time::Instant) {
        self.audio = Some(now);
    }

    /// Until when a stream message sent `now` waits, if it does.
    fn wait_for_text(&mut self, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
        let at = self.audio.take()?;
        let until = at + AFTER_AUDIO;
        if until <= now || self.waited.is_some_and(|w| now < w + AFTER_AUDIO) {
            return None;
        }
        self.waited = Some(until);
        Some(until)
    }
}
/// The code a stopping server closes QUIC connections with, as a
/// WebSocket's 1001 (going away).
const GOING_AWAY: u32 = 1001;
/// Connections that have not logged in yet, from one address (an IPv6
/// /64), and from everywhere together.
pub(crate) const PRE_LOGIN_PER_ADDRESS: usize = 16;
pub(crate) const PRE_LOGIN_TOTAL: usize = 256;
/// Bytes a client may send ahead on its stream, and on the connection,
/// before the server has taken them. The largest message (1 MiB) still
/// gets through, a window at a time.
const STREAM_WINDOW: u32 = 256 * 1024;
const RECEIVE_WINDOW: u32 = 1024 * 1024;
/// Bytes quinn may hold unacknowledged for one connection.
const SEND_WINDOW: u64 = 1024 * 1024;
/// How often certificate files are checked for a renewal.
const RELOAD_CHECK: Duration = Duration::from_secs(10 * 60);

/// What the discovery document says about QUIC.
#[derive(Debug, Clone)]
pub(crate) struct QuicInfo {
    pub(crate) port: u16,
    /// The self-made certificate's SHA-256, lowercase hex, for clients to
    /// pin. None with certificate files: clients check those normally.
    pub(crate) cert_sha256: Option<String>,
}

/// Hands out the current certificate, which a renewal replaces.
#[derive(Debug)]
struct Current(RwLock<Arc<CertifiedKey>>);

impl ResolvesServerCert for Current {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().clone())
    }
}

/// A certificate chain and key from PEM files, as Let's Encrypt writes them
/// (`fullchain.pem`, `privkey.pem`).
fn load_files(cert: &Path, key: &Path, provider: &CryptoProvider) -> anyhow::Result<CertifiedKey> {
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("reading {}", cert.display()))?;
    anyhow::ensure!(!chain.is_empty(), "{} holds no certificate", cert.display());
    let key =
        PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    CertifiedKey::from_der(chain, key, provider).context("the key does not fit the certificate")
}

fn modified(paths: &[&PathBuf]) -> Vec<Option<SystemTime>> {
    paths
        .iter()
        .map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .collect()
}

/// Reloads the certificate files whenever they change.
fn watch_files(current: Arc<Current>, cert: PathBuf, key: PathBuf, provider: Arc<CryptoProvider>) {
    tokio::spawn(async move {
        let mut seen = modified(&[&cert, &key]);
        let mut tick = tokio::time::interval(RELOAD_CHECK);
        loop {
            tick.tick().await;
            let now = modified(&[&cert, &key]);
            if now == seen {
                continue;
            }
            match load_files(&cert, &key, &provider) {
                Ok(fresh) => {
                    *current.0.write() = Arc::new(fresh);
                    seen = now;
                    tracing::info!("loaded the renewed QUIC certificate");
                }
                // Halfway through a renewal, say: try again next time.
                Err(e) => tracing::warn!("reloading the QUIC certificate: {e:#}"),
            }
        }
    });
}

/// The server's own certificate and key, made on first start.
async fn self_made(
    state: &AppState,
) -> anyhow::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let (cert, key) = match (
        state.db.setting(CERT_SETTING).await?,
        state.db.setting(KEY_SETTING).await?,
    ) {
        (Some(cert), Some(key)) => (b64.decode(cert)?, b64.decode(key)?),
        _ => {
            let made = rcgen::generate_simple_self_signed(vec![state.config.domain.clone()])?;
            let (cert, key) = (made.cert.der().to_vec(), made.signing_key.serialize_der());
            state.db.set_setting(KEY_SETTING, &b64.encode(&key)).await?;
            state
                .db
                .set_setting(CERT_SETTING, &b64.encode(&cert))
                .await?;
            tracing::info!("made a new QUIC certificate");
            (cert, key)
        }
    };
    Ok((
        CertificateDer::from(cert),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    ))
}

/// Starts listening (UDP). Returns what clients need to know.
pub(crate) async fn start(state: AppState, quic: &QuicConfig) -> anyhow::Result<QuicInfo> {
    use sha2::Digest;
    let bind = quic.bind;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let (certified, cert_sha256) = match (&quic.cert, &quic.key) {
        (Some(cert), Some(key)) => (load_files(cert, key, &provider)?, None),
        _ => {
            let (cert, key) = self_made(&state).await?;
            let sha = hex::encode(sha2::Sha256::digest(&cert));
            (
                CertifiedKey::from_der(vec![cert], key, &provider)?,
                Some(sha),
            )
        }
    };
    let current = Arc::new(Current(RwLock::new(Arc::new(certified))));
    if let (Some(cert), Some(key)) = (&quic.cert, &quic.key) {
        watch_files(current.clone(), cert.clone(), key.clone(), provider.clone());
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(current);
    tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    if state.federation.is_some() {
        // Other servers open their voice links here.
        tls.alpn_protocols
            .push(heimdall_proto::federation::S2S_ALPN.to_vec());
    }
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(IDLE.try_into()?))
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(STREAM_WINDOW.into())
        .receive_window(RECEIVE_WINDOW.into())
        .datagram_receive_buffer_size(Some(64 * 1024))
        // What quinn itself holds for a client beyond the connection's
        // queue, which the send budgets count: kept small, so a client
        // that stops reading cannot make it hold megabytes.
        .send_window(SEND_WINDOW)
        .datagram_send_buffer_size(64 * 1024);
    config.transport_config(Arc::new(transport));
    // Handshakes waiting to be taken: the accept loop answers each at
    // once, so these only fill under a flood.
    config
        .max_incoming(2 * state.config.limits.quic_waiting)
        .incoming_buffer_size_total(16 * 1024 * 1024);
    let socket = bind_udp(bind).with_context(|| format!("listening for QUIC on UDP {bind}"))?;
    let runtime = quinn::default_runtime().context("no async runtime for QUIC")?;
    let endpoint = quinn::Endpoint::new(Default::default(), Some(config), socket, runtime)
        .with_context(|| format!("listening for QUIC on UDP {bind}"))?;
    let port = endpoint.local_addr()?.port();
    tracing::info!("QUIC on UDP {}", endpoint.local_addr()?);
    let limits = &state.config.limits;
    let gate = Arc::new(PreLogin::new(
        limits.quic_waiting,
        limits.quic_waiting_per_address,
    ));
    let stopping = state.stop.stopping.clone();
    tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                incoming = endpoint.accept() => incoming,
                // Stopping: nothing new is taken. The endpoint lives on
                // while its connections close.
                _ = stopping.cancelled() => {
                    endpoint.set_server_config(None);
                    stopping_endpoint(endpoint).await;
                    return;
                }
            };
            let Some(incoming) = incoming else { return };
            // First prove the address: a Retry, which the client answers
            // from it with the token it carries.
            if !incoming.remote_address_validated() && incoming.may_retry() {
                if let Err(e) = incoming.retry() {
                    e.into_incoming().ignore();
                }
                continue;
            }
            let addr = incoming.remote_address().ip().to_canonical().to_string();
            match gate.admit(&addr) {
                Some(slot) => {
                    let span = tracing::info_span!("conn", id = %crate::log_id());
                    tokio::spawn(connection(state.clone(), incoming, addr, slot).instrument(span));
                }
                None => {
                    tracing::debug!(
                        addr = state.config.log_addr(&addr, true),
                        "too many QUIC connections not logged in"
                    );
                    incoming.refuse();
                }
            }
        }
    });
    Ok(QuicInfo { port, cert_sha256 })
}

/// A UDP socket on `addr`. The IPv6 "any" address (the default) takes
/// IPv4 as well, whatever the system's default for that; where IPv6 is
/// turned off, it falls back to IPv4's "any" address on the same port.
fn bind_udp(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let dual_stack = || {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.bind(&addr.into())?;
        std::io::Result::Ok(socket.into())
    };
    match addr {
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => dual_stack().or_else(|e| {
            let v4 = SocketAddr::from(([0, 0, 0, 0], addr.port()));
            tracing::warn!("cannot listen on UDP {addr} ({e}), so IPv4 only: {v4}");
            std::net::UdpSocket::bind(v4)
        }),
        _ => std::net::UdpSocket::bind(addr),
    }
}

fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .length_field_type::<u32>()
        .max_frame_length(MAX_FRAME + 1)
        .new_codec()
}

fn frame(kind: u8, body: &[u8]) -> Bytes {
    let mut f = BytesMut::with_capacity(body.len() + 1);
    f.put_u8(kind);
    f.put_slice(body);
    f.freeze()
}

/// A frame from the stream, as what came in.
fn inbound(frame: &[u8]) -> Option<Inbound> {
    let (&kind, body) = frame.split_first()?;
    match kind {
        FRAME_TEXT => String::from_utf8(body.to_vec()).ok().map(Inbound::Text),
        FRAME_BINARY => Some(Inbound::Binary(body.to_vec(), std::time::Instant::now())),
        _ => None,
    }
}

/// Connections not logged in yet, counted per address and in all.
struct PreLogin {
    total: Arc<Semaphore>,
    per_address: Mutex<HashMap<String, usize>>,
    most_per_address: usize,
}

impl Default for PreLogin {
    fn default() -> Self {
        PreLogin::new(PRE_LOGIN_TOTAL, PRE_LOGIN_PER_ADDRESS)
    }
}

impl PreLogin {
    fn new(total: usize, per_address: usize) -> Self {
        PreLogin {
            total: Arc::new(Semaphore::new(total)),
            per_address: Mutex::new(HashMap::new()),
            most_per_address: per_address,
        }
    }
}

impl PreLogin {
    /// A place for a new connection from `addr`, or None if there are
    /// too many waiting to log in.
    fn admit(self: &Arc<Self>, addr: &str) -> Option<PreLoginSlot> {
        let key = crate::login_limits::limit_key(addr);
        let mut per_address = self.per_address.lock();
        let count = per_address.entry(key.clone()).or_default();
        if *count >= self.most_per_address {
            return None;
        }
        let permit = self.total.clone().try_acquire_owned().ok()?;
        *count += 1;
        Some(PreLoginSlot {
            _permit: permit,
            gate: self.clone(),
            key,
        })
    }
}

/// Held by a connection until it has logged in (or gone).
pub(crate) struct PreLoginSlot {
    _permit: OwnedSemaphorePermit,
    gate: Arc<PreLogin>,
    key: String,
}

impl Drop for PreLoginSlot {
    fn drop(&mut self) {
        let mut per_address = self.gate.per_address.lock();
        if let Some(count) = per_address.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                per_address.remove(&self.key);
            }
        }
    }
}

/// Keeps a stopping server's endpoint until its connections have closed.
async fn stopping_endpoint(endpoint: quinn::Endpoint) {
    let _ = tokio::time::timeout(crate::STOP_WAIT, endpoint.wait_idle()).await;
}

async fn connection(state: AppState, incoming: quinn::Incoming, addr: String, slot: PreLoginSlot) {
    // A stopping server waits for this connection to close.
    let _serving = state.stop.connections.token();
    // The handshake and opening the stream share the login's time limit.
    let deadline = tokio::time::Instant::now() + LOGIN_TIMEOUT;
    let conn = match tokio::time::timeout_at(deadline, incoming).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            tracing::debug!("QUIC handshake failed: {e}");
            return;
        }
        Err(_) => {
            tracing::debug!("QUIC handshake timed out");
            return;
        }
    };
    // Another server's voice link, not a device.
    let between_servers = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol)
        .is_some_and(|protocol| protocol == heimdall_proto::federation::S2S_ALPN);
    if between_servers {
        return crate::federation::accept_voice(state, conn, deadline, slot).await;
    }
    let (send, recv) = match tokio::time::timeout_at(deadline, conn.accept_bi()).await {
        Ok(Ok(streams)) => streams,
        _ => {
            conn.close(0u32.into(), b"no stream");
            return;
        }
    };

    let (tx, mut rx) = out_queue(state.config.send_budget, &state.send_budget);
    let out_conn = conn.clone();
    let write_timeout = state.config.write_timeout;
    let writer = async move {
        let mut frames = FramedWrite::new(send, codec());
        let mut gap = AudioGap::default();
        // The server is stopping: the close says so.
        let mut going_away = false;
        while let Some(out) = rx.recv().await {
            going_away = matches!(out, Outbound::GoingAway);
            let write = async {
                match out {
                    Outbound::Text(text) => {
                        if let Some(until) = gap.wait_for_text(tokio::time::Instant::now()) {
                            tokio::time::sleep_until(until).await;
                        }
                        // A client that stops reading fills the stream's window;
                        // it is let go rather than waited on for ever.
                        tokio::time::timeout(
                            write_timeout,
                            frames.send(frame(FRAME_TEXT, text.as_bytes())),
                        )
                        .await
                        .is_ok_and(|r| r.is_ok())
                    }
                    Outbound::Binary(audio) => {
                        // Too large for a datagram, or the client takes none:
                        // on the stream.
                        match out_conn.send_datagram(audio.clone()) {
                            Ok(()) => {
                                gap.audio_sent(tokio::time::Instant::now());
                                true
                            }
                            Err(_) => tokio::time::timeout(
                                write_timeout,
                                frames.send(frame(FRAME_BINARY, &audio)),
                            )
                            .await
                            .is_ok_and(|r| r.is_ok()),
                        }
                    }
                    Outbound::Close | Outbound::GoingAway => false,
                }
            };
            // A client stuck on a full window is let go at once if its
            // queue runs over meanwhile.
            let sent = tokio::select! {
                sent = write => sent,
                _ = rx.overflowed() => false,
            };
            if !sent {
                break;
            }
        }
        if rx.over_budget() {
            tracing::info!("closing a QUIC connection that stopped reading");
            out_conn.close(1u32.into(), b"too slow");
            return;
        }
        // Let the client read everything before the connection goes: it
        // closes the connection once it has read to the stream's end. Its
        // acknowledging the bytes is not its having read them.
        let mut send = frames.into_inner();
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), out_conn.closed()).await;
        if going_away {
            out_conn.close(GOING_AWAY.into(), b"the server is restarting");
        } else {
            out_conn.close(0u32.into(), b"bye");
        }
    };
    let writer = tokio::spawn(writer.in_current_span());

    let (in_tx, from_client) = mpsc::channel::<Inbound>(INBOUND_QUEUE);
    let session_conn = conn.clone();
    let reader = tokio::spawn(async move {
        let mut frames = FramedRead::new(recv, codec());
        loop {
            let item = tokio::select! {
                // Audio that has arrived goes first: the message ending a
                // turn is sent after its audio, and must not overtake it.
                biased;
                d = conn.read_datagram() => match d {
                    Ok(audio) => Inbound::Binary(audio.to_vec(), std::time::Instant::now()),
                    Err(_) => break,
                },
                f = frames.next() => match f.and_then(Result::ok).as_deref().and_then(inbound) {
                    Some(item) => item,
                    None => break,
                },
            };
            if in_tx.send(item).await.is_err() {
                break;
            }
        }
    });

    run_session(state, addr, from_client, tx, writer, None, Some(slot)).await;
    // The session is over: stop reading, and close the connection if the
    // writer did not get to (it may have been cut short).
    reader.abort();
    session_conn.close(0u32.into(), b"bye");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_after_audio_waits_once_and_never_piles_up() {
        let mut gap = AudioGap::default();
        let start = tokio::time::Instant::now();
        let ms = |n: u64| start + Duration::from_millis(n);
        assert_eq!(gap.wait_for_text(ms(0)), None, "no audio yet");
        gap.audio_sent(ms(0));
        assert_eq!(gap.wait_for_text(ms(10)), Some(ms(60)));
        assert_eq!(gap.wait_for_text(ms(60)), None, "only the first waits");
        // Audio and text in turns: not every text waits.
        gap.audio_sent(ms(80));
        assert_eq!(gap.wait_for_text(ms(80)), None, "waited just now");
        gap.audio_sent(ms(130));
        assert_eq!(gap.wait_for_text(ms(130)), Some(ms(190)));
        // Long after the audio: nothing to wait for.
        gap.audio_sent(ms(300));
        assert_eq!(gap.wait_for_text(ms(400)), None);
    }

    #[test]
    fn frames_carry_their_kind() {
        let f = frame(FRAME_TEXT, b"{}");
        assert!(matches!(inbound(&f), Some(Inbound::Text(t)) if t == "{}"));
        let f = frame(FRAME_BINARY, &[1, 2]);
        assert!(matches!(inbound(&f), Some(Inbound::Binary(b, _)) if b == [1, 2]));
        assert!(inbound(&[9, 1]).is_none());
        assert!(inbound(&[]).is_none());
    }

    #[test]
    fn connections_not_logged_in_are_capped() {
        let gate = Arc::new(PreLogin::default());
        // One IPv6 host picks addresses from its whole /64.
        let mut held: Vec<PreLoginSlot> = (0..PRE_LOGIN_PER_ADDRESS)
            .map(|i| gate.admit(&format!("2001:db8:1:2::{i:x}")).unwrap())
            .collect();
        assert!(gate.admit("2001:db8:1:2::ffff").is_none());
        assert!(gate.admit("2001:db8:1:3::1").is_some(), "another /64");
        held.pop();
        assert!(
            gate.admit("2001:db8:1:2::ffff").is_some(),
            "a place came free"
        );
        drop(held);
        assert!(gate.per_address.lock().is_empty());
        // And in all, from any number of addresses.
        let held: Vec<PreLoginSlot> = (0..PRE_LOGIN_TOTAL)
            .map(|i| {
                gate.admit(&format!("10.0.{}.{}", i / 256, i % 256))
                    .unwrap()
            })
            .collect();
        assert!(gate.admit("192.0.2.1").is_none());
        drop(held);
        assert!(gate.admit("192.0.2.1").is_some());
    }

    #[test]
    fn the_ipv6_any_address_takes_ipv4_too() {
        let socket = bind_udp("[::]:0".parse().unwrap()).unwrap();
        let port = socket.local_addr().unwrap().port();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.send_to(b"hi", ("127.0.0.1", port)).unwrap();
        let mut buf = [0; 8];
        let (n, _) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hi");
    }

    #[test]
    fn certificate_files_load_and_must_match() {
        let dir = tempfile::tempdir().unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let write = |name: &str| {
            let made =
                rcgen::generate_simple_self_signed(vec!["heimdall.example.org".into()]).unwrap();
            let cert = dir.path().join(format!("{name}-fullchain.pem"));
            let key = dir.path().join(format!("{name}-privkey.pem"));
            std::fs::write(&cert, made.cert.pem()).unwrap();
            std::fs::write(&key, made.signing_key.serialize_pem()).unwrap();
            (cert, key)
        };
        let (cert, key) = write("a");
        let (_, other_key) = write("b");
        assert!(load_files(&cert, &key, &provider).is_ok());
        assert!(load_files(&cert, &other_key, &provider).is_err());
        assert!(load_files(&dir.path().join("missing.pem"), &key, &provider).is_err());
    }
}
