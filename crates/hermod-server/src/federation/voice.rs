//! The voice link: a QUIC connection (quinn) between two servers that
//! carries audio as datagrams, beside the live link that carries
//! requests and events. A lost packet costs the frames in it and never
//! holds up the ones behind it, which a WebSocket on TCP cannot promise.
//!
//! The follower opens it, to the port the hub's discovery document
//! names. Who it is comes from a ticket: the follower asks for one with a
//! signed request ([`ticket`]), and spends it as the first frame on the
//! connection's one stream. The hub's certificate is checked against the
//! SHA-256 in its discovery document, or as any HTTPS site's when the
//! document gives none.
//!
//! Audio is sealed end to end inside this, as everywhere.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hermod_proto::federation::{
    QuicTicket, Refusal, S2S_ALPN, TICKET_LEN, TICKET_PATH, TICKET_SECONDS, VOICE_OK, refusal,
    split_link_audio_up,
};
use http::StatusCode;
use parking_lot::{Mutex, RwLock};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::sync::{mpsc, watch};
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};

use super::Federation;
use super::routes::Signed;
use crate::AppState;

/// How long a device's request to talk waits for a voice link that is
/// being opened, before it is refused.
pub(crate) const VOICE_WAIT: Duration = Duration::from_secs(2);

/// How long opening a voice link may take, from the ticket to the hub's
/// answer.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// How long before a follower tries again to open a voice link that
/// failed, at first and at most.
const FIRST_REDIAL: Duration = Duration::from_secs(1);
const MAX_REDIAL: Duration = Duration::from_secs(60);

/// Tickets one server may hold unspent.
const TICKETS_EACH: usize = 4;

/// Frames too large for a datagram that may wait for the stream.
const BIG_QUEUE: usize = 32;

/// As for a device's connection ([`crate::quic`]).
const IDLE: Duration = Duration::from_secs(90);
const KEEP_ALIVE: Duration = Duration::from_secs(25);

/// QUIC application error codes a voice link is closed with.
const CLOSE_BYE: u32 = 0;
const CLOSE_REFUSED: u32 = 1;

/// Whether a voice link is there to carry audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VoiceState {
    /// It is being opened.
    Opening,
    Up,
    /// It is not open, and the last try to open it failed, or none was
    /// made.
    Down,
}

/// Where audio for one other server goes: its voice link, while there
/// is one. Cloned freely; every clone is the same link.
#[derive(Clone)]
pub struct Voice(Arc<Inner>);

struct Inner {
    up: RwLock<Option<Up>>,
    state: watch::Sender<VoiceState>,
}

struct Up {
    conn: quinn::Connection,
    /// Frames too large for a datagram, for the stream.
    big: mpsc::Sender<Bytes>,
}

impl Default for Voice {
    fn default() -> Self {
        Voice(Arc::new(Inner {
            up: RwLock::new(None),
            state: watch::Sender::new(VoiceState::Down),
        }))
    }
}

impl Voice {
    /// Sends one audio frame, if the link is up: as a datagram, or on
    /// the stream when it is too large for one. Never waits: a frame
    /// that cannot go now is dropped, as late audio is worth nothing.
    /// Whether it went.
    pub fn send(&self, frame: Bytes) -> bool {
        let up = self.0.up.read();
        let Some(up) = up.as_ref() else {
            return false;
        };
        match up.conn.send_datagram(frame.clone()) {
            Ok(()) => true,
            Err(quinn::SendDatagramError::TooLarge) => up.big.try_send(frame).is_ok(),
            Err(_) => false,
        }
    }

    /// Whether the link is up.
    #[cfg(test)]
    pub(crate) fn is_up(&self) -> bool {
        *self.0.state.borrow() == VoiceState::Up
    }

    /// Waits for a link that is being opened, for `most` at the longest.
    /// Whether it is up.
    pub(crate) async fn wait_up(&self, most: Duration) -> bool {
        let mut state = self.0.state.subscribe();
        let opened = state.wait_for(|s| *s != VoiceState::Opening);
        match tokio::time::timeout(most, opened).await {
            Ok(Ok(state)) => *state == VoiceState::Up,
            _ => false,
        }
    }

    /// The link is being opened, for the first time since it was last
    /// up: what needs it waits. A try after one that failed is not
    /// waited for.
    pub(super) fn opening(&self) {
        self.0.state.send_if_modified(|state| {
            let changed = *state == VoiceState::Down;
            if changed {
                *state = VoiceState::Opening;
            }
            changed
        });
    }

    /// `conn` is the link now. An older one is closed.
    fn set(&self, conn: quinn::Connection, big: mpsc::Sender<Bytes>) {
        let old = self.0.up.write().replace(Up { conn, big });
        if let Some(old) = old {
            old.conn.close(CLOSE_BYE.into(), b"replaced");
        }
        self.0.state.send_replace(VoiceState::Up);
    }

    /// `conn` closed: the link is down, unless a newer one took its
    /// place.
    fn clear(&self, conn: &quinn::Connection) {
        let mut up = self.0.up.write();
        if up
            .as_ref()
            .is_some_and(|up| up.conn.stable_id() == conn.stable_id())
        {
            *up = None;
            self.0.state.send_replace(VoiceState::Down);
        }
    }

    /// The link could not be opened.
    fn failed(&self) {
        if self.0.up.read().is_none() {
            self.0.state.send_replace(VoiceState::Down);
        }
    }

    /// Closes the link, if there is one.
    pub(crate) fn close(&self, why: &[u8]) {
        if let Some(up) = self.0.up.write().take() {
            up.conn.close(CLOSE_BYE.into(), why);
        }
        self.0.state.send_replace(VoiceState::Down);
    }
}

/// A ticket the hub gave out.
pub(crate) struct Ticket {
    origin: String,
    /// Whether the server it was given to is new to this one.
    new: bool,
    until: Instant,
}

/// The tickets given out and not yet spent.
#[derive(Default)]
pub(crate) struct Tickets(Mutex<HashMap<[u8; TICKET_LEN], Ticket>>);

impl Tickets {
    /// A new ticket for `origin`. None when it holds too many.
    fn give(&self, origin: &str, new: bool) -> Option<[u8; TICKET_LEN]> {
        let mut tickets = self.0.lock();
        let now = Instant::now();
        tickets.retain(|_, t| t.until > now);
        if tickets.values().filter(|t| t.origin == origin).count() >= TICKETS_EACH {
            return None;
        }
        let ticket: [u8; TICKET_LEN] = rand::random();
        tickets.insert(
            ticket,
            Ticket {
                origin: origin.to_string(),
                new,
                until: now + Duration::from_secs(TICKET_SECONDS),
            },
        );
        Some(ticket)
    }

    /// Spends a ticket: whom it was given to, if it is good.
    fn spend(&self, ticket: &[u8]) -> Option<Ticket> {
        let ticket: [u8; TICKET_LEN] = ticket.try_into().ok()?;
        let found = self.0.lock().remove(&ticket)?;
        (found.until > Instant::now()).then_some(found)
    }

    pub(crate) fn tidy(&self) {
        let now = Instant::now();
        self.0.lock().retain(|_, t| t.until > now);
    }
}

fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .length_field_type::<u32>()
        .max_frame_length(hermod_proto::MAX_FRAME)
        .new_codec()
}

/// `POST /s2s/1/quic-ticket`: a ticket that opens one voice link here
/// for the server that asks.
pub(crate) async fn ticket(State(state): State<AppState>, signed: Signed) -> Response {
    let Some(federation) = state.federation.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if state.quic.get().is_none() {
        let refusal = Refusal {
            reason: refusal::NO_QUIC.into(),
        };
        return (StatusCode::NOT_FOUND, axum::Json(refusal)).into_response();
    }
    if let Some(seconds) = federation.barred(&signed.origin) {
        return over_limit(Some(seconds));
    }
    match federation.host.tickets.give(&signed.origin, signed.new) {
        Some(ticket) => axum::Json(QuicTicket {
            ticket: ticket.to_vec(),
        })
        .into_response(),
        None => over_limit(Some(TICKET_SECONDS)),
    }
}

fn over_limit(retry_after: Option<u64>) -> Response {
    super::Refused {
        status: StatusCode::TOO_MANY_REQUESTS,
        reason: super::OVER_LIMIT,
        retry_after,
    }
    .into_response()
}

/// Serves a QUIC connection that another server opened as a voice link,
/// until it closes. `slot` is the connection's place among those that
/// have not shown who they are, given up once its ticket is taken.
pub(crate) async fn accept(
    state: AppState,
    conn: quinn::Connection,
    deadline: tokio::time::Instant,
    slot: crate::quic::PreLoginSlot,
) {
    let Some(federation) = state.federation.clone() else {
        conn.close(CLOSE_REFUSED.into(), b"no federation");
        return;
    };
    let _serving = state.stop.connections.token();
    let opened = async {
        let (send, recv) = conn.accept_bi().await.ok()?;
        let mut frames = FramedRead::new(recv, codec());
        let first = frames.next().await?.ok()?;
        let ticket = federation.host.tickets.spend(&first)?;
        Some((send, frames, ticket))
    };
    let Ok(Some((send, mut frames, ticket))) = tokio::time::timeout_at(deadline, opened).await
    else {
        conn.close(CLOSE_REFUSED.into(), refusal::BAD_TICKET.as_bytes());
        return;
    };
    let Ticket { origin, new, .. } = ticket;
    if !federation.allows(&origin) || federation.barred(&origin).is_some() {
        conn.close(CLOSE_REFUSED.into(), refusal::NOT_FEDERATING.as_bytes());
        return;
    }
    let mut out = FramedWrite::new(send, codec());
    if out.send(Bytes::from_static(&[VOICE_OK])).await.is_err() {
        return;
    }
    drop(slot);
    let (big_tx, mut big_rx) = mpsc::channel::<Bytes>(BIG_QUEUE);
    let voice = federation.host.voice(&origin);
    voice.set(conn.clone(), big_tx);
    tracing::info!(peer = %origin, "another server opened its voice link");
    let stopping = state.stop.stopping.clone();
    // Whether the link's byte limit let the audio through.
    let heard = |audio: &[u8]| {
        let bytes = u32::try_from(audio.len()).unwrap_or(u32::MAX);
        if federation
            .limits
            .link_bytes
            .check(&origin, bytes, new)
            .is_err()
        {
            federation.count(&origin, |t| t.refused += 1);
            return false;
        }
        // A talking device's audio: dropped unless its connection holds
        // the floor, and held to the frame rate a device of this
        // server's own has. Finish handling it before counting it.
        if let Some((conn, frame)) = split_link_audio_up(audio) {
            federation
                .host
                .hear_frame(&origin, conn, |room_conn, user_id| {
                    if state.throttle.frame(user_id) {
                        state
                            .rooms
                            .lock()
                            .audio(room_conn, frame, std::time::Instant::now());
                    }
                });
        }
        true
    };
    // Audio dropped for being over the limit, since when. It counts
    // against the server as requests past the limit do on its live
    // link: a server that keeps at it loses both links for a while.
    let strikes = super::Strikes::new(super::host::LINK_STRIKES, super::host::LINK_STRIKE_WINDOW);
    let why = loop {
        let within = tokio::select! {
            datagram = conn.read_datagram() => match datagram {
                Ok(audio) => heard(&audio),
                Err(_) => break "it closed",
            },
            frame = frames.next() => match frame {
                Some(Ok(audio)) => heard(&audio),
                _ => break "it closed",
            },
            Some(big) = big_rx.recv() => {
                let sent = tokio::time::timeout(super::host::LINK_WRITE, out.send(big)).await;
                if !sent.is_ok_and(|sent| sent.is_ok()) {
                    break "it stopped reading";
                }
                true
            }
            _ = stopping.cancelled() => break "this server is stopping",
        };
        if !within && strikes.strike() {
            let seconds = federation.bar(&origin);
            tracing::warn!(
                peer = %origin,
                seconds,
                "closed the voice link of a server that kept sending audio past its limits; it may open a link again after that long"
            );
            break "your server kept sending past its limits";
        }
        if !federation.allows(&origin) {
            break "this server no longer talks to it";
        }
    };
    tracing::info!(peer = %origin, why, "another server's voice link closed");
    voice.clear(&conn);
    conn.close(CLOSE_BYE.into(), why.as_bytes());
}

/// Keeps this server's voice link to `hub` for as long as it runs:
/// opens it, passes on what is heard over it, and opens it again when
/// it breaks. The live link's task runs it, and stops it when the live
/// link closes.
pub(crate) async fn run(state: AppState, federation: Arc<Federation>, hub: Arc<str>, voice: Voice) {
    let mut waits = super::pauses(FIRST_REDIAL, MAX_REDIAL);
    loop {
        match tokio::time::timeout(DIAL_TIMEOUT, dial(&federation, &hub)).await {
            Ok(Ok(dialed)) => {
                waits = super::pauses(FIRST_REDIAL, MAX_REDIAL);
                tracing::info!(peer = %hub, "opened a voice link to another server");
                let why = serve(&state, &federation, &hub, &voice, dialed).await;
                tracing::info!(peer = %hub, why, "the voice link to another server closed");
            }
            Ok(Err(e)) => {
                voice.failed();
                tracing::info!(peer = %hub, "could not open a voice link to another server: {e:#}");
            }
            Err(_) => {
                voice.failed();
                tracing::info!(peer = %hub, "opening a voice link to another server took too long");
            }
        }
        tokio::time::sleep(waits.next().unwrap_or(MAX_REDIAL)).await;
    }
}

/// An open voice link to a hub.
pub(super) struct Dialed {
    /// Kept for as long as the connection: dropping it would close it.
    pub(super) endpoint: quinn::Endpoint,
    pub(super) conn: quinn::Connection,
    pub(super) out: FramedWrite<quinn::SendStream, LengthDelimitedCodec>,
    pub(super) frames: FramedRead<quinn::RecvStream, LengthDelimitedCodec>,
}

/// Serves an open voice link to `hub` until it closes. Why it closed.
async fn serve(
    state: &AppState,
    federation: &Arc<Federation>,
    hub: &Arc<str>,
    voice: &Voice,
    dialed: Dialed,
) -> &'static str {
    let Dialed {
        endpoint,
        conn,
        mut out,
        mut frames,
    } = dialed;
    let (big_tx, mut big_rx) = mpsc::channel::<Bytes>(BIG_QUEUE);
    voice.set(conn.clone(), big_tx);
    // Closed however this ends, also when the task is stopped.
    let _closing = Closing {
        voice: voice.clone(),
        conn: conn.clone(),
        endpoint,
    };
    loop {
        tokio::select! {
            datagram = conn.read_datagram() => match datagram {
                Ok(audio) => federation.heard(state, hub, &audio),
                Err(_) => break "it closed",
            },
            frame = frames.next() => match frame {
                Some(Ok(audio)) => federation.heard(state, hub, &audio),
                _ => break "it closed",
            },
            Some(big) = big_rx.recv() => {
                let sent = tokio::time::timeout(super::host::LINK_WRITE, out.send(big)).await;
                if !sent.is_ok_and(|sent| sent.is_ok()) {
                    break "it stopped reading";
                }
            }
        }
    }
}

/// Closes a follower's voice link when its task ends.
struct Closing {
    voice: Voice,
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
}

impl Drop for Closing {
    fn drop(&mut self) {
        self.voice.clear(&self.conn);
        self.conn.close(CLOSE_BYE.into(), b"bye");
        // The endpoint sends the close before it goes.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let endpoint = self.endpoint.clone();
            runtime.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
            });
        }
    }
}

/// Opens a voice link to `hub`: the connection, a ticket, and the
/// ticket spent on the connection's stream.
pub(super) async fn dial(federation: &Federation, hub: &str) -> anyhow::Result<Dialed> {
    let mut dialed = connect(federation, hub).await?;
    let ticket: QuicTicket = federation
        .post(hub, TICKET_PATH, &serde_json::json!({}))
        .await?;
    anyhow::ensure!(
        ticket.ticket.len() == TICKET_LEN,
        "its ticket is not a ticket"
    );
    dialed.out.send(Bytes::from(ticket.ticket)).await?;
    let answer = dialed
        .frames
        .next()
        .await
        .context("it did not take the ticket")??;
    anyhow::ensure!(answer.as_ref() == [VOICE_OK], "it did not take the ticket");
    Ok(dialed)
}

/// Connects to where `hub` takes voice links and opens the
/// connection's stream. The hub takes nothing on it before a ticket.
pub(super) async fn connect(federation: &Federation, hub: &str) -> anyhow::Result<Dialed> {
    let peer = federation
        .peers
        .get(hub)
        .await
        .map_err(|why| anyhow::anyhow!("{why}"))?;
    let quic = peer.info.quic.clone().context("it takes no QUIC")?;
    let host = match &quic.host {
        Some(host) => host.clone(),
        None => url::Url::parse(&peer.info.endpoint)
            .ok()
            .and_then(|url| {
                url.host_str()
                    .map(|h| h.trim_matches(['[', ']']).to_string())
            })
            .context("its endpoint names no host")?,
    };
    // Only public addresses, as for every request to another server,
    // unless it is a test peer.
    let local = federation.peers.is_test(hub);
    let addr: SocketAddr = tokio::net::lookup_host((host.as_str(), quic.port))
        .await?
        .find(|a| local || crate::push::is_public(a.ip()))
        .with_context(|| format!("{host} has no public address"))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut tls = match &quic.cert_sha256 {
        Some(sha256) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pin {
                sha256: hex::decode(sha256)
                    .ok()
                    .filter(|b| b.len() == 32)
                    .context("its certificate fingerprint is not valid")?,
                provider,
            }))
            .with_no_client_auth(),
        None => {
            use rustls_platform_verifier::BuilderVerifierExt;
            builder.with_platform_verifier()?.with_no_client_auth()
        }
    };
    tls.alpn_protocols = vec![S2S_ALPN.to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(IDLE.try_into()?))
        // This side opens the one stream; the hub may open none.
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(256 * 1024);
    config.transport_config(Arc::new(transport));

    let local: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let mut endpoint = quinn::Endpoint::client(local)?;
    endpoint.set_default_client_config(config);
    let conn = endpoint.connect(addr, &host)?.await?;
    let (send, recv) = conn.open_bi().await?;
    Ok(Dialed {
        endpoint,
        conn,
        out: FramedWrite::new(send, codec()),
        frames: FramedRead::new(recv, codec()),
    })
}

/// Accepts exactly the certificate with this SHA-256: a server's own,
/// vouched for by its discovery document.
#[derive(Debug)]
struct Pin {
    sha256: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        use sha2::Digest;
        if sha2::Sha256::digest(end_entity).as_slice() == self.sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the server's certificate is not the one its discovery document gives".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // The server must still prove it holds the certificate's key.
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_spent_once_and_only_while_it_is_fresh() {
        let tickets = Tickets::default();
        let ticket = tickets.give("example.net", false).unwrap();
        let spent = tickets.spend(&ticket).unwrap();
        assert_eq!(spent.origin, "example.net");
        // Once.
        assert!(tickets.spend(&ticket).is_none());
        // Not one this server gave, and not one of the wrong size.
        assert!(tickets.spend(&[7; TICKET_LEN]).is_none());
        assert!(tickets.spend(&ticket[..8]).is_none());
        // An old one is no good.
        let old = tickets.give("example.net", false).unwrap();
        tickets.0.lock().get_mut(&old).unwrap().until = Instant::now();
        assert!(tickets.spend(&old).is_none());
    }

    #[test]
    fn a_server_holds_only_so_many_tickets() {
        let tickets = Tickets::default();
        for _ in 0..TICKETS_EACH {
            assert!(tickets.give("example.net", false).is_some());
        }
        assert!(tickets.give("example.net", false).is_none());
        // Another server's are its own.
        let other = tickets.give("example.org", true).unwrap();
        assert!(tickets.spend(&other).unwrap().new);
        // Spent or old ones make room.
        for ticket in tickets.0.lock().values_mut() {
            ticket.until = Instant::now();
        }
        tickets.tidy();
        assert!(tickets.give("example.net", false).is_some());
    }

    #[tokio::test]
    async fn a_talk_request_waits_only_for_a_link_being_opened() {
        let voice = Voice::default();
        // Nothing is being opened: no wait.
        let started = Instant::now();
        assert!(!voice.wait_up(Duration::from_secs(5)).await);
        assert!(started.elapsed() < Duration::from_secs(1));
        // Being opened, and then it fails.
        voice.opening();
        let waiting = {
            let voice = voice.clone();
            tokio::spawn(async move { voice.wait_up(Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        voice.failed();
        assert!(!waiting.await.unwrap());
        // Being opened for longer than the wait.
        voice.opening();
        assert!(!voice.wait_up(Duration::from_millis(50)).await);
        assert!(!voice.is_up());
    }
}
