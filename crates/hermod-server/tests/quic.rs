//! Connects over QUIC, as the apps do first: the certificate pinned from
//! the discovery document, messages on a stream, audio as datagrams.

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use hermod_proto::{
    AudioDown, AudioUp, ClientMessage, FRAME_TEXT, MAX_FRAME, PROTOCOL_VERSION, QUIC_ALPN,
    ServerMessage,
};
use hermod_server::db::Db;
use hermod_server::{Config, QuicConfig, serve_with};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::Digest;
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};

const PASSWORD: &str = "test password";
const WAIT: Duration = Duration::from_secs(3);

/// Accepts exactly the certificate with this SHA-256, as the apps do.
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
        if sha2::Sha256::digest(end_entity).as_slice() == self.sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("not the pinned certificate".into()))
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

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .length_field_type::<u32>()
        .max_frame_length(MAX_FRAME + 1)
        .new_codec()
}

fn text_frame(msg: &ClientMessage) -> Bytes {
    let json = msg.to_json();
    let mut f = BytesMut::new();
    f.put_u8(FRAME_TEXT);
    f.put_slice(json.as_bytes());
    f.freeze()
}

/// Starts a server with QUIC on a free port; returns its discovery document.
async fn start() -> serde_json::Value {
    let db = Db::open_in_memory().await.unwrap();
    db.create_user("Kim", PASSWORD).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = Config {
        domain: "example.org".into(),
        quic: Some(QuicConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            host: None,
            cert: None,
            key: None,
        }),
        ..Config::default()
    };
    tokio::spawn(serve_with(listener, config, db, None));
    // The listener is bound before serve starts QUIC: wait for it.
    for _ in 0..50 {
        if let Ok(res) = reqwest::get(format!("{base}/.well-known/hermod")).await {
            let doc: serde_json::Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
            if !doc["quic"].is_null() {
                return doc;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("QUIC never started");
}

#[tokio::test]
async fn talking_to_echo_over_quic() {
    let doc = start().await;
    let port = doc["quic"]["port"].as_u64().unwrap() as u16;
    let pin = unhex(doc["quic"]["cert_sha256"].as_str().unwrap());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin {
            sha256: pin.clone(),
            provider: provider.clone(),
        }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let addr = format!("127.0.0.1:{port}").parse().unwrap();
    let conn = endpoint
        .connect(addr, "hermod")
        .unwrap()
        .await
        .expect("QUIC handshake with the pinned certificate");
    let (send, recv) = conn.open_bi().await.unwrap();
    let mut out = FramedWrite::new(send, codec());
    let mut inc = FramedRead::new(recv, codec());

    // An OPAQUE password login, as the apps make it.
    let (login, request) = hermod_opaque::login_start(PASSWORD).unwrap();
    out.send(text_frame(&ClientMessage::LoginStart {
        username: "Kim".into(),
        request,
        protocol: PROTOCOL_VERSION,
        device: None,
        key_device: None,
    }))
    .await
    .unwrap();

    let mut next = async || -> ServerMessage {
        loop {
            let f = tokio::time::timeout(WAIT, inc.next())
                .await
                .expect("a message in time")
                .unwrap()
                .unwrap();
            assert_eq!(f[0], FRAME_TEXT);
            let msg = ServerMessage::from_json(std::str::from_utf8(&f[1..]).unwrap()).unwrap();
            if !matches!(
                msg,
                ServerMessage::Notice { .. }
                    | ServerMessage::Devices { .. }
                    | ServerMessage::AccountConnections { .. }
                    | ServerMessage::Room { .. }
            ) {
                return msg;
            }
        }
    };
    let ServerMessage::LoginChallenge { response } = next().await else {
        panic!("no login challenge")
    };
    let finalization = login.finish(PASSWORD, &response).unwrap();
    out.send(text_frame(&ClientMessage::LoginFinish { finalization }))
        .await
        .unwrap();
    assert!(matches!(next().await, ServerMessage::Welcome { .. }));

    out.send(text_frame(&ClientMessage::EchoStart))
        .await
        .unwrap();
    let ServerMessage::EchoGranted { .. } = next().await else {
        panic!("no floor")
    };
    for seq in 0..3 {
        let frame = AudioUp {
            seq,
            payload: vec![7; 20],
        };
        conn.send_datagram(frame.encode().into()).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    out.send(text_frame(&ClientMessage::EchoEnd)).await.unwrap();
    let ServerMessage::EchoStarted { stream } = next().await else {
        panic!("no playback")
    };
    // The frames come back as datagrams.
    for seq in 0..3 {
        let d = tokio::time::timeout(WAIT, conn.read_datagram())
            .await
            .expect("audio in time")
            .unwrap();
        assert_eq!(
            AudioDown::decode(&d).unwrap(),
            AudioDown {
                stream,
                seq,
                payload: vec![7; 20]
            }
        );
    }

    // Another certificate is refused.
    let mut wrong = pin;
    wrong[0] ^= 1;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin {
            sha256: wrong,
            provider,
        }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let refused = endpoint
        .connect_with(quinn::ClientConfig::new(Arc::new(crypto)), addr, "hermod")
        .unwrap()
        .await;
    assert!(refused.is_err());
}
