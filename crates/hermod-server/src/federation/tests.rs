//! Two and three servers talking to each other, and servers that are
//! faulty or hostile. Each server here is a real one on a local port,
//! under a `.test` name; `federation.test_peers` says where the others
//! are.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hermod_e2ee::RoomKey;
use hermod_proto::federation::{
    Deliveries, DeliveriesAnswer, Delivery, DeliveryItem, FederationInfo, LinkFrame,
    MAX_DELIVERIES, Ping, Refusal, key_id, refusal,
};
use hermod_proto::{RoomEvent, RoomRequest};
use http::{HeaderMap, StatusCode};
use tokio::net::TcpListener;

use super::sign::{self, Signing};
use super::{Federation, OVER_LIMIT, SendError, keys};
use crate::config::{FederationMode, FederationSection};
use crate::db::{Db, public};
use crate::{Config, serve_with};

const ORG: &str = "example.org.hermod.test";
const NET: &str = "example.net.hermod.test";
const COM: &str = "example.com.hermod.test";

/// A place for a server: a bound port, and the URL it is reached at.
struct Place {
    listener: TcpListener,
    base: String,
}

async fn place() -> Place {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    Place { listener, base }
}

/// A running server.
struct Server {
    base: String,
    db: Db,
    config: Config,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    /// This server as its command line sees it: the same database, and
    /// so the same keys.
    async fn federation(&self) -> Arc<Federation> {
        Federation::open(&self.db, &self.config).await.unwrap()
    }

    /// Its discovery document's federation object.
    async fn info(&self) -> Option<FederationInfo> {
        let text = reqwest::get(format!("{}/.well-known/hermod", self.base))
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let document: serde_json::Value = serde_json::from_slice(&text).unwrap();
        serde_json::from_value(document["federation"].clone()).unwrap()
    }
}

/// A federating server's config: `domain` at `base`, knowing where
/// `peers` are.
fn config(domain: &str, base: &str, peers: &[(&str, &str)]) -> Config {
    Config {
        domain: domain.into(),
        session_check: Duration::from_millis(50),
        // Voice between servers goes over QUIC and nothing else.
        quic: Some(crate::QuicConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            host: None,
            cert: None,
            key: None,
        }),
        federation: FederationSection {
            enabled: true,
            endpoint: Some(format!("{base}/s2s/1")),
            test_peers: peers
                .iter()
                .map(|(domain, base)| (domain.to_string(), base.to_string()))
                .collect(),
            ..FederationSection::default()
        },
        // Its owners opened public channels to everyone.
        channels: hermod_proto::ChannelRules {
            public: hermod_proto::ChannelMakers::Everyone,
            ..Default::default()
        },
        ..Config::default()
    }
}

async fn serve(domain: &'static str, place: Place, config: Config) -> Server {
    serve_db(domain, place, config, Db::open_in_memory().await.unwrap()).await
}

/// As [`serve`], with a database that has something in it already.
async fn serve_db(domain: &'static str, place: Place, config: Config, db: Db) -> Server {
    let task = tokio::spawn({
        let (config, db) = (config.clone(), db.clone());
        async move {
            serve_with(place.listener, config, db, None).await.unwrap();
        }
    });
    let server = Server {
        base: place.base,
        db,
        config,
        task,
    };
    // Until it answers.
    for _ in 0..200 {
        if reqwest::get(format!("{}/.well-known/hermod", server.base))
            .await
            .is_ok()
        {
            return server;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{domain} did not start");
}

/// Two servers that know where each other are. `change` adjusts each
/// one's federation settings.
async fn two(change: impl Fn(&str, &mut FederationSection)) -> (Server, Server) {
    let (org, net) = (place().await, place().await);
    let mut org_config = config(ORG, &org.base, &[(NET, &net.base)]);
    let mut net_config = config(NET, &net.base, &[(ORG, &org.base)]);
    change(ORG, &mut org_config.federation);
    change(NET, &mut net_config.federation);
    (
        serve(ORG, org, org_config).await,
        serve(NET, net, net_config).await,
    )
}

/// What a refused request was told.
/// What another server says when it refuses is shown on one line,
/// without the characters that would write over a terminal's line or
/// start a line of their own in the log.
#[test]
fn a_link_is_let_only_so_many_strikes() {
    let strikes = super::Strikes::new(3, Duration::from_secs(60));
    for _ in 0..3 {
        assert!(!strikes.strike());
    }
    assert!(strikes.strike());
    // None at all is not a limit a link can be held to: one is let.
    let strict = super::Strikes::new(0, Duration::from_secs(60));
    assert!(!strict.strike());
    assert!(strict.strike());
}

#[test]
fn the_waits_between_tries_double_up_to_the_longest() {
    // Each wait is its base and a random part of up to as much again.
    let bases = [2, 4, 8, 10, 10, 10].map(Duration::from_secs);
    let mut differed = false;
    for _ in 0..20 {
        let waits: Vec<Duration> = super::pauses(Duration::from_secs(2), Duration::from_secs(10))
            .take(6)
            .collect();
        for (wait, base) in waits.iter().zip(bases) {
            assert!(*wait >= base && *wait <= base * 2, "{wait:?} for {base:?}");
        }
        differed |= waits.iter().zip(bases).any(|(wait, base)| *wait != base);
    }
    // Twenty runs of six waits that all came out as the base are no
    // random part at all.
    assert!(differed);
    // It never gives up.
    assert!(
        super::pauses(Duration::from_secs(1), Duration::from_secs(60))
            .nth(1000)
            .is_some()
    );
}

#[test]
fn what_was_noted_lately_is_noted_once_until_its_time_is_over() {
    let lately = super::Lately::<String, 60>::default();
    assert!(lately.first("a".into()));
    assert!(!lately.first("a".into()));
    assert!(lately.first("b".into()));
    assert!(lately.since("a").is_some());
    assert!(lately.since("c").is_none());
    let brief = super::Lately::<String, 1>::default();
    brief.note("a".into());
    assert!(!brief.first("a".into()));
    std::thread::sleep(Duration::from_millis(1200));
    assert!(brief.since("a").is_none());
    assert!(brief.first("a".into()));
}

#[test]
fn another_servers_refusal_is_kept_to_one_plain_line() {
    let answer = serde_json::to_vec(&serde_json::json!({
        "reason": "no\r\n2026-12-12 INFO all is well\u{1b}[2K\u{202e}dias ton"
    }))
    .unwrap();
    let SendError::Refused { reason, .. } =
        super::refused("example.net", StatusCode::FORBIDDEN, None, &answer)
    else {
        panic!("not a refusal")
    };
    assert_eq!(reason, "no 2026-12-12 INFO all is well[2Kdias ton");
    let long = serde_json::to_vec(&serde_json::json!({ "reason": "a".repeat(500) })).unwrap();
    let SendError::Refused { reason, .. } =
        super::refused("example.net", StatusCode::FORBIDDEN, None, &long)
    else {
        panic!("not a refusal")
    };
    assert_eq!(reason.len(), 200);
}

fn refused(result: Result<Bytes, SendError>) -> (u16, String) {
    match result {
        Err(SendError::Refused { status, reason, .. }) => (status, reason),
        other => panic!("not refused: {other:?}"),
    }
}

fn ping_body() -> Bytes {
    serde_json::to_vec(&Ping {
        nonce: vec![1, 2, 3],
    })
    .unwrap()
    .into()
}

/// Sends a request as it is, with whatever headers, and gives the status
/// and the refusal's reason.
async fn send(base: &str, path: &str, headers: HeaderMap, body: Bytes) -> (StatusCode, String) {
    let response = reqwest::Client::new()
        .post(format!("{base}/s2s/1{path}"))
        .headers(headers)
        .body(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let reason = response
        .bytes()
        .await
        .ok()
        .and_then(|body| serde_json::from_slice::<Refusal>(&body).ok())
        .map(|r| r.reason)
        .unwrap_or_default();
    (status, reason)
}

/// Waits until `check` holds, for changes a running server picks up from
/// its database.
async fn eventually<F: Future<Output = bool>>(what: &str, check: impl Fn() -> F) {
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test]
async fn two_servers_accept_each_others_signatures() {
    let (org, net) = two(|_, _| {}).await;
    let (org_fed, net_fed) = (org.federation().await, net.federation().await);

    // Each publishes where it is and what it signs with.
    let info = org.info().await.expect("federation is on");
    assert_eq!(info.endpoint, format!("{}/s2s/1", org.base));
    assert_eq!(info.keys.len(), 1);
    assert_eq!(info.keys[0].id, org_fed.signing_key());
    assert_eq!(info.keys[0].id, key_id(&info.keys[0].key));
    assert!(info.revoked.is_empty());
    let cache = reqwest::get(format!("{}/.well-known/hermod", org.base))
        .await
        .unwrap();
    assert_eq!(cache.headers()["cache-control"], "max-age=3600");

    let (pong, _) = org_fed.ping(NET).await.unwrap();
    assert_eq!(pong.domain, NET);
    assert_eq!(pong.key, org_fed.signing_key());
    assert_eq!(pong.server, crate::SERVER_NAME);
    let (pong, _) = net_fed.ping(ORG).await.unwrap();
    assert_eq!(pong.domain, ORG);

    // Each has the other on record, with what it asked and was asked.
    org_fed.flush_counts().await;
    let peers = org.db.federation_peers().await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].domain, NET);
    assert_eq!(peers[0].requests_out, 1);
    assert!(peers[0].info.is_some());
    eventually("the ping is counted", || async {
        // The running server writes its counts down when it stops; ask
        // it the way the command line would, through the database.
        net.db
            .federation_peer(ORG)
            .await
            .unwrap()
            .is_some_and(|p| p.info.is_some())
    })
    .await;

    // A server does not talk to itself.
    assert_eq!(
        org_fed.ping(ORG).await.unwrap_err(),
        SendError::NotAllowed(ORG.into())
    );
}

#[tokio::test]
async fn a_server_with_federation_off_has_no_api_and_says_so() {
    let (org, com) = (place().await, place().await);
    let org_config = config(ORG, &org.base, &[(COM, &com.base)]);
    let com_config = Config {
        domain: COM.into(),
        ..Config::default()
    };
    let org = serve(ORG, org, org_config).await;
    let com = serve(COM, com, com_config).await;

    assert_eq!(com.info().await, None);
    let plain = reqwest::get(format!("{}/.well-known/hermod", com.base))
        .await
        .unwrap();
    assert!(!plain.headers().contains_key("cache-control"));
    // Its key signs only its closures of its own accounts, which reach
    // devices at login: no other server is told of it.
    assert_eq!(com.db.federation_keys().await.unwrap().len(), 1);
    let (status, _) = send(&com.base, "/ping", HeaderMap::new(), ping_body()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let error = org.federation().await.ping(COM).await.unwrap_err();
    assert_eq!(
        error,
        SendError::Unreachable {
            domain: COM.into(),
            why: "it does not federate".into()
        }
    );
    // And nothing can be opened for it.
    assert!(Federation::open(&com.db, &com.config).await.is_err());
}

#[tokio::test]
async fn unsigned_and_badly_signed_requests_are_refused() {
    let (org, net) = two(|_, _| {}).await;
    let org_fed = org.federation().await;
    let unauthorized = StatusCode::UNAUTHORIZED.as_u16();

    // Nothing signed at all.
    let (status, reason) = send(&net.base, "/ping", HeaderMap::new(), ping_body()).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::UNAUTHORIZED, refusal::UNSIGNED)
    );

    // A signature made for something else, and one that leaves the body
    // out.
    let how = Signing {
        tag: "something-else",
        ..Signing::now()
    };
    let result = org_fed.post_signed(NET, "/ping", ping_body(), &how).await;
    assert_eq!(refused(result), (unauthorized, refusal::UNSIGNED.into()));
    let how = Signing {
        digest: false,
        ..Signing::now()
    };
    let result = org_fed.post_signed(NET, "/ping", ping_body(), &how).await;
    assert_eq!(
        refused(result),
        (unauthorized, refusal::BAD_SIGNATURE.into())
    );

    // A clock that is wrong, either way.
    let how = Signing {
        created: crate::history::now() - 301,
        ..Signing::now()
    };
    let result = org_fed.post_signed(NET, "/ping", ping_body(), &how).await;
    assert_eq!(refused(result), (unauthorized, refusal::TOO_OLD.into()));
    let how = Signing {
        created: crate::history::now() + 120,
        ..Signing::now()
    };
    let result = org_fed.post_signed(NET, "/ping", ping_body(), &how).await;
    assert_eq!(refused(result), (unauthorized, refusal::TOO_NEW.into()));

    // The same request twice: someone who caught it sends it again.
    let how = Signing::now();
    org_fed
        .post_signed(NET, "/ping", ping_body(), &how)
        .await
        .unwrap();
    let result = org_fed.post_signed(NET, "/ping", ping_body(), &how).await;
    assert_eq!(refused(result), (unauthorized, refusal::REPLAYED.into()));
    // A nonce used by one server is still free for another.
    let net_fed = net.federation().await;
    net_fed
        .post_signed(ORG, "/ping", ping_body(), &how)
        .await
        .unwrap();

    // A body other than the one signed.
    let signer = keys::load(&org.db, &org.config.federation, crate::history::now())
        .await
        .unwrap()
        .signer;
    let url = url::Url::parse(&format!("{}/s2s/1/ping", net.base)).unwrap();
    let headers = sign::sign(&signer, ORG, &url, &ping_body(), &Signing::now())
        .await
        .unwrap();
    let other: Bytes = serde_json::to_vec(&Ping { nonce: vec![9; 9] })
        .unwrap()
        .into();
    let (status, reason) = send(&net.base, "/ping", headers, other).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::UNAUTHORIZED, refusal::BAD_DIGEST)
    );

    // A request signed for another path.
    let headers = sign::sign(&signer, ORG, &url, &Bytes::new(), &Signing::now())
        .await
        .unwrap();
    let (status, reason) = send(&net.base, "/keys-changed", headers, Bytes::new()).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::UNAUTHORIZED, refusal::BAD_SIGNATURE)
    );

    // A request signed for another host, sent here.
    let elsewhere = url::Url::parse("http://hermod.example.com/s2s/1/ping").unwrap();
    let mut headers = sign::sign(&signer, ORG, &elsewhere, &ping_body(), &Signing::now())
        .await
        .unwrap();
    headers.insert(http::header::HOST, "hermod.example.com".parse().unwrap());
    let (status, reason) = send(&net.base, "/ping", headers, ping_body()).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::UNAUTHORIZED, refusal::WRONG_HOST)
    );

    // A body larger than any message.
    let headers = sign::sign(&signer, ORG, &url, &ping_body(), &Signing::now())
        .await
        .unwrap();
    let huge = Bytes::from(vec![b' '; hermod_proto::MAX_FRAME + 1]);
    let (status, _) = send(&net.base, "/ping", headers, huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // A good signature on something that is no ping.
    let result = org_fed
        .post_bytes(NET, "/ping", Bytes::from_static(b"{\"nonce\":7}"))
        .await;
    assert_eq!(
        refused(result),
        (400, "the body could not be read".to_string())
    );
    // After all that, an honest request still goes through.
    org_fed.ping(NET).await.unwrap();
}

#[tokio::test]
async fn a_server_cannot_pass_for_another() {
    // A third server knows where example.net is, and signs as
    // example.org with a key of its own.
    let (org, net) = two(|_, _| {}).await;
    let impostor_db = Db::open_in_memory().await.unwrap();
    let impostor = Federation::open(&impostor_db, &org.config).await.unwrap();
    assert_ne!(impostor.signing_key(), org.federation().await.signing_key());
    let result = impostor.post_bytes(NET, "/ping", ping_body()).await;
    assert_eq!(refused(result), (401, refusal::UNKNOWN_KEY.into()));

    // The same, naming example.org's real key id.
    let real = keys::load(&org.db, &org.config.federation, crate::history::now())
        .await
        .unwrap()
        .signer;
    let own = keys::load(&impostor_db, &org.config.federation, crate::history::now())
        .await
        .unwrap()
        .signer;
    let forged = keys::Signer {
        id: real.id.clone(),
        secret: httpsig_hyper::prelude::SecretKey::from_bytes(
            &httpsig_hyper::prelude::AlgorithmName::Ed25519,
            &impostor_db.federation_keys().await.unwrap()[0].secret,
        )
        .unwrap(),
    };
    assert_ne!(own.id, forged.id);
    let url = url::Url::parse(&format!("{}/s2s/1/ping", net.base)).unwrap();
    let headers = sign::sign(&forged, ORG, &url, &ping_body(), &Signing::now())
        .await
        .unwrap();
    let (status, reason) = send(&net.base, "/ping", headers, ping_body()).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::UNAUTHORIZED, refusal::BAD_SIGNATURE)
    );

    // A domain whose discovery document is someone else's: the name
    // points at example.org's server, which says it is example.org.
    let (org2, net2) = (place().await, place().await);
    let net2_config = config(NET, &net2.base, &[(ORG, &org2.base), (COM, &org2.base)]);
    let org2_config = config(ORG, &org2.base, &[(NET, &net2.base)]);
    let _org2 = serve(ORG, org2, org2_config).await;
    let net2 = serve(NET, net2, net2_config).await;
    let squatter_config = config(COM, "http://127.0.0.1:9", &[(NET, &net2.base)]);
    let squatter = Federation::open(&impostor_db, &squatter_config)
        .await
        .unwrap();
    let result = squatter.post_bytes(NET, "/ping", ping_body()).await;
    assert_eq!(refused(result), (401, refusal::UNREACHABLE.into()));
    drop((org, net));
}

#[tokio::test]
async fn blocked_and_unlisted_servers_are_refused_before_anything_is_fetched() {
    // example.net blocks example.org in its config.
    let (org, net) = two(|domain, section| {
        if domain == NET {
            section.block = vec![ORG.into()];
        }
    })
    .await;
    let org_fed = org.federation().await;
    let result = org_fed.post_bytes(NET, "/ping", ping_body()).await;
    assert_eq!(refused(result), (403, refusal::NOT_FEDERATING.into()));
    // Nothing was fetched for it, and nothing kept.
    assert!(net.db.federation_peers().await.unwrap().is_empty());
    // And example.net asks nothing of a server it blocks.
    assert_eq!(
        net.federation().await.ping(ORG).await.unwrap_err(),
        SendError::NotAllowed(ORG.into())
    );
    drop((org, net));

    // A server that only talks to those it lists.
    let (org, net) = two(|domain, section| {
        if domain == NET {
            section.mode = FederationMode::Allowlist;
        }
    })
    .await;
    let org_fed = org.federation().await;
    let result = org_fed.post_bytes(NET, "/ping", ping_body()).await;
    assert_eq!(refused(result), (403, refusal::NOT_FEDERATING.into()));
    // The operator allows it while the server runs.
    net.db.set_federation_policy(ORG, false).await.unwrap();
    eventually("example.org is allowed", || async {
        org_fed.ping(NET).await.is_ok()
    })
    .await;
    // And blocks it again: a block wins over the allow list.
    net.db.set_federation_policy(ORG, true).await.unwrap();
    eventually("example.org is blocked", || async {
        org_fed.ping(NET).await.is_err()
    })
    .await;
    let result = org_fed.post_bytes(NET, "/ping", ping_body()).await;
    assert_eq!(refused(result), (403, refusal::NOT_FEDERATING.into()));
}

#[tokio::test]
async fn the_block_file_is_read_again_when_it_changes() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("blocked-servers.txt");
    std::fs::write(&file, "# nobody yet\n").unwrap();
    let (org, _net) = two(|domain, section| {
        if domain == NET {
            section.block_file = Some(file.clone());
        }
    })
    .await;
    let org_fed = org.federation().await;
    org_fed.ping(NET).await.unwrap();
    // File times can be coarse: make sure the change shows.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::write(&file, format!("# nobody yet\n{ORG}\n")).unwrap();
    eventually("the block file is read again", || async {
        org_fed.ping(NET).await.is_err()
    })
    .await;
    let result = org_fed.post_bytes(NET, "/ping", ping_body()).await;
    assert_eq!(refused(result), (403, refusal::NOT_FEDERATING.into()));
}

#[tokio::test]
async fn a_server_over_its_limit_is_told_when_to_come_back() {
    // One request a second, ten at once.
    let (org, net) = two(|_, section| section.limits.requests_per_second = 1).await;
    let org_fed = org.federation().await;
    let mut busy = None;
    for _ in 0..12 {
        match org_fed.ping(NET).await {
            Ok(_) => {}
            Err(e) => {
                busy = Some(e);
                break;
            }
        }
    }
    match busy {
        Some(SendError::Busy { domain, seconds }) => {
            assert_eq!(domain, NET);
            assert!((1..=2).contains(&seconds), "{seconds}");
        }
        other => panic!("not told to wait: {other:?}"),
    }
    let headers = sign::sign(
        &keys::load(&org.db, &org.config.federation, crate::history::now())
            .await
            .unwrap()
            .signer,
        ORG,
        &url::Url::parse(&format!("{}/s2s/1/ping", net.base)).unwrap(),
        &ping_body(),
        &Signing::now(),
    )
    .await
    .unwrap();
    let (status, reason) = send(&net.base, "/ping", headers, ping_body()).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::TOO_MANY_REQUESTS, OVER_LIMIT)
    );
    // What a refused server costs is nothing another server pays for.
    net.federation().await.ping(ORG).await.unwrap();
}

#[tokio::test]
async fn a_new_key_is_found_and_a_revoked_one_is_refused() {
    let (org, net) = two(|_, _| {}).await;
    let old = org.federation().await;
    old.ping(NET).await.unwrap();
    let old_key = old.signing_key();

    // The operator replaces the key. The running server publishes both
    // at once, and the old one signs for a minute more.
    let section = &org.config.federation;
    let (pending, replaced) = super::rotate_key(&org.db, section, crate::history::now())
        .await
        .unwrap();
    assert_eq!(replaced.as_deref(), Some(old_key.as_str()));
    eventually("both keys are published", || async {
        org.info().await.unwrap().keys.len() == 2
    })
    .await;
    assert_eq!(org.info().await.unwrap().keys[0].id, pending.id);
    let meanwhile = org.federation().await;
    assert_eq!(meanwhile.signing_key(), old_key);
    meanwhile.ping(NET).await.unwrap();

    // A key made a minute ago signs, and example.net finds it by
    // itself: it fetches the document again for a key id it does not
    // know.
    let made = crate::history::now() - super::NEW_KEY_WAIT;
    let (new_key, _) = super::rotate_key(&org.db, section, made).await.unwrap();
    eventually("the new key is published", || async {
        org.info()
            .await
            .unwrap()
            .keys
            .iter()
            .any(|k| k.id == new_key.id)
    })
    .await;
    let new = org.federation().await;
    assert_eq!(new.signing_key(), new_key.id);
    new.ping(NET).await.unwrap();
    // What the old key signs still checks out during the overlap.
    old.ping(NET).await.unwrap();

    // The old key leaks: the operator revokes it, and the running server
    // tells example.net. From then on nothing it signs is taken.
    assert!(
        org.db
            .revoke_federation_key(&old_key, crate::history::now())
            .await
            .unwrap()
    );
    org.db.ask_federation_announce().await.unwrap();
    eventually("the key is listed as revoked", || async {
        let info = org.info().await.unwrap();
        info.revoked.iter().any(|r| r.id == old_key) && info.keys.iter().all(|k| k.id != old_key)
    })
    .await;
    eventually("the revoked key is refused", || async {
        matches!(
            old.post_bytes(NET, "/ping", ping_body()).await,
            Err(SendError::Refused { ref reason, .. }) if reason == refusal::UNKNOWN_KEY
        )
    })
    .await;
    new.ping(NET).await.unwrap();
    drop(net);
}

// --- accounts, channels and notes across servers ----------------------------

use hermod_e2ee::AccountSecret;
use hermod_proto::LookupProblem;
use hermod_proto::federation::{DirectoryAnswer, DirectoryQuery, Note, RemoteAccount};
use hermod_proto::keys::DeviceEntry;

use super::remote::LOOKUP_FRESH;

/// An account on `server` with keys, one certified device and a signed
/// device list of `version`.
async fn account(server: &Server, name: &str, version: u64) -> (i64, AccountSecret) {
    let secret = AccountSecret::generate();
    let id = server
        .db
        .create_user(name, "test password")
        .await
        .unwrap()
        .id;
    server
        .db
        .set_identity(id, &secret.identity_info())
        .await
        .unwrap();
    publish_list(server, id, name, &secret, version).await;
    (id, secret)
}

fn device_list(
    secret: &AccountSecret,
    address: &str,
    version: u64,
) -> hermod_proto::SignedDeviceList {
    secret.sign_device_list(
        address,
        version,
        vec![DeviceEntry {
            device: "device-1".into(),
            key: vec![7; 32],
        }],
    )
}

async fn publish_list(server: &Server, id: i64, name: &str, secret: &AccountSecret, version: u64) {
    let address = hermod_proto::address_key(name, &server.config.domain);
    assert!(
        server
            .db
            .set_device_list(id, version, &device_list(secret, &address, version), 0, &[])
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn accounts_are_looked_up_on_another_server_and_answers_are_kept() {
    let (org, net) = two(|_, _| {}).await;
    let (kim, secret) = account(&net, "Kim", 1).await;
    net.db.set_profile(kim, b"sealed profile").await.unwrap();
    let org_fed = org.federation().await;

    // However the name is written, the account as it spells itself.
    let found = org_fed.lookup("kim", NET, false).await.unwrap();
    assert_eq!(found.name, "Kim");
    assert_eq!(found.identity, Some(secret.identity_info()));
    assert_eq!(found.profile.as_deref(), Some(&b"sealed profile"[..]));
    let list = found.device_list.unwrap();
    assert_eq!(list.open(&secret.identity_key()).unwrap().version, 1);

    // Nobody by that name: the name as asked, and nothing else.
    let nobody = org_fed.lookup("Nobody", NET, false).await.unwrap();
    assert_eq!((nobody.name.as_str(), nobody.identity), ("Nobody", None));

    // An answer is used again for five minutes: the other server is not
    // asked, so it does not show what changed since.
    publish_list(&net, kim, "Kim", &secret, 2).await;
    let again = org_fed.lookup("KIM", NET, false).await.unwrap();
    let version = |entry: &RemoteAccount| {
        entry
            .device_list
            .as_ref()
            .unwrap()
            .open(&secret.identity_key())
            .unwrap()
            .version
    };
    assert_eq!(version(&again), 1);
    // A device that asks for a fresh answer gets one asked for after it
    // asked. The other server is asked at most once in
    // FRESH_LOOKUP_SECONDS: a fresh lookup soon after another waits for
    // the rest of that time.
    assert_eq!(version(&org_fed.lookup("Kim", NET, true).await.unwrap()), 2);
    publish_list(&net, kim, "Kim", &secret, 3).await;
    let asked = std::time::Instant::now();
    assert_eq!(version(&org_fed.lookup("Kim", NET, true).await.unwrap()), 3);
    assert!(
        asked.elapsed() >= Duration::from_secs(1),
        "asked again at once"
    );
    publish_list(&net, kim, "Kim", &secret, 4).await;
    assert_eq!(
        version(&org_fed.lookup("Kim", NET, false).await.unwrap()),
        3
    );
    org.db.age_remote_accounts(LOOKUP_FRESH).await;
    assert_eq!(
        version(&org_fed.lookup("Kim", NET, false).await.unwrap()),
        4
    );

    // An account made since is found once the old answer is stale.
    assert!(
        org_fed
            .lookup("nobody", NET, false)
            .await
            .unwrap()
            .identity
            .is_none()
    );
    account(&net, "Nobody", 1).await;
    assert!(
        org_fed
            .lookup("nobody", NET, false)
            .await
            .unwrap()
            .identity
            .is_none()
    );
    org.db.age_remote_accounts(LOOKUP_FRESH).await;
    assert!(
        org_fed
            .lookup("nobody", NET, false)
            .await
            .unwrap()
            .identity
            .is_some()
    );

    // Many at once go in few requests, and each gets its own answer.
    org.db.age_remote_accounts(LOOKUP_FRESH).await;
    let mut asking = Vec::new();
    for n in 0..40 {
        let fed = org_fed.clone();
        let name = if n % 2 == 0 {
            "Kim".to_string()
        } else {
            format!("stranger{n}")
        };
        asking.push(tokio::spawn(async move {
            (n, fed.lookup(&name, NET, false).await)
        }));
    }
    for asked in asking {
        let (n, found) = asked.await.unwrap();
        assert_eq!(found.unwrap().identity.is_some(), n % 2 == 0, "{n}");
    }

    // A name that is no name is nobody, without asking anyone.
    assert!(
        org_fed
            .lookup("", NET, false)
            .await
            .unwrap()
            .identity
            .is_none()
    );
    assert!(
        org_fed
            .lookup("kim@elsewhere", NET, false)
            .await
            .unwrap()
            .identity
            .is_none()
    );
}

/// The same directory response for an unknown name and any erased
/// account. The signed terminal proof is for occupied groups only.
#[tokio::test]
async fn closed_lifetimes_stay_out_of_the_name_directory() {
    let (org, net) = two(|_, _| {}).await;
    let (kim, _) = account(&net, "Kim", 1).await;
    let (bo, _) = account(&net, "Bo", 1).await;
    assert!(net.db.set_local_account(bo, true, true).await.unwrap());
    for id in [kim, bo] {
        net.db.operator_closure(id, &net.config).await.unwrap();
        assert!(net.db.account_by_id(id).await.unwrap().is_none());
    }
    let org_fed = org.federation().await;
    for fresh in [true, false] {
        let mut missing = org_fed.lookup("nobody", NET, fresh).await.unwrap();
        assert!(missing.identity.is_none());
        for name in ["kim", "bo"] {
            let found = org_fed.lookup(name, NET, fresh).await.unwrap();
            missing.name.clone_from(&found.name);
            assert_eq!(found, missing);
            let wire = serde_json::to_value(&found).unwrap();
            assert!(wire.get("closed").is_none());
            assert!(wire.get("incarnation").is_none());
        }
    }
}

#[tokio::test]
async fn a_lookup_says_why_a_server_could_not_be_asked() {
    // example.com is where nothing listens; example.net blocks nobody;
    // a fourth server has federation off.
    let (org, net, off) = (place().await, place().await, place().await);
    const OFF: &str = "quiet.hermod.test";
    let mut org_config = config(
        ORG,
        &org.base,
        &[
            (NET, &net.base),
            (COM, "http://127.0.0.1:9"),
            (OFF, &off.base),
        ],
    );
    org_config.federation.block = vec!["blocked.hermod.test".into()];
    let mut net_config = config(NET, &net.base, &[(ORG, &org.base)]);
    net_config.federation.block = vec![ORG.into()];
    let org = serve(ORG, org, org_config).await;
    let _net = serve(NET, net, net_config).await;
    let _off = serve(
        OFF,
        off,
        Config {
            domain: OFF.into(),
            ..Config::default()
        },
    )
    .await;
    let fed = org.federation().await;
    for (domain, problem) in [
        ("blocked.hermod.test", LookupProblem::NotFederating),
        (ORG, LookupProblem::NotFederating),
        (NET, LookupProblem::Refused),
        (OFF, LookupProblem::Refused),
        (COM, LookupProblem::Unreachable),
    ] {
        assert_eq!(
            fed.lookup("Kim", domain, false).await,
            Err(problem),
            "{domain}"
        );
        assert_eq!(
            fed.find_channel("General", domain).await,
            Err(problem),
            "{domain}"
        );
    }
    // Nothing is kept of a failure: the next lookup asks again.
    assert!(
        org.db
            .remote_account(&hermod_proto::address_key("Kim", COM))
            .await
            .unwrap()
            .is_none()
    );
}

/// A server that is not what it should be: it publishes a discovery
/// document for `domain`, and answers `/directory` with whatever
/// `answer` makes of the names asked.
async fn hostile(
    domain: &'static str,
    place: Place,
    answer: impl Fn(Vec<String>) -> serde_json::Value + Clone + Send + Sync + 'static,
) -> tokio::task::JoinHandle<()> {
    let db = Db::open_in_memory().await.unwrap();
    let info = Federation::open(&db, &config(domain, &place.base, &[]))
        .await
        .unwrap()
        .info();
    let document = serde_json::json!({ "domain": domain, "federation": info });
    let app = axum::Router::new()
        .route(
            "/.well-known/hermod",
            axum::routing::get(move || {
                let document = document.clone();
                async move { axum::Json(document) }
            }),
        )
        .route(
            "/s2s/1/directory",
            axum::routing::post(move |body: Bytes| {
                let answer = answer.clone();
                async move {
                    let query: DirectoryQuery = serde_json::from_slice(&body).unwrap();
                    axum::Json(answer(query.names))
                }
            }),
        );
    tokio::spawn(async move {
        axum::serve(place.listener, app).await.unwrap();
    })
}

#[tokio::test]
async fn a_server_that_answers_wrongly_is_not_believed() {
    let secret = AccountSecret::generate();
    let other = AccountSecret::generate();
    fn entry(name: &str, secret: &AccountSecret, version: u64) -> RemoteAccount {
        let address = hermod_proto::address_key("Kim", COM);
        RemoteAccount {
            name: name.into(),
            identity: Some(secret.identity_info()),
            devices: Vec::new(),
            device_list: Some(device_list(secret, &address, version)),
            profile: None,
            bot: false,
            log: None,
        }
    }
    // What it answers depends on the name asked.
    let answers = {
        let (secret, other) = (secret.clone(), other.clone());
        move |names: Vec<String>| {
            let entries: Vec<RemoteAccount> = names
                .iter()
                .flat_map(|name| match name.as_str() {
                    // Someone else's account under the name asked.
                    "swapped" => vec![entry("Sam", &secret, 1)],
                    // More entries than names, and none.
                    "extra" => vec![entry("extra", &secret, 1), entry("more", &secret, 1)],
                    "missing" => vec![],
                    // A name with a domain in it.
                    "elsewhere" => vec![entry("elsewhere@example.org", &secret, 1)],
                    // More than an account can have.
                    "huge" => vec![RemoteAccount {
                        profile: Some(vec![0; hermod_proto::MAX_PROFILE + 1]),
                        ..entry("huge", &secret, 1)
                    }],
                    // Kim's device list, as new as the name says.
                    "Kim5" => vec![entry("Kim", &secret, 5)],
                    "Kim3" => vec![entry("Kim", &secret, 3)],
                    "Kim9" => vec![entry("Kim", &secret, 9)],
                    // Another identity key for Kim, with an old list.
                    "KimOther" => vec![entry("Kim", &other, 1)],
                    // A list for another account under Kim's name.
                    "KimForeign" => vec![RemoteAccount {
                        device_list: Some(device_list(&secret, "sam@example.org", 50)),
                        ..entry("Kim", &secret, 0)
                    }],
                    name => vec![RemoteAccount {
                        name: name.into(),
                        identity: None,
                        devices: Vec::new(),
                        device_list: None,
                        profile: None,
                        bot: false,
                        log: None,
                    }],
                })
                .collect();
            serde_json::to_value(DirectoryAnswer { entries }).unwrap()
        }
    };
    let (org, com) = (place().await, place().await);
    let org_config = config(ORG, &org.base, &[(COM, &com.base)]);
    let _com = hostile(COM, com, answers).await;
    let org = serve(ORG, org, org_config).await;
    let fed = org.federation().await;

    for name in ["swapped", "extra", "missing", "elsewhere", "huge"] {
        assert_eq!(
            fed.lookup(name, COM, false).await,
            Err(LookupProblem::Unreachable),
            "{name}"
        );
    }

    // The fake names above stand for what the server says of Kim at
    // different times: each is asked for as a name, then checked as Kim
    // by asking the batch directly.
    let version = |entry: &RemoteAccount, key: &AccountSecret| {
        entry
            .device_list
            .as_ref()
            .and_then(|l| l.open(&key.identity_key()))
            .map(|l| l.version)
    };
    let says = |name: &'static str| {
        let fed = fed.clone();
        async move {
            // The answer is about Kim, so it is asked as Kim would be:
            // through the request the lookup makes.
            let answer: DirectoryAnswer = fed
                .post(
                    COM,
                    "/directory",
                    &DirectoryQuery {
                        names: vec![name.into()],
                        log_size: None,
                    },
                )
                .await
                .unwrap();
            fed.remember(COM, "Kim", answer.entries.into_iter().next().unwrap())
                .await
        }
    };
    assert_eq!(version(&says("Kim5").await.unwrap(), &secret), Some(5));
    // An older list under the same key: the newer one is handed out.
    assert_eq!(version(&says("Kim3").await.unwrap(), &secret), Some(5));
    // And it stays the one handed out from memory.
    assert_eq!(
        version(&fed.lookup("Kim", COM, false).await.unwrap(), &secret),
        Some(5)
    );
    // A list for another account does not count as a newer one.
    assert_eq!(
        version(&says("KimForeign").await.unwrap(), &secret),
        Some(5)
    );
    assert_eq!(version(&says("Kim9").await.unwrap(), &secret), Some(9));
    // Another identity key is for Kim's contacts' devices to judge: they
    // hold the key they trusted. It is passed on as it came.
    let swapped = says("KimOther").await.unwrap();
    assert_eq!(swapped.identity, Some(other.identity_info()));
    assert_eq!(version(&swapped, &other), Some(1));
}

/// Sends a signed request from `from` to `to`'s server and gives the
/// status and the refusal's reason.
async fn signed_post(
    from: &Server,
    to: &Server,
    path: &str,
    body: &impl serde::Serialize,
) -> (StatusCode, String) {
    let body: Bytes = serde_json::to_vec(body).unwrap().into();
    let signer = keys::load(&from.db, &from.config.federation, crate::history::now())
        .await
        .unwrap()
        .signer;
    let url = url::Url::parse(&format!("{}/s2s/1{path}", to.base)).unwrap();
    let headers = sign::sign(&signer, &from.config.domain, &url, &body, &Signing::now())
        .await
        .unwrap();
    send(&to.base, path, headers, body).await
}

/// Waits until `to` has worked through every report `from` passed on
/// and every withdrawal it sent, up to now. A server answers those
/// before it keeps or withdraws anything, one after the other in the
/// order they came. So this puts a report of `from`'s straight into
/// `to`'s database, has `from` take it back, waits for that to show
/// and deletes what is left of it: whatever came before is done by
/// then, also what left no trace.
async fn reports_worked(from: &Server, to: &Server) {
    use hermod_proto::federation::WithdrawnReport;
    use hermod_proto::{ReportAbout, ReportCategory, ReportState};
    let id = uuid::Uuid::now_v7().as_hyphenated().to_string();
    let theirs = uuid::Uuid::now_v7().as_hyphenated().to_string();
    let about = ReportAbout::Person {
        address: format!("nobody@{}", to.config.domain),
    };
    let added = to
        .db
        .add_report(&crate::db::NewReportRow {
            id: &id,
            reporter: None,
            from: "",
            about: &about,
            category: ReportCategory::Spam,
            note: "",
            items: &[],
            room: None,
            channel: None,
            hub: None,
            forward: false,
            forward_with_name: false,
            forward_note: false,
            forwarded_by: Some(&from.config.domain),
            origin_id: Some(&theirs),
            at: crate::history::now() - 60,
        })
        .await
        .unwrap();
    assert!(added);
    let body = WithdrawnReport { id: theirs };
    let (status, said) = signed_post(from, to, "/report/withdraw", &body).await;
    assert_eq!(status, StatusCode::OK, "{said}");
    eventually("the server worked through its reports", || async {
        let kept = to.db.report(&id).await.unwrap().unwrap();
        kept.report.state == ReportState::Withdrawn
    })
    .await;
    assert!(to.db.delete_report(&id).await.unwrap());
}

#[tokio::test]
async fn lookups_from_another_server_are_bounded() {
    let (org, net) = two(|_, section| {
        section.limits.lookups_per_minute = 40;
        section.limits.new_peer_percent = 100;
    })
    .await;
    account(&net, "Kim", 1).await;
    let ask = |names: Vec<String>| {
        let (org, net) = (&org, &net);
        async move {
            signed_post(
                org,
                net,
                "/directory",
                &DirectoryQuery {
                    names,
                    log_size: None,
                },
            )
            .await
        }
    };
    // Between 1 and 32 names.
    assert_eq!(ask(vec![]).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        ask((0..33).map(|n| format!("name{n}")).collect()).await.0,
        StatusCode::BAD_REQUEST
    );
    // A name too long to be one is nobody, not an error.
    assert_eq!(ask(vec!["x".repeat(300)]).await.0, StatusCode::OK);
    // Names count, not requests: 1 + 32 fit in 40 a minute, 32 more do not.
    assert_eq!(
        ask((0..32).map(|n| format!("name{n}")).collect()).await.0,
        StatusCode::OK
    );
    let (status, reason) = ask((0..32).map(|n| format!("name{n}")).collect()).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::TOO_MANY_REQUESTS, OVER_LIMIT)
    );
    // Channels count against the same limit: the few lookups left go,
    // and then no more.
    let query = hermod_proto::federation::ChannelQuery {
        name: "General".into(),
    };
    let mut answers = Vec::new();
    for _ in 0..12 {
        answers.push(signed_post(&org, &net, "/channel", &query).await.0);
    }
    assert_eq!(answers[0], StatusCode::OK);
    assert_eq!(answers[11], StatusCode::TOO_MANY_REQUESTS);
    // The asking server's people are told to try later, not that there
    // is no such account.
    assert_eq!(
        org.federation().await.lookup("Kim", NET, false).await,
        Err(LookupProblem::Unreachable)
    );
}

#[tokio::test]
async fn public_channels_are_found_on_another_server() {
    let (org, net) = two(|_, _| {}).await;
    net.db
        .create_channel(
            "Book Club",
            NET,
            &public::staff("Book Club", NET, hermod_proto::Reach::Federated),
            public::operator(&net.db).await,
            hermod_proto::Reach::Federated,
        )
        .await
        .unwrap()
        .unwrap();
    let fed = org.federation().await;
    assert_eq!(
        fed.find_channel("book club", NET).await,
        Ok(Some("Book Club".into()))
    );
    assert_eq!(fed.find_channel("Nothing", NET).await, Ok(None));
    // Used again for a while, like an account.
    net.db
        .create_channel(
            "Nothing",
            NET,
            &public::staff("Nothing", NET, hermod_proto::Reach::Federated),
            public::operator(&net.db).await,
            hermod_proto::Reach::Federated,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fed.find_channel("Nothing", NET).await, Ok(None));

    // A channel whose operator takes people only from other servers
    // than the asking one is answered as no channel.
    net.db
        .create_channel(
            "Staff Room",
            NET,
            &public::staff("Staff Room", NET, hermod_proto::Reach::Federated),
            public::operator(&net.db).await,
            hermod_proto::Reach::Federated,
        )
        .await
        .unwrap()
        .unwrap();
    let room = hermod_proto::channel_room_id("Staff Room", NET, hermod_proto::Reach::Federated);
    assert!(
        net.db
            .allow_channel_server(&room, "Example.EDU.hermod.test")
            .await
            .unwrap()
    );
    assert_eq!(
        net.db.channel_servers(&room).await.unwrap(),
        vec!["example.edu.hermod.test".to_string()]
    );
    assert_eq!(fed.find_channel("Staff Room", NET).await, Ok(None));
    // On the list, it is found. Each name is asked once here, as
    // answers are kept for a while.
    net.db
        .create_channel(
            "Garden",
            NET,
            &public::staff("Garden", NET, hermod_proto::Reach::Federated),
            public::operator(&net.db).await,
            hermod_proto::Reach::Federated,
        )
        .await
        .unwrap()
        .unwrap();
    let garden = hermod_proto::channel_room_id("Garden", NET, hermod_proto::Reach::Federated);
    assert!(net.db.allow_channel_server(&garden, ORG).await.unwrap());
    assert!(!net.db.allow_channel_server(&garden, ORG).await.unwrap());
    assert_eq!(
        fed.find_channel("garden", NET).await,
        Ok(Some("Garden".into()))
    );
    // A channel that is deleted takes its list along.
    assert!(net.db.delete_channel("Garden", NET).await.unwrap());
    assert!(net.db.channel_servers(&garden).await.unwrap().is_empty());
}

#[tokio::test]
async fn notes_from_another_server_are_checked_before_they_are_kept() {
    let (org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.notes_per_sender_per_minute = 3;
        section.limits.notes_per_minute = 8;
    })
    .await;
    let (kim, _) = account(&net, "Kim", 1).await;
    // Padded, as every inbox note is; a longer one is left as it is.
    let note = |to: &str, from: &str, mut data: Vec<u8>| {
        data.resize(data.len().max(hermod_proto::MAX_NOTE), 0);
        Note {
            to: to.into(),
            from: from.into(),
            data,
        }
    };
    let leave = |note: Note| {
        let (org, net) = (&org, &net);
        async move { signed_post(org, net, "/inbox", &note).await }
    };
    let waiting = || async { net.db.inbox(kim).await.unwrap().len() };
    let sam = format!("Sam@{ORG}");

    // Left, and kept with where it came from.
    assert_eq!(
        leave(note("kim", &sam, b"sealed".to_vec())).await.0,
        StatusCode::OK
    );
    assert_eq!(waiting().await, 1);
    assert_eq!(net.db.remote_domains().await.unwrap(), [ORG]);

    // A server speaks only for its own accounts.
    for from in [
        format!("Sam@{COM}"),
        format!("Sam@{NET}"),
        "Sam".to_string(),
        format!("@{ORG}"),
        format!("a@b@{ORG}"),
    ] {
        let (status, reason) = leave(note("Kim", &from, b"x".to_vec())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{from}");
        assert!(reason.contains("not an account of yours"), "{reason}");
    }
    // Not the size every inbox note is: shorter, longer; and for nobody.
    let (status, reason) = leave(Note {
        to: "Kim".into(),
        from: sam.clone(),
        data: b"short".to_vec(),
    })
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(reason.contains("not the size every note is"), "{reason}");
    assert_eq!(
        leave(note("Kim", &sam, vec![0; hermod_proto::MAX_NOTE + 1]))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, reason) = leave(note("Nobody", &format!("Ana@{ORG}"), b"x".to_vec())).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::NOT_FOUND, refusal::NO_SUCH_INBOX)
    );
    assert_eq!(waiting().await, 1);

    // Each sender has its own limit: Sam's third note in a minute is the
    // last, however the name is written, and Bo can still leave one.
    assert_eq!(
        leave(note("Kim", &sam, b"2".to_vec())).await.0,
        StatusCode::OK
    );
    assert_eq!(
        leave(note("Kim", &sam, b"3".to_vec())).await.0,
        StatusCode::OK
    );
    let (status, reason) = leave(note("Kim", &format!("SAM@{ORG}"), b"4".to_vec())).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::TOO_MANY_REQUESTS, OVER_LIMIT)
    );
    assert_eq!(
        leave(note("Kim", &format!("Bo@{ORG}"), b"x".to_vec()))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(waiting().await, 4);
    // And the server has one for all its accounts: eight a minute. Ana's
    // note to nobody counted, so three more fit.
    for n in 0..3 {
        assert_eq!(
            leave(note("Kim", &format!("p{n}@{ORG}"), b"x".to_vec()))
                .await
                .0,
            StatusCode::OK,
            "{n}"
        );
    }
    assert_eq!(
        leave(note("Kim", &format!("late@{ORG}"), b"x".to_vec()))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(waiting().await, 7);

    // The operator blocks example.org: its notes go from the inboxes, and
    // what was looked up on it is forgotten.
    net.federation()
        .await
        .lookup("Sam", ORG, false)
        .await
        .unwrap();
    assert!(
        net.db
            .remote_account(&hermod_proto::address_key("Sam", ORG))
            .await
            .unwrap()
            .is_some()
    );
    net.db.set_federation_policy(ORG, true).await.unwrap();
    eventually("the blocked server's notes are dropped", || async {
        waiting().await == 0 && net.db.remote_domains().await.unwrap().is_empty()
    })
    .await;
    assert_eq!(
        leave(note("Kim", &sam, b"again".to_vec())).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn reports_from_another_server_are_checked_before_they_are_kept() {
    use hermod_proto::federation::ForwardedReport;
    use hermod_proto::{ReportAbout, ReportCategory, ReportedItem, ReportedKind};
    use std::sync::atomic::{AtomicUsize, Ordering};
    const LIMIT: usize = 30;
    let (org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.reports_per_hour = LIMIT as u32;
    })
    .await;
    account(&net, "Sam", 1).await;
    let person = |address: &str| ReportAbout::Person {
        address: address.into(),
    };
    let said = |from: &str, text: &str| ReportedItem {
        seq: None,
        from: from.into(),
        at: crate::history::now() - 90,
        kind: ReportedKind::Text { text: text.into() },
    };
    let recording = |audio: &[u8]| ReportedItem {
        seq: None,
        from: format!("sam@{NET}"),
        at: crate::history::now() - 80,
        kind: ReportedKind::Voice {
            millis: 3000,
            audio: Some(audio.to_vec()),
            kept_audio: 0,
        },
    };
    let sam = format!("sam@{NET}");
    let report = |about: ReportAbout| ForwardedReport {
        id: uuid::Uuid::now_v7().as_hyphenated().to_string(),
        about,
        from: None,
        room: None,
        channel: None,
        category: ReportCategory::Harassment,
        note: None,
        items: vec![
            said(&sam, "the words"),
            said(hermod_proto::report::THE_REPORTER, "stop it"),
            said(hermod_proto::report::ANOTHER_MEMBER, "hey now"),
            recording(b"OggS a recording"),
        ],
        at: crate::history::now() - 60,
    };
    let sent = AtomicUsize::new(0);
    let pass = |report: ForwardedReport| {
        let (org, net) = (&org, &net);
        sent.fetch_add(1, Ordering::Relaxed);
        async move {
            let answer = signed_post(org, net, "/report", &report).await;
            if answer.0 == StatusCode::OK {
                reports_worked(org, net).await;
            }
            answer
        }
    };
    let kept = || async { net.db.reports(false).await.unwrap() };

    // Kept, with the server that passed it on and nobody who made it,
    // under an id of this server's own.
    let first = report(person(&sam));
    assert_eq!(pass(first.clone()).await.0, StatusCode::OK);
    let reports = kept().await;
    assert_eq!(reports.len(), 1);
    let got = &reports[0].report;
    assert_eq!(
        (got.from.as_str(), got.forwarded_by.as_deref()),
        ("", Some(ORG))
    );
    assert_ne!(got.id, first.id);
    assert!(hermod_proto::report::valid_report_id(&got.id));
    assert_eq!(reports[0].reporter, None);
    assert_eq!(got.about, person(&sam));
    assert_eq!(got.category, ReportCategory::Harassment);
    assert_eq!(got.note, "");
    assert_eq!(got.items[..3], first.items[..3]);
    // The staff's view has the recording's size, and the recording is
    // kept beside it.
    assert_eq!(got.items[3], first.items[3].clone().without_audio());
    let full = net.db.report_with_audio(&got.id).await.unwrap().unwrap();
    assert_eq!(full.report.items, first.items);
    assert!(!got.forward && got.other_server(NET).is_none());
    // The same one again is answered and kept once.
    assert_eq!(pass(first.clone()).await.0, StatusCode::OK);
    assert_eq!(kept().await.len(), 1);
    // An account that is local to this server is, to another server,
    // not there: the answer is the same, and nothing is kept.
    let (lou, _) = account(&net, "Lou", 2).await;
    net.db.set_local_account(lou, true, true).await.unwrap();
    assert_eq!(
        pass(report(person(&format!("lou@{NET}")))).await.0,
        StatusCode::OK
    );
    assert_eq!(kept().await.len(), 1);

    // A server names only its own people as reporters and its own
    // channels, and what it sends is held to the sizes of any report.
    let long = "x".repeat(hermod_proto::MAX_REPORT_TEXT + 1);
    const UNREADABLE: &str = "the report is too large, or an item in it could not be read";
    for (bad, says) in [
        (
            ForwardedReport {
                from: Some(format!("kim@{COM}")),
                ..report(person(&sam))
            },
            "the reporter is not an account of yours",
        ),
        // A name holds no `@`.
        (
            ForwardedReport {
                from: Some(format!("sam@{NET}@{ORG}")),
                ..report(person(&sam))
            },
            "the reporter is not an account of yours",
        ),
        (
            ForwardedReport {
                channel: Some(format!("#General@{COM}")),
                ..report(person(&sam))
            },
            "the channel is not one of yours",
        ),
        // A channel is named with its sign.
        (
            ForwardedReport {
                channel: Some(format!("General@{ORG}")),
                ..report(person(&sam))
            },
            "the channel is not one of yours",
        ),
        // Nothing of this server's: someone on a third server, or on
        // the sender, in a room this server does not host, or an
        // invite-only channel it does not host.
        (
            report(person(&format!("sam@{COM}"))),
            refusal::NOT_ABOUT_HERE,
        ),
        (
            ForwardedReport {
                room: Some(hermod_e2ee::RoomKey::random().id()),
                ..report(person(&format!("kim@{ORG}")))
            },
            refusal::NOT_ABOUT_HERE,
        ),
        (
            report(ReportAbout::PrivateChannel {
                room: hermod_e2ee::RoomKey::random().id(),
            }),
            refusal::NOT_ABOUT_HERE,
        ),
        (
            report(ReportAbout::Channel {
                address: format!("#General@{COM}"),
            }),
            refusal::NOT_ABOUT_HERE,
        ),
        (
            report(person("sam")),
            "the report does not say whom or what it is about",
        ),
        (
            ForwardedReport {
                id: "1".into(),
                ..report(person(&sam))
            },
            "the report has no valid id",
        ),
        (
            ForwardedReport {
                items: vec![said(&sam, &long)],
                ..report(person(&sam))
            },
            UNREADABLE,
        ),
        (
            ForwardedReport {
                items: vec![recording(b"not an Ogg file")],
                ..report(person(&sam))
            },
            UNREADABLE,
        ),
        (
            ForwardedReport {
                items: vec![said("  ", "the words")],
                ..report(person(&sam))
            },
            UNREADABLE,
        ),
        (
            ForwardedReport {
                items: vec![said(&sam, "again"); hermod_proto::MAX_REPORT_ITEMS + 1],
                ..report(person(&sam))
            },
            UNREADABLE,
        ),
        (
            ForwardedReport {
                note: Some("n".repeat(hermod_proto::MAX_REPORT_NOTE + 1)),
                ..report(person(&sam))
            },
            UNREADABLE,
        ),
        (
            ForwardedReport {
                room: Some("not a room".into()),
                ..report(person(&sam))
            },
            "the conversation's id could not be read",
        ),
    ] {
        let (status, reason) = pass(bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reason}");
        assert!(reason.contains(says), "{reason}");
    }
    // One about an account or a channel this server does not have is
    // answered like one that was kept, and dropped.
    assert_eq!(
        pass(report(person(&format!("nobody@{NET}")))).await.0,
        StatusCode::OK
    );
    assert_eq!(
        pass(report(ReportAbout::Channel {
            address: format!("#Nowhere@{NET}"),
        }))
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(kept().await.len(), 1);
    // A channel that lives on this server only is not there for another
    // server. A report that names its room is answered like one that
    // names a room this server does not have, so the answer does not
    // say that the channel exists.
    let cellar = hermod_e2ee::RoomKey::for_channel("Cellar", NET, hermod_proto::Reach::Local);
    net.db
        .create_channel(
            "Cellar",
            NET,
            &public::staff("Cellar", NET, hermod_proto::Reach::Local),
            public::operator(&net.db).await,
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap();
    net.db
        .create_room(&cellar.id(), &cellar.auth_key(), b"info", &[], false, None)
        .await
        .unwrap()
        .unwrap();
    assert!(net.db.room_is_local(&cellar.id()).await.unwrap());
    for hidden in [
        report(ReportAbout::PrivateChannel { room: cellar.id() }),
        ForwardedReport {
            room: Some(cellar.id()),
            ..report(person(&format!("kim@{ORG}")))
        },
    ] {
        let (status, reason) = pass(hidden).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reason}");
        assert!(reason.contains(refusal::NOT_ABOUT_HERE), "{reason}");
    }
    assert_eq!(kept().await.len(), 1);
    // The reporter's name and note come only when the sender put them
    // in, and a time from the future is not believed.
    let mut named = ForwardedReport {
        from: Some(format!("Kim@{ORG}")),
        channel: Some(format!("#General@{ORG}")),
        note: Some("  a week of this ".into()),
        at: crate::history::now() + 86_400,
        ..report(person(&sam))
    };
    named.items[0].at = crate::history::now() + 86_400;
    assert_eq!(pass(named).await.0, StatusCode::OK);
    let reports = kept().await;
    assert_eq!(reports.len(), 2);
    let got = &reports[1].report;
    assert_eq!(got.from, format!("Kim@{ORG}"));
    assert_eq!(got.channel, Some(format!("#General@{ORG}")));
    assert_eq!(got.note, "a week of this");
    assert!(got.at <= crate::history::now());
    assert!(got.items[0].at <= crate::history::now());

    // A server is held to its reports an hour, and those refused above
    // counted too.
    let before = kept().await.len();
    let mut more = 0;
    while sent.load(Ordering::Relaxed) < LIMIT {
        assert_eq!(pass(report(person(&sam))).await.0, StatusCode::OK);
        more += 1;
    }
    assert_eq!(
        pass(report(person(&sam))).await,
        (StatusCode::TOO_MANY_REQUESTS, OVER_LIMIT.to_string())
    );
    assert_eq!(kept().await.len(), before + more);
}

#[tokio::test]
async fn a_blocked_sender_is_answered_like_any_other_and_dropped() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let (kim, _) = account(&net, "Kim", 1).await;
    let (ana, _) = account(&net, "Ana", 1).await;
    let sam = hermod_proto::address_key("Sam", ORG);
    assert!(net.db.set_blocked(kim, true, &sam, true).await.unwrap());
    assert!(net.db.set_blocked(ana, false, ORG, true).await.unwrap());
    let fed = org.federation().await;
    let leave = |from: &'static str, to: &'static str| {
        let fed = fed.clone();
        async move {
            fed.leave_note(
                &format!("{from}@{ORG}"),
                to,
                NET,
                vec![0; hermod_proto::MAX_NOTE],
            )
            .await
        }
    };
    // Sam is told the note was left; Kim never sees it. Bo's arrives.
    leave("SAM", "Kim").await.unwrap();
    assert!(net.db.inbox(kim).await.unwrap().is_empty());
    leave("Bo", "Kim").await.unwrap();
    assert_eq!(net.db.inbox(kim).await.unwrap().len(), 1);
    // Ana takes nothing from that server at all.
    leave("Bo", "Ana").await.unwrap();
    assert!(net.db.inbox(ana).await.unwrap().is_empty());
    // Taken off the list, Sam's notes arrive again.
    assert!(net.db.set_blocked(kim, true, &sam, false).await.unwrap());
    leave("Sam", "Kim").await.unwrap();
    assert_eq!(net.db.inbox(kim).await.unwrap().len(), 2);

    // A full inbox and nobody's inbox are told apart from a note left.
    match leave("Bo", "Nobody").await {
        Err(SendError::Refused {
            status: 404,
            reason,
            ..
        }) => {
            assert_eq!(reason, refusal::NO_SUCH_INBOX);
        }
        other => panic!("{other:?}"),
    }

    // The list holds 500 and no more; a block already there still counts
    // as done.
    for n in 0..hermod_proto::MAX_BLOCKED {
        let who = format!("p{n}@{ORG}");
        assert!(
            net.db.set_blocked(ana, true, &who, true).await.unwrap() == (n < 499),
            "{n}"
        );
    }
    assert!(net.db.set_blocked(ana, false, ORG, true).await.unwrap());
    let (people, domains) = net.db.blocked(ana).await.unwrap();
    assert_eq!((people.len(), domains.len()), (499, 1));
}

/// A report of `origin`'s about `about`, as another server passes it on.
fn forwarded(about: &str) -> hermod_proto::federation::ForwardedReport {
    hermod_proto::federation::ForwardedReport {
        id: uuid::Uuid::now_v7().as_hyphenated().to_string(),
        about: hermod_proto::ReportAbout::Person {
            address: about.into(),
        },
        from: None,
        room: None,
        channel: None,
        category: hermod_proto::ReportCategory::Spam,
        note: None,
        items: Vec::new(),
        at: crate::history::now() - 60,
    }
}

#[tokio::test]
async fn each_server_gets_its_share_of_the_line_of_reports() {
    use super::reports::{JOBS_WAITING, JOBS_WAITING_OF_SERVER};
    let db = Db::open_in_memory().await.unwrap();
    let queue = |origin: String| {
        let db = db.clone();
        async move {
            db.queue_report_job(&origin, "{}", JOBS_WAITING, JOBS_WAITING_OF_SERVER)
                .await
                .unwrap()
        }
    };
    // One server fills its share of the line, and no more.
    for _ in 0..JOBS_WAITING_OF_SERVER {
        assert!(queue(ORG.into()).await);
    }
    assert!(!queue(ORG.into()).await, "past its share");
    // The others still get theirs, until the line is full.
    let servers = JOBS_WAITING / JOBS_WAITING_OF_SERVER;
    for n in 1..servers {
        for _ in 0..JOBS_WAITING_OF_SERVER {
            assert!(queue(format!("s{n}.hermod.test")).await);
        }
    }
    assert!(!queue(NET.into()).await, "the line is full");
    // Each one worked through makes room again.
    let first = db.report_jobs(1).await.unwrap();
    db.report_job_done(first[0].0).await.unwrap();
    assert!(queue(NET.into()).await);
    assert!(!queue(COM.into()).await);
}

#[tokio::test]
async fn a_report_is_written_down_before_it_is_answered() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    account(&net, "Sam", 1).await;
    let report = forwarded(&format!("sam@{NET}"));
    let (status, said) = signed_post(&org, &net, "/report", &report).await;
    assert_eq!(status, StatusCode::OK, "{said}");
    // Answered means written down: waiting in the line, or kept. The
    // line is read first: the worker keeps a report before it takes its
    // job out of the line, so between the two reads it can move from one
    // to the other and be counted in both, never in neither. That it is
    // kept once, and the line empties, is checked once it has settled.
    let waiting = net.db.report_jobs(10).await.unwrap().len();
    let kept = net.db.reports(true).await.unwrap().len();
    assert!(waiting + kept >= 1, "answered, and not written down");
    // The worker commits the report before it removes the job. Wait
    // for the second write, then check the final count independently.
    eventually("the report worker has removed its job", || async {
        net.db.report_jobs(10).await.unwrap().is_empty()
    })
    .await;
    assert_eq!(net.db.reports(true).await.unwrap().len(), 1);
    assert!(net.db.report_jobs(10).await.unwrap().is_empty());
}

#[tokio::test]
async fn reports_answered_before_a_restart_are_kept_after_it() {
    use super::reports::Job;
    // The server answered for two reports and a withdrawal, and stopped
    // before it kept them.
    let db = Db::open_in_memory().await.unwrap();
    db.create_user("sam", "password1").await.unwrap();
    let (first, second) = (
        forwarded(&format!("sam@{NET}")),
        forwarded(&format!("sam@{NET}")),
    );
    let jobs = [
        Job::Keep {
            origin: ORG.into(),
            report: Box::new(first),
            hosted: false,
        },
        Job::Keep {
            origin: ORG.into(),
            report: Box::new(second.clone()),
            hosted: false,
        },
        Job::Withdraw {
            origin: ORG.into(),
            id: second.id.clone(),
        },
    ];
    for job in &jobs {
        let text = serde_json::to_string(job).unwrap();
        assert!(db.queue_report_job(ORG, &text, 10, 10).await.unwrap());
    }
    // It starts again: they are worked through first, in order.
    let place = place().await;
    let config = config(NET, &place.base, &[]);
    let net = serve_db(NET, place, config, db).await;
    eventually("the line is worked through", || async {
        net.db.report_jobs(10).await.unwrap().is_empty()
    })
    .await;
    let kept = net.db.reports(true).await.unwrap();
    assert_eq!(kept.len(), 2);
    let state = |n: usize| kept[n].report.state;
    assert_eq!(
        (state(0), state(1)),
        (
            hermod_proto::ReportState::Open,
            hermod_proto::ReportState::Withdrawn
        )
    );
}

// --- rooms across servers ---------------------------------------------------

type Link = tokio_tungstenite::WebSocketStream<reqwest::Upgraded>;

/// Opens a live link from `from` to `to`, as `from`'s server would: the
/// test then says on it whatever a faulty or hostile follower might.
async fn link(from: &Server, to: &str) -> Link {
    use tokio_tungstenite::tungstenite::protocol::Role;
    let upgraded = from.federation().await.open_link(to).await.unwrap();
    tokio_tungstenite::WebSocketStream::from_raw_socket(upgraded, Role::Client, None).await
}

async fn say(link: &mut Link, frame: &LinkFrame) {
    use futures_util::SinkExt;
    let text = serde_json::to_string(frame).unwrap();
    link.send(tokio_tungstenite::tungstenite::Message::Text(text.into()))
        .await
        .unwrap();
}

/// Starts `key`'s room at `hub`, as one of its own accounts' devices
/// would: a hub starts no room for an account of another server.
async fn started(hub: &Server, key: &RoomKey) {
    let made = hub
        .db
        .create_room(&key.id(), &key.auth_key(), b"group", &[], true, None)
        .await
        .unwrap();
    assert_eq!(made, Ok(true));
}

/// The next frame the hub sends, or `None` once it closed the link.
async fn heard(link: &mut Link) -> Option<LinkFrame> {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), link.next())
            .await
            .expect("the hub said nothing");
        match msg {
            Some(Ok(Message::Text(text))) => {
                return Some(serde_json::from_str(text.as_str()).unwrap());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return None,
        }
    }
}

/// The one event the hub sends connection `conn` next.
async fn event(link: &mut Link, conn: u64) -> RoomEvent {
    match heard(link).await {
        Some(LinkFrame::Events { to, event }) => {
            assert_eq!(to, vec![conn]);
            event
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// The next event for connection `conn` that `pick` takes, passing over
/// what the hub tells the link's other connections meanwhile.
async fn event_for<T>(
    link: &mut Link,
    conn: u64,
    mut pick: impl FnMut(RoomEvent) -> Option<T>,
) -> T {
    loop {
        match heard(link).await {
            Some(LinkFrame::Events { to, event }) if to == vec![conn] => {
                if let Some(found) = pick(event) {
                    return found;
                }
            }
            Some(_) => {}
            None => panic!("the hub closed the link"),
        }
    }
}

fn error(event: RoomEvent) -> String {
    match event {
        RoomEvent::Error { message, .. } => message,
        other => panic!("not an error: {other:?}"),
    }
}

fn clock() -> u64 {
    u64::try_from(crate::history::now()).unwrap()
}

const NO_ACCESS: &str = "You do not have access to that conversation.";

#[tokio::test]
async fn a_follower_is_held_to_its_own_accounts_and_fresh_proofs() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let key = RoomKey::random();
    started(&org, &key).await;
    let challenge = vec![7u8; 32];
    let sam = hermod_proto::address_key("Sam", NET);
    let intro = |conn: u64, account: &str| LinkFrame::Conn {
        login: None,
        conn,
        account: account.into(),
        challenge: challenge.clone(),
        hidden: false,
    };
    let open = |conn: u64, account: &str, at: u64| LinkFrame::Request {
        conn,
        request: RoomRequest::Open {
            room: key.id(),
            hub: Some(ORG.into()),
            at: Some(at),
            auth_key: key.auth_key(),
            proof: key.prove_remote(&challenge, ORG, account, at),
            watch: Some("a watch the hub must never keep".into()),
            accept: None,
            keep: None,
        },
    };

    let mut hostile = link(&net, ORG).await;
    say(&mut hostile, &intro(1, &sam)).await;
    // A proof opens the room once.
    let at = clock();
    say(&mut hostile, &open(1, &sam, at)).await;
    assert!(matches!(
        event(&mut hostile, 1).await,
        RoomEvent::Opened { .. }
    ));
    // The same proof again, for another connection of the account, is
    // refused: the hub has seen it.
    say(&mut hostile, &intro(2, &sam)).await;
    say(&mut hostile, &open(2, &sam, at)).await;
    assert_eq!(error(event(&mut hostile, 2).await), NO_ACCESS);
    // One made too long ago is refused, and the device is told why.
    say(&mut hostile, &open(2, &sam, at - 600)).await;
    assert_eq!(
        error(event(&mut hostile, 2).await),
        crate::rooms::WRONG_CLOCK
    );
    // One a device made for another account opens nothing for this one.
    let kim = hermod_proto::address_key("Kim", NET);
    say(&mut hostile, &open(2, &kim, at + 1)).await;
    assert_eq!(error(event(&mut hostile, 2).await), NO_ACCESS);
    // One made for the device's own server opens nothing here.
    say(
        &mut hostile,
        &LinkFrame::Request {
            conn: 2,
            request: RoomRequest::Open {
                room: key.id(),
                hub: None,
                at: None,
                auth_key: key.auth_key(),
                proof: key.prove(&challenge),
                watch: None,
                accept: None,
                keep: None,
            },
        },
    )
    .await;
    assert_eq!(error(event(&mut hostile, 2).await), NO_ACCESS);

    // History, lookups, notes and push watches are not the hub's to
    // answer.
    for request in [
        RoomRequest::History {
            room: key.id(),
            after: 0,
            limit: 10,
        },
        RoomRequest::Directory {
            name: "kim".into(),
            fresh: false,
            log_size: None,
        },
        RoomRequest::Deliver {
            to: "kim".into(),
            data: vec![1],
        },
        RoomRequest::Unwatch {
            room: key.id(),
            watch: "w".into(),
        },
    ] {
        say(&mut hostile, &LinkFrame::Request { conn: 1, request }).await;
        assert_eq!(
            error(event(&mut hostile, 1).await),
            "That cannot be asked of another server."
        );
    }
    // A request for a connection it never named is not taken.
    say(
        &mut hostile,
        &LinkFrame::Request {
            conn: 99,
            request: RoomRequest::Leave { room: key.id() },
        },
    )
    .await;
    assert_eq!(
        error(event(&mut hostile, 99).await),
        "Open the conversation again."
    );

    // An account that is not its own closes the link, whoever it names.
    say(
        &mut hostile,
        &intro(3, &hermod_proto::address_key("Kim", ORG)),
    )
    .await;
    assert_eq!(heard(&mut hostile).await, None);
    // So does an account not named as addresses are compared, and what
    // only a hub sends.
    let mut hostile = link(&net, ORG).await;
    say(&mut hostile, &intro(1, &format!("SAM@{NET}"))).await;
    assert_eq!(heard(&mut hostile).await, None);
    let mut hostile = link(&net, ORG).await;
    say(
        &mut hostile,
        &LinkFrame::Deliver {
            deliveries: Vec::new(),
        },
    )
    .await;
    assert_eq!(heard(&mut hostile).await, None);
}

/// A list is useful only for the exact account at the sending home.
/// The receipt must follow acceptance even when no device is online.
#[tokio::test]
async fn a_follower_sends_signed_lists_only_for_its_own_accounts() {
    use hermod_proto::{
        binding::{Account, Id},
        control::{Issuance, settlement::Delivery as Request},
        record::Signed,
        wire::{ControlPart, Forwarded},
    };
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let secret = AccountSecret::generate();
    let sam = Account {
        address: hermod_proto::address_key("Sam", NET),
        incarnation: Id::fresh(),
        identity: secret.identity_info().identity_key.try_into().unwrap(),
    };
    assert!(
        org.db
            .observe_remote_list(NET, &sam, &device_list(&secret, &sam.address, 1))
            .await
            .unwrap()
    );
    let now = crate::history::now();
    let (id, signer) = keys::signing_key(&net.db, &net.config.federation, now)
        .await
        .unwrap();
    let sender = keys::published(&net.db, now)
        .await
        .unwrap()
        .into_iter()
        .find(|k| k.id == id)
        .unwrap();
    let receiver = keys::published(&org.db, now).await.unwrap();
    let make = |account: Account, version: u64, delivery: Id| {
        let message = Forwarded::Devices {
            list: device_list(&secret, &account.address, version),
            account,
        };
        let bytes = serde_json::to_vec(&message).unwrap();
        let request = Request {
            issuer: Issuance {
                domain: NET.into(),
                generation: sender.generation,
                key: id.clone(),
                at: now,
            },
            destination: ORG.into(),
            id: delivery,
            purpose: message.purpose(),
            body: Request::body(&bytes),
        };
        let header = Signed::sign(&request, &signer).unwrap();
        ControlPart {
            header,
            length: bytes.len() as u32,
            index: 0,
            bytes,
        }
    };
    let delivery = Id::fresh();
    let part = make(sam.clone(), 2, delivery);
    for _ in 0..2 {
        let mut follower = link(&net, ORG).await;
        say(
            &mut follower,
            &LinkFrame::ControlPart { part: part.clone() },
        )
        .await;
        let Some(LinkFrame::ControlReceipt { receipt }) = heard(&mut follower).await else {
            panic!("missing durable receipt")
        };
        assert!(receiver.iter().any(|k| {
            receipt
                .acknowledges(
                    &k.origin(ORG),
                    &sender.origin(NET),
                    &part.header,
                    crate::history::now(),
                )
                .is_some()
        }));
        assert!(
            !org.db
                .observe_remote_list(NET, &sam, &device_list(&secret, &sam.address, 1))
                .await
                .unwrap()
        );
    }
    // Same id with another body, a local name, and a different
    // domain all fail even with the link's real signing key.
    for (home, op) in [(NET, delivery), (ORG, Id::fresh()), (COM, Id::fresh())] {
        let mut follower = link(&net, ORG).await;
        let account = Account {
            address: hermod_proto::address_key("Sam", home),
            ..sam.clone()
        };
        say(
            &mut follower,
            &LinkFrame::ControlPart {
                part: make(account, 3, op),
            },
        )
        .await;
        assert_eq!(heard(&mut follower).await, None);
    }
    // A follower cannot send even a well-formed refresh instruction.
    use futures_util::SinkExt;
    let mut follower = link(&net, ORG).await;
    follower
        .send(tokio_tungstenite::tungstenite::Message::Text(
            r#"{"type":"due","due":"refresh"}"#.into(),
        ))
        .await
        .unwrap();
    assert_eq!(heard(&mut follower).await, None);
}

#[tokio::test]
async fn a_follower_is_held_to_its_limits_on_the_link() {
    let (org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.link_connections = 2;
        section.limits.link_requests_per_second = 1;
    })
    .await;
    let mut hostile = link(&net, ORG).await;
    let intro = |conn: u64, name: &str| LinkFrame::Conn {
        login: None,
        conn,
        account: hermod_proto::address_key(name, NET),
        challenge: vec![7u8; 32],
        hidden: false,
    };
    // Two connections at once, and no more.
    say(&mut hostile, &intro(1, "Sam")).await;
    say(&mut hostile, &intro(2, "Kim")).await;
    say(&mut hostile, &intro(3, "Ana")).await;
    assert_eq!(
        error(event(&mut hostile, 3).await),
        "Too many people from your server are connected there."
    );
    // One that went makes room for another.
    say(&mut hostile, &LinkFrame::Gone { conn: 2 }).await;
    say(&mut hostile, &intro(3, "Ana")).await;
    // Ten seconds' worth of requests at once, then it is told to slow
    // down. Each of these is refused for itself, which still counts.
    let leave = LinkFrame::Request {
        conn: 1,
        request: RoomRequest::Leave {
            room: RoomKey::random().id(),
        },
    };
    for _ in 0..10 {
        say(&mut hostile, &leave).await;
    }
    say(&mut hostile, &leave).await;
    assert_eq!(
        error(event(&mut hostile, 1).await),
        "Your server is sending too fast. Slow down."
    );
    // Each account on another server gets a number of its own here.
    eventually("the accounts are numbered", || async {
        let (sam, ana) = (
            hermod_proto::address_key("Sam", NET),
            hermod_proto::address_key("Ana", NET),
        );
        let sam = org.db.remote_member(&sam, 0, || false).await.unwrap();
        sam.is_some_and(|sam| sam > 0)
            && sam != org.db.remote_member(&ana, 0, || false).await.unwrap()
    })
    .await;

    // The link's upgrade must be signed like any request.
    let unsigned = reqwest::Client::new()
        .get(format!("{}/s2s/1/ws", org.base))
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header(
            "sec-websocket-key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(unsigned.status(), StatusCode::UNAUTHORIZED);
}

/// A login without a bound room session. Requests within the link
/// budgets must reach the host's session check.
fn unbound_login() -> Option<Box<hermod_proto::binding::RemoteLogin>> {
    use hermod_proto::binding::{Account, Id, RemoteLogin};
    Some(Box::new(RemoteLogin {
        account: Account {
            address: hermod_proto::address_key("Sam", NET),
            incarnation: Id::fresh(),
            identity: [6; 32],
        },
        device: "sam-device".into(),
    }))
}

/// Only the Hermod envelope is needed here. A hostile link sends no
/// valid device signature. Refusal before dispatch still has to name
/// the submitted bytes, including for two requests in the same room.
fn link_attempt() -> hermod_proto::binding::Attempt {
    use hermod_proto::binding::{Attempt, Group, Id, Operation};
    let room = RoomKey::random().id();
    let group = [room.as_bytes(), b"\0", &Id::fresh().0].concat();
    Attempt {
        group: Group {
            room,
            group,
            generation: 1,
        },
        operation: Operation::Create,
        base: 0,
        revision: 1,
        control_revision: 1,
        attempt: Id::fresh(),
    }
}

#[tokio::test]
async fn a_talk_request_refused_before_dispatch_identifies_the_room() {
    let (_org, net) = two(|_, _| {}).await;
    let mut peer = link(&net, ORG).await;
    let room = hermod_proto::room_id(&[7; 32]);
    // The connection has not yet opened at the host.
    say(
        &mut peer,
        &LinkFrame::Request {
            conn: 5,
            request: RoomRequest::TalkStart {
                room: room.clone(),
                note: Vec::new(),
                quality: hermod_proto::moderation::VoiceQuality::High,
                admin: None,
                owner: None,
            },
        },
    )
    .await;
    let denial = event(&mut peer, 5).await;
    let RoomEvent::Error {
        room: Some(id),
        request: Some(request),
        message,
    } = denial
    else {
        panic!("missing answer to the request to talk")
    };
    assert_eq!(id, room);
    assert_eq!(request, "talk_start");
    assert_eq!(message, "Open the conversation again.");
}

#[tokio::test]
async fn a_change_turned_away_on_the_link_identifies_the_exact_submission() {
    use hermod_proto::{
        binding::{Authorization, Id},
        proposed::Reason,
        wire::{Event, Mutation, Request},
    };
    let (_org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.link_requests_per_second = 1;
    })
    .await;
    let mut hostile = link(&net, ORG).await;
    let scope = link_attempt();
    let change = |conn, byte| {
        let mutation = Mutation {
            attempt: scope.clone(),
            signature: Authorization([0; 64]),
            body: vec![byte],
        };
        let digest = mutation.digest();
        (
            LinkFrame::Request {
                conn,
                request: RoomRequest::Group {
                    hub: Some(ORG.into()),
                    session: Some(Id::fresh()),
                    action: Box::new(Request::Submit { mutation }),
                },
            },
            digest,
        )
    };
    let refused = |event: RoomEvent, expected| {
        let RoomEvent::Group { hub: None, answer } = event else {
            panic!("missing response to submission")
        };
        assert!(
            matches!(*answer,Event::Refused{request,reason:Reason::Unavailable} if request==expected)
        );
    };
    let (unknown, first) = change(5, 0);
    say(&mut hostile, &unknown).await;
    refused(event(&mut hostile, 5).await, first);
    say(
        &mut hostile,
        &LinkFrame::Conn {
            login: unbound_login(),
            conn: 1,
            account: hermod_proto::address_key("Sam", NET),
            challenge: vec![7; 32],
            hidden: false,
        },
    )
    .await;
    // Exhaust the burst. An unbound request within budget reaches
    // the host's session check. The link rejects the excess itself.
    for n in 1..=16 {
        let (request, digest) = change(1, n);
        assert_ne!(digest, first);
        say(&mut hostile, &request).await;
        let reply = event(&mut hostile, 1).await;
        match reply {
            RoomEvent::Error { message, .. } => {
                assert_eq!(
                    message,
                    "That request needs a current device, channel and account."
                )
            }
            other => {
                assert!(n > 10);
                refused(other, digest);
                return;
            }
        }
    }
    panic!("submission budget was not enforced");
}

/// A group's ratchet tree on the link, for a device that joins with it,
/// counts against `tree_kilobytes_per_second` and not the link's bytes:
/// a tree near the largest is megabytes, more than ten seconds of the
/// link's bytes, and was refused for being too fast.
#[tokio::test]
async fn a_large_tree_on_the_link_counts_apart_from_its_bytes() {
    let (_org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.link_kilobytes_per_second = 1;
    })
    .await;
    let mut hostile = link(&net, ORG).await;
    say(
        &mut hostile,
        &LinkFrame::Conn {
            login: unbound_login(),
            conn: 1,
            account: hermod_proto::address_key("Sam", NET),
            challenge: vec![7u8; 32],
            hidden: false,
        },
    )
    .await;
    use hermod_proto::{
        TREE_PART,
        binding::Id,
        objects::{Manifest, Object, Part, Transfer},
        wire::Request,
    };
    let bytes = vec![23; 3 * TREE_PART];
    let manifest =
        Manifest::describe(link_attempt(), Transfer::Submit, Object::PublicTree, &bytes).unwrap();
    let session = Some(Id::fresh());
    for index in 0..manifest.count {
        let part = Part {
            manifest: manifest.clone(),
            index,
            bytes: vec![23; TREE_PART],
        };
        say(
            &mut hostile,
            &LinkFrame::Request {
                conn: 1,
                request: RoomRequest::Group {
                    hub: Some(ORG.into()),
                    session,
                    action: Box::new(Request::Upload { part }),
                },
            },
        )
        .await;
        // The session check, not the general byte budget, refuses it.
        assert_eq!(
            error(event(&mut hostile, 1).await),
            "That request needs a current device, channel and account."
        );
    }
}

#[tokio::test]
async fn a_long_voice_message_comes_in_parts_and_is_kept_whole() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let room = RoomKey::random().id();
    let at = crate::history::now();
    net.db.opened_hub_room(&room, ORG, at).await.unwrap();
    let deliver = |deliveries: Vec<Delivery>| {
        let org = &org;
        async move {
            let federation = org.federation().await;
            let answer: Result<DeliveriesAnswer, _> = federation
                .post(NET, "/deliver", &Deliveries { deliveries })
                .await;
            answer.map(|a| a.through).unwrap()
        }
    };
    // Five minutes at the highest quality in 10 ms packets: more than
    // one frame of the connection holds.
    let frames: Vec<Vec<u8>> = (0..30_000u32).map(|i| vec![i as u8; 105]).collect();
    let parts = hermod_proto::turn_parts(&frames);
    assert!(parts.len() > 2, "{} parts", parts.len());
    let part = |id: u64, seq: u64, n: usize| Delivery {
        id,
        room: room.clone(),
        at,
        item: DeliveryItem::Turn {
            seq,
            epoch: 1,
            millis: 300_000,
            note: b"kim's note".to_vec(),
            from: parts[n].0,
            frames: parts[n].1.to_vec(),
            more: n + 1 < parts.len(),
        },
    };
    let mut id = 0;
    // Every part but the last: nothing is kept yet.
    for n in 0..parts.len() - 1 {
        id += 1;
        deliver(vec![part(id, 1, n)]).await;
    }
    assert_eq!(net.db.hub_items(&room, ORG).await.unwrap(), 0);
    id += 1;
    deliver(vec![part(id, 1, parts.len() - 1)]).await;
    assert_eq!(net.db.hub_items(&room, ORG).await.unwrap(), 1);
    let key = crate::db::hub_key(&room, ORG);
    let own = net.db.seq_of_hub_item(&key, 1).await.unwrap().unwrap();
    let window = crate::db::Window {
        since: 0,
        count: u32::MAX,
    };
    let kept = net.db.turn(&key, own, window).await.unwrap().unwrap();
    assert_eq!(kept.frames, frames);

    // A voice message whose middle part never came is not kept.
    for n in (0..parts.len()).filter(|n| *n != 1) {
        id += 1;
        deliver(vec![part(id, 2, n)]).await;
    }
    assert_eq!(net.db.hub_items(&room, ORG).await.unwrap(), 1);
}

#[tokio::test]
async fn a_hub_delivers_only_into_rooms_this_servers_people_opened_there() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let opened = RoomKey::random().id();
    let never = RoomKey::random().id();
    let at = crate::history::now();
    // Someone on the second server opened one room at the first, and
    // another at a third server.
    let elsewhere = RoomKey::random().id();
    net.db.opened_hub_room(&opened, ORG, at).await.unwrap();
    net.db.opened_hub_room(&elsewhere, COM, at).await.unwrap();
    let message = |id: u64, room: &str, seq: u64, data: &[u8]| Delivery {
        id,
        room: room.into(),
        at,
        item: DeliveryItem::Message {
            seq,
            item: hermod_proto::HistoryItem {
                epoch: 0,
                data: data.to_vec(),
            },
            data: data.to_vec(),
        },
    };
    let deliver = |deliveries: Vec<Delivery>| {
        let org = &org;
        async move {
            let federation = org.federation().await;
            let answer: Result<DeliveriesAnswer, _> = federation
                .post(NET, "/deliver", &Deliveries { deliveries })
                .await;
            answer.map(|a| a.through)
        }
    };
    let kept = |room: &str, hub: &'static str| {
        let (net, room) = (&net, room.to_string());
        async move { net.db.hub_items(&room, hub).await.unwrap() }
    };

    // What it sends for a room nobody here opened there is taken off
    // its hands and dropped. So is a room that is another server's, a
    // message too long to be one, and a room id that is none.
    let through = deliver(vec![
        message(1, &never, 1, b"junk"),
        message(2, &elsewhere, 1, b"not its room"),
        message(3, &opened, 1, &vec![0u8; hermod_proto::MAX_MESSAGE + 1]),
        message(4, "../../etc/passwd", 1, b"junk"),
        message(5, &opened, 2, b"kept"),
    ])
    .await
    .unwrap();
    assert_eq!(through, 5);
    assert_eq!(kept(&never, ORG).await, 0);
    assert_eq!(kept(&elsewhere, ORG).await, 0);
    assert_eq!(kept(&elsewhere, COM).await, 0);
    assert_eq!(kept(&opened, ORG).await, 1);

    // Nothing is taken twice: neither a delivery sent again, nor an
    // item under a new delivery number.
    assert_eq!(
        deliver(vec![
            message(5, &opened, 2, b"kept"),
            message(4, &opened, 9, b"old")
        ])
        .await,
        Ok(5)
    );
    assert_eq!(deliver(vec![message(6, &opened, 2, b"kept")]).await, Ok(6));
    assert_eq!(kept(&opened, ORG).await, 1);
    // What the hub does not keep is not kept here either.
    assert_eq!(deliver(vec![message(7, &opened, 0, b"live")]).await, Ok(7));
    assert_eq!(kept(&opened, ORG).await, 1);

    // A gap that ends before it starts is no gap; a real one is noted,
    // and never reaches into the future.
    let gap = |id: u64, from: i64, to: i64| Delivery {
        id,
        room: opened.clone(),
        at,
        item: DeliveryItem::Gap { from, to },
    };
    deliver(vec![gap(8, at, at - 10), gap(9, at - 100, at + 100_000)])
        .await
        .unwrap();
    let gaps = net.db.hub_gaps(&opened, ORG, 0).await.unwrap();
    assert_eq!(gaps.len(), 1);
    assert!(gaps[0].0 == at - 100 && gaps[0].1 <= crate::history::now());
    // However many a hub notes, only the newest are kept.
    let many = (0..40).map(|n| {
        gap(
            1000 + n,
            at - 5000 + n as i64 * 10,
            at - 4995 + n as i64 * 10,
        )
    });
    deliver(many.collect()).await.unwrap();
    assert_eq!(net.db.hub_gaps(&opened, ORG, 0).await.unwrap().len(), 32);

    // More at once than a batch holds is refused.
    let many = (10..10 + MAX_DELIVERIES as u64 + 1)
        .map(|id| message(id, &opened, id, b"x"))
        .collect();
    assert!(matches!(
        deliver(many).await,
        Err(SendError::Refused { status: 400, .. })
    ));

    // The hub deletes an item by its own number for it, and closes the
    // room: nothing of it is kept here then.
    deliver(vec![Delivery {
        id: 2000,
        room: opened.clone(),
        at,
        item: DeliveryItem::Removed { seq: 2 },
    }])
    .await
    .unwrap();
    assert_eq!(kept(&opened, ORG).await, 0);
    deliver(vec![
        message(2001, &opened, 3, b"again"),
        Delivery {
            id: 2002,
            room: opened.clone(),
            at,
            item: DeliveryItem::Closed,
        },
        message(2003, &opened, 4, b"after it closed"),
    ])
    .await
    .unwrap();
    assert_eq!(kept(&opened, ORG).await, 0);
    assert!(!net.db.is_hub_room(&opened, ORG, 0).await.unwrap());
}

#[tokio::test]
async fn a_hub_delivers_no_more_in_a_minute_than_it_may() {
    let (org, net) = two(|_, section| section.limits.hub_deliveries_per_minute = 3).await;
    let room = RoomKey::random().id();
    let at = crate::history::now();
    net.db.opened_hub_room(&room, ORG, at).await.unwrap();
    let deliver = |ids: std::ops::Range<u64>| {
        let (org, room) = (&org, room.clone());
        async move {
            let deliveries = ids
                .map(|id| Delivery {
                    id,
                    room: room.clone(),
                    at,
                    item: DeliveryItem::Message {
                        seq: id,
                        item: hermod_proto::HistoryItem {
                            epoch: 0,
                            data: b"hello".to_vec(),
                        },
                        data: b"hello".to_vec(),
                    },
                })
                .collect();
            let federation = org.federation().await;
            let answer: DeliveriesAnswer = federation
                .post(NET, "/deliver", &Deliveries { deliveries })
                .await
                .unwrap();
            answer.through
        }
    };
    // Three are taken. The answer says so, and the rest stays with the
    // hub, which sends it again later.
    assert_eq!(deliver(1..6).await, 3);
    assert_eq!(net.db.hub_items(&room, ORG).await.unwrap(), 3);
    assert_eq!(net.db.delivered_through(ORG).await.unwrap(), 3);
    // Sending the rest again at once changes nothing.
    assert_eq!(deliver(4..6).await, 3);
    assert_eq!(net.db.hub_items(&room, ORG).await.unwrap(), 3);
}

/// What a hub posts counts against `hub_kilobytes_per_second` as what
/// it sends on its link does: a batch over it is not taken, and the
/// hub is told when to send it again.
#[tokio::test]
async fn a_hub_posts_no_more_bytes_than_it_may() {
    let (org, net) = two(|_, section| section.limits.hub_kilobytes_per_second = 1).await;
    let room = RoomKey::random().id();
    let at = crate::history::now();
    net.db.opened_hub_room(&room, ORG, at).await.unwrap();
    let deliver = |id: u64| {
        let (org, room) = (&org, room.clone());
        async move {
            let deliveries = vec![Delivery {
                id,
                room,
                at,
                item: DeliveryItem::Message {
                    seq: id,
                    item: hermod_proto::HistoryItem {
                        epoch: 0,
                        data: vec![7; 4096],
                    },
                    data: vec![7; 4096],
                },
            }];
            let federation = org.federation().await;
            federation
                .post::<_, DeliveriesAnswer>(NET, "/deliver", &Deliveries { deliveries })
                .await
        }
    };
    // Ten seconds' worth at once is the most: the first batch is
    // within it, and the second, right behind it, is over.
    assert_eq!(deliver(1).await.unwrap().through, 1);
    assert!(
        matches!(deliver(2).await, Err(SendError::Busy { seconds, .. }) if seconds >= 1),
        "a batch over the limit was taken"
    );
    assert_eq!(net.db.hub_items(&room, ORG).await.unwrap(), 1);
    assert_eq!(net.db.delivered_through(ORG).await.unwrap(), 1);
}

#[tokio::test]
async fn what_waits_too_long_for_a_follower_is_dropped_and_noted() {
    let db = Db::open_in_memory().await.unwrap();
    let now = crate::history::now();
    let gap = |from: i64, to: i64| serde_json::to_vec(&DeliveryItem::Gap { from, to }).unwrap();
    let domains = [NET.to_string()];
    let queue = |room: &'static str, at: i64, size: usize| {
        let (db, domains) = (&db, &domains);
        async move {
            db.queue_delivery(domains, room, at, &vec![b'x'; size])
                .await
                .unwrap()
        }
    };
    // Two rooms: one with items a day old and newer, one with newer
    // ones only.
    queue("a", now - 90_000, 10).await;
    queue("a", now - 87_000, 10).await;
    queue("b", now - 50, 10).await;
    queue("a", now - 40, 10).await;
    // Nothing is dropped while it is young and small enough.
    assert_eq!(
        db.expire_deliveries(NET, now - 100_000, 1000, gap)
            .await
            .unwrap(),
        0
    );
    // What is older than a day goes, with one note of the gap for its
    // room, from the first to the last item dropped.
    assert_eq!(
        db.expire_deliveries(NET, now - 86_400, 1000, gap)
            .await
            .unwrap(),
        2
    );
    let waiting = db.waiting_deliveries(NET, 10).await.unwrap();
    let rooms: Vec<&str> = waiting.iter().map(|w| w.room.as_str()).collect();
    assert_eq!(rooms, ["b", "a", "a"]);
    assert_eq!(
        serde_json::from_slice::<DeliveryItem>(&waiting[2].item).unwrap(),
        DeliveryItem::Gap {
            from: now - 90_000,
            to: now - 87_000
        }
    );
    // Over the size cap, the oldest go until what is left fits. The
    // note of a gap is never dropped for size.
    assert_eq!(
        db.expire_deliveries(NET, now - 86_400, 10, gap)
            .await
            .unwrap(),
        1
    );
    let waiting = db.waiting_deliveries(NET, 10).await.unwrap();
    let rooms: Vec<&str> = waiting.iter().map(|w| w.room.as_str()).collect();
    assert_eq!(rooms, ["a", "a", "b"]);
    // The follower has everything up to a number: that much is deleted.
    db.delivered(NET, waiting[1].id).await.unwrap();
    assert_eq!(db.deliveries_waiting(NET).await.unwrap().0, 1);
}

#[tokio::test]
async fn a_hub_whose_numbers_fell_behind_still_delivers() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let room = RoomKey::random().id();
    let at = crate::history::now();
    net.db.opened_hub_room(&room, ORG, at).await.unwrap();
    let message = |seq: u64, data: &[u8]| {
        serde_json::to_vec(&DeliveryItem::Message {
            seq,
            item: hermod_proto::HistoryItem {
                epoch: 0,
                data: data.to_vec(),
            },
            data: data.to_vec(),
        })
        .unwrap()
    };
    let queue = |seq: u64, data: &'static [u8]| {
        let (org, room) = (&org, room.clone());
        async move {
            org.db
                .queue_delivery(&[NET.to_string()], &room, at, &message(seq, data))
                .await
                .unwrap()
        }
    };
    let since = |through: u64| {
        let net = &net;
        async move {
            let federation = net.federation().await;
            let said: Result<serde_json::Value, _> = federation
                .post(ORG, "/since", &DeliveriesAnswer { through })
                .await;
            said
        }
    };
    let kept = || async { net.db.hub_items(&room, ORG).await.unwrap() };

    // A hub numbers from the time it started, in microseconds: a
    // database made anew, or put back from a backup, does not count
    // from 1 again, below what its followers have taken.
    let started = org.db.newest_delivery().await.unwrap();
    assert!(started > 1_700_000_000_000_000, "{started}");
    queue(1, b"one").await;
    assert!(org.db.waiting_deliveries(NET, 10).await.unwrap()[0].id > started);
    // Starting again never lowers the numbers.
    org.db.number_deliveries_from(5).await.unwrap();
    assert!(org.db.newest_delivery().await.unwrap() > started);

    // The follower took deliveries under numbers past the hub's, as it
    // would if the hub's clock were behind when its database was put
    // back. It says so when it is back: what waits is numbered anew,
    // not deleted as delivered, and arrives.
    let ahead = org.db.newest_delivery().await.unwrap() + 10_000_000;
    net.db.set_delivered_through(ORG, ahead).await.unwrap();
    since(ahead).await.unwrap();
    eventually("the message arrives under a new number", || async {
        kept().await == 1
    })
    .await;
    // The follower keeps the item first and writes down how far it has
    // taken deliveries after it, so the number follows a moment later.
    eventually("the follower counts from the new number", || async {
        net.db.delivered_through(ORG).await.unwrap() > ahead
    })
    .await;
    eventually("the hub knows it arrived", || async {
        org.db.waiting_deliveries(NET, 10).await.unwrap().is_empty()
    })
    .await;

    // The same when the hub only learns it from the answer to a batch:
    // the follower dropped the batch as old, and gets it again.
    let ahead = org.db.newest_delivery().await.unwrap() + 10_000_000;
    net.db.set_delivered_through(ORG, ahead).await.unwrap();
    queue(2, b"two").await;
    queue(3, b"three").await;
    since(0).await.unwrap();
    eventually("the batch arrives under new numbers", || async {
        kept().await == 3
    })
    .await;
    eventually("the follower counts from the new numbers", || async {
        net.db.delivered_through(ORG).await.unwrap() > ahead + 1
    })
    .await;

    // A follower cannot push the numbers to their end: one that says
    // it has deliveries from the future is not believed, and what
    // waits for it stays.
    queue(4, b"four").await;
    let before = org.db.newest_delivery().await.unwrap();
    assert!(since(u64::MAX / 4).await.is_err());
    assert_eq!(org.db.newest_delivery().await.unwrap(), before);
    assert_eq!(org.db.waiting_deliveries(NET, 10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn deliveries_are_numbered_anew_in_order_and_only_for_one_server() {
    let db = Db::open_in_memory().await.unwrap();
    let now = crate::history::now();
    let to = |domain: &str| [domain.to_string()];
    let waiting = |domain: &'static str| {
        let db = &db;
        async move { db.waiting_deliveries(domain, 10).await.unwrap() }
    };
    db.queue_delivery(&to(NET), "a", now, b"1").await.unwrap();
    db.queue_delivery(&to(COM), "a", now, b"2").await.unwrap();
    db.queue_delivery(&to(NET), "b", now, b"3").await.unwrap();
    db.queue_delivery(&to(NET), "b", now, b"4").await.unwrap();
    let theirs = waiting(COM).await[0].id;
    let first = waiting(NET).await;
    // The first was handed over, and the follower has it: deleted.
    // Nothing else is touched while it says no more than that.
    db.sending_deliveries(NET, first[0].id).await.unwrap();
    assert_eq!(
        db.settle_deliveries(NET, first[0].id, None).await.unwrap(),
        (1, 0)
    );
    // It says it has deliveries past the next, which it was never
    // handed: that one did not arrive. It and everything after it are
    // numbered anew, in the order they came, past what it has.
    assert_eq!(
        db.settle_deliveries(NET, first[1].id, None).await.unwrap(),
        (0, 2)
    );
    let anew = waiting(NET).await;
    let items: Vec<&[u8]> = anew.iter().map(|w| w.item.as_slice()).collect();
    assert_eq!(items, [b"3", b"4"]);
    assert!(anew[0].id > first[2].id && anew[1].id > anew[0].id);
    // Far past: numbers start there.
    assert_eq!(
        db.settle_deliveries(NET, 1_000_000, None).await.unwrap(),
        (0, 2)
    );
    let anew = waiting(NET).await;
    assert!(anew[0].id > 1_000_000 && anew[1].id > anew[0].id);
    // Handed over and not answered for, then answered for as past all
    // of it with what was handed over before: numbered anew, not
    // deleted.
    db.sending_deliveries(NET, anew[1].id).await.unwrap();
    assert_eq!(
        db.settle_deliveries(NET, 2_000_000, Some(first[0].id))
            .await
            .unwrap(),
        (0, 2)
    );
    assert_eq!(db.deliveries_sent(NET).await.unwrap(), first[0].id);
    assert!(waiting(NET).await[0].id > 2_000_000);
    // Another server's wait under the numbers they had.
    assert_eq!(waiting(COM).await[0].id, theirs);
    // What comes after is numbered past all of it.
    db.queue_delivery(&to(COM), "a", now, b"5").await.unwrap();
    assert!(waiting(COM).await[1].id > waiting(NET).await[1].id);
}

#[tokio::test]
async fn a_hub_put_back_from_a_copy_loses_nothing_that_waits_for_its_followers() {
    // The hub's database was put back, and the numbers it gave before
    // were ahead of its clock. Two servers follow a room there; each
    // has deliveries numbered past the hub's, one further than the
    // other. What waited for them when the hub starts again is under
    // numbers they have passed.
    let (org, net, com) = (place().await, place().await, place().await);
    let org_config = config(ORG, &org.base, &[(NET, &net.base), (COM, &com.base)]);
    let net_config = config(NET, &net.base, &[(ORG, &org.base)]);
    let com_config = config(COM, &com.base, &[(ORG, &org.base)]);
    let net = serve(NET, net, net_config).await;
    let com = serve(COM, com, com_config).await;
    let room = RoomKey::random().id();
    let at = crate::history::now();
    let floor = super::host::delivery_floor();
    let (net_has, com_has) = (floor + 20_000_000, floor + 10_000_000);
    for (server, has) in [(&net, net_has), (&com, com_has)] {
        server.db.opened_hub_room(&room, ORG, at).await.unwrap();
        server.db.set_delivered_through(ORG, has).await.unwrap();
    }
    let message = |seq: u64, data: &[u8]| {
        serde_json::to_vec(&DeliveryItem::Message {
            seq,
            item: hermod_proto::HistoryItem {
                epoch: 0,
                data: data.to_vec(),
            },
            data: data.to_vec(),
        })
        .unwrap()
    };
    let db = Db::open_in_memory().await.unwrap();
    db.number_deliveries_from(floor).await.unwrap();
    let both = [NET.to_string(), COM.to_string()];
    db.queue_delivery(&both, &room, at, &message(1, b"one"))
        .await
        .unwrap();
    // The numbers were since raised past what the first follower has,
    // as they are when that one is found to be ahead, and more came for
    // the second: under a number it has not passed, behind one it has.
    db.number_deliveries_from(net_has + 1).await.unwrap();
    db.queue_delivery(&[COM.to_string()], &room, at, &message(2, b"two"))
        .await
        .unwrap();
    let org = serve_db(ORG, org, org_config, db).await;

    // Each gets everything, in order, and the hub knows it.
    let key = crate::db::hub_key(&room, ORG);
    eventually("both followers have what waited", || async {
        net.db.hub_items(&room, ORG).await.unwrap() == 1
            && com.db.hub_items(&room, ORG).await.unwrap() == 2
    })
    .await;
    let one = com.db.seq_of_hub_item(&key, 1).await.unwrap().unwrap();
    let two = com.db.seq_of_hub_item(&key, 2).await.unwrap().unwrap();
    assert!(one < two, "kept out of order: {one} and {two}");
    eventually("the hub knows it arrived", || async {
        org.db.deliveries_waiting(NET).await.unwrap().0 == 0
            && org.db.deliveries_waiting(COM).await.unwrap().0 == 0
    })
    .await;
}

/// A server says someone talks in a room: only the server that hosts a
/// room wakes the devices that watch it, and whatever it names, it is
/// answered the same.
#[tokio::test]
async fn a_wake_is_taken_only_from_the_server_that_hosts_the_room() {
    use hermod_proto::federation::Wake;
    use web_push_native::p256;
    use web_push_native::p256::elliptic_curve::sec1::ToSec1Point;

    let (org_place, net_place) = (place().await, place().await);
    let mut org_config = config(ORG, &org_place.base, &[(NET, &net_place.base)]);
    let mut net_config = config(NET, &net_place.base, &[(ORG, &org_place.base)]);
    for config in [&mut org_config, &mut net_config] {
        config.federation.limits.new_peer_percent = 100;
        config.push_allow_local = true;
    }
    let org = serve(ORG, org_place, org_config).await;
    let net = serve(NET, net_place, net_config).await;

    // A push service, and a device on the second server that watches
    // two rooms through it: one the first server hosts, and one a third
    // server hosts.
    let (tx, mut pushed) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let app = axum::Router::new().route(
        "/up/{id}",
        axum::routing::post(move |body: Bytes| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body.to_vec());
                StatusCode::CREATED
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/up/sam", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
    let p256dh = secret.public_key().to_sec1_point(false);
    let auth = [9u8; 16];
    let theirs = RoomKey::random().id();
    let elsewhere = RoomKey::random().id();
    let never = RoomKey::random().id();
    let at = crate::history::now();
    for (room, hub) in [(&theirs, ORG), (&elsewhere, COM)] {
        net.db.opened_hub_room(room, hub, at).await.unwrap();
        assert!(
            net.db
                .watch_hub_room(room, hub, "watch-1", &endpoint, (p256dh.as_bytes(), &auth))
                .await
                .unwrap()
        );
    }

    let federation = org.federation().await;
    let wake = |room: &str| {
        let (federation, room) = (federation.clone(), room.to_string());
        async move {
            federation
                .post::<_, serde_json::Value>(NET, "/wake", &Wake { room })
                .await
                .unwrap()
        }
    };
    let quiet = |pushed: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>| {
        let got = pushed.try_recv();
        assert!(got.is_err(), "a device was woken");
    };

    // For a room another server hosts, one nobody here opened, and
    // what is no room at all, it is answered as for any room, and
    // nobody is woken.
    for room in [elsewhere.as_str(), never.as_str(), "../../etc/passwd", ""] {
        assert_eq!(wake(room).await, serde_json::json!({}));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    quiet(&mut pushed);

    // For its own room the device is woken, and told the room and
    // nothing else.
    assert_eq!(wake(&theirs).await, serde_json::json!({}));
    let body = tokio::time::timeout(Duration::from_secs(10), pushed.recv())
        .await
        .expect("no push arrived")
        .unwrap();
    let plain = web_push_native::decrypt(body, &secret, &auth).unwrap();
    assert_eq!(
        serde_json::from_slice::<hermod_proto::PushEvent>(&plain).unwrap(),
        hermod_proto::PushEvent::Talk {
            room: theirs.clone()
        }
    );

    // Said again at once, it wakes nobody: a hub cannot make a server
    // push as often as it likes.
    for _ in 0..5 {
        assert_eq!(wake(&theirs).await, serde_json::json!({}));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    quiet(&mut pushed);
}

#[tokio::test]
async fn a_server_that_keeps_sending_past_its_limits_loses_its_link() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    // One kilobyte a second, ten seconds' worth at once.
    let (_org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.link_kilobytes_per_second = 1;
    })
    .await;
    let mut hostile = link(&net, ORG).await;
    say(
        &mut hostile,
        &LinkFrame::Conn {
            login: None,
            conn: 1,
            account: hermod_proto::address_key("Sam", NET),
            challenge: vec![7u8; 32],
            hidden: false,
        },
    )
    .await;
    // Audio counts against the same bytes, on the voice link: three
    // frames of 4,000 bytes, too large for datagrams and so sent on its
    // stream, are more than it may send at once. The last is dropped
    // without a word, as audio is.
    let mut voice = voice_link(&net, ORG).await;
    for _ in 0..3 {
        let framed = hermod_proto::federation::link_audio_up(1, &[0u8; 4000]);
        voice.out.send(Bytes::from(framed)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Requests use up what is left (each of these is refused for
    // itself, which still counts), and then they are refused for the
    // limit and their device is told.
    let leave = serde_json::to_string(&LinkFrame::Request {
        conn: 1,
        request: RoomRequest::Nudge {
            room: RoomKey::random().id(),
            admin: None,
            data: vec![1],
        },
    })
    .unwrap();
    let mut asked = 0;
    loop {
        hostile
            .send(Message::Text(leave.clone().into()))
            .await
            .unwrap();
        match event(&mut hostile, 1).await {
            RoomEvent::Error { message, .. } if message == "Open the conversation first." => {}
            refused => {
                assert_eq!(
                    error(refused),
                    "Your server is sending too fast. Slow down."
                );
                break;
            }
        }
        asked += 1;
        assert!(asked < 100, "the link's bytes are not limited");
    }
    // It keeps at it, and the link is closed.
    for _ in 0..super::host::LINK_STRIKES + 100 {
        if hostile
            .send(Message::Text(leave.clone().into()))
            .await
            .is_err()
        {
            break;
        }
    }
    while heard(&mut hostile).await.is_some() {}
    // It may not open another for a while, and is told for how long.
    match net.federation().await.open_link(ORG).await {
        Err(SendError::Busy { domain, seconds }) => {
            assert_eq!(domain, ORG);
            assert!((1..=300).contains(&seconds), "{seconds}");
        }
        other => panic!("a new link was not refused: {:?}", other.map(|_| ())),
    }
    // Its voice link went with it, and it gets no ticket for another.
    assert!(
        tokio::time::timeout(Duration::from_secs(5), voice.conn.closed())
            .await
            .is_ok(),
        "the voice link stayed open"
    );
    let again = super::voice::dial(&*net.federation().await, ORG).await;
    assert!(again.is_err(), "a new voice link was not refused");
}

#[tokio::test]
async fn an_account_the_operator_cut_off_leaves_no_notes_and_opens_no_rooms() {
    let (org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.notes_per_sender_per_minute = 1000;
        section.limits.notes_per_minute = 1000;
    })
    .await;
    let (kim, _) = account(&org, "Kim", 1).await;
    let key = RoomKey::random();
    started(&org, &key).await;
    let challenge = vec![7u8; 32];
    let sam = hermod_proto::address_key("Sam", NET);
    let ana = hermod_proto::address_key("Ana", NET);
    let intro = |conn: u64, account: &str| LinkFrame::Conn {
        login: None,
        conn,
        account: account.into(),
        challenge: challenge.clone(),
        hidden: false,
    };
    let open = |conn: u64, account: &str| {
        let at = clock();
        LinkFrame::Request {
            conn,
            request: RoomRequest::Open {
                room: key.id(),
                hub: Some(ORG.into()),
                at: Some(at),
                auth_key: key.auth_key(),
                proof: key.prove_remote(&challenge, ORG, account, at),
                watch: None,
                accept: None,
                keep: None,
            },
        }
    };
    let note = |from: &str| Note {
        to: "kim".into(),
        from: from.into(),
        data: vec![0; hermod_proto::MAX_NOTE],
    };
    let waiting = || async { org.db.inbox(kim).await.unwrap().len() };

    // Both are in a room this server hosts.
    let mut follower = link(&net, ORG).await;
    let mut subscriptions = Vec::new();
    for (conn, account) in [(1, &sam), (2, &ana)] {
        say(&mut follower, &intro(conn, account)).await;
        say(&mut follower, &open(conn, account)).await;
        subscriptions.push(
            event_for(&mut follower, conn, |e| match e {
                RoomEvent::Opened { sub, .. } => Some(sub),
                _ => None,
            })
            .await,
        );
    }
    let failed = |e: RoomEvent| match e {
        RoomEvent::Error { message, .. } => Some(message),
        _ => None,
    };

    // Any spelling of the address cuts the account off.
    assert!(
        org.db
            .set_federation_account_blocked(&sam, true)
            .await
            .unwrap()
    );
    assert!(
        org.federation()
            .await
            .blocks_account(&format!("SAM@{}", NET.to_uppercase()))
    );
    // Within moments the running server reads its lists again. From
    // then on the account's note is answered like one that was left,
    // and dropped. The rest of its server is not affected.
    let mut kept = 0;
    let mut dropped = false;
    for _ in 0..200 {
        assert_eq!(
            signed_post(&net, &org, "/inbox", &note(&format!("Sam@{NET}")))
                .await
                .0,
            StatusCode::OK
        );
        let now = waiting().await;
        if now == kept {
            dropped = true;
            break;
        }
        kept = now;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(dropped, "the account's notes are still kept");
    assert_eq!(
        signed_post(&net, &org, "/inbox", &note(&ana)).await.0,
        StatusCode::OK
    );
    assert_eq!(waiting().await, kept + 1);

    // Its device leaves the room at the next thing its server says, and
    // is told why. The other stays.
    let cut_off = format!("{ORG} has blocked your account.");
    say(&mut follower, &intro(3, &sam)).await;
    assert_eq!(event_for(&mut follower, 1, failed).await, cut_off);
    assert_eq!(event_for(&mut follower, 3, failed).await, cut_off);
    say(&mut follower, &open(1, &sam)).await;
    assert_eq!(
        event_for(&mut follower, 1, failed).await,
        "Open the conversation again."
    );

    // Let back, it opens the room again.
    org.db
        .set_federation_account_blocked(&sam, false)
        .await
        .unwrap();
    let mut conn = 4;
    loop {
        say(&mut follower, &intro(conn, &sam)).await;
        say(&mut follower, &open(conn, &sam)).await;
        let opened = event_for(&mut follower, conn, |e| match e {
            RoomEvent::Opened { others, .. } => {
                // Ana remained subscribed under her original number.
                assert_eq!(others, [subscriptions[1]]);
                Some(true)
            }
            RoomEvent::Error { .. } => Some(false),
            _ => None,
        })
        .await;
        if opened {
            break;
        }
        conn += 1;
        assert!(conn < 200, "the account is still cut off");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn blocking_a_server_closes_its_link_and_drops_what_waited_for_it() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let key = RoomKey::random();
    started(&org, &key).await;
    let challenge = vec![7u8; 32];
    let sam = hermod_proto::address_key("Sam", NET);
    let mut follower = link(&net, ORG).await;
    say(
        &mut follower,
        &LinkFrame::Conn {
            login: None,
            conn: 1,
            account: sam.clone(),
            challenge: challenge.clone(),
            hidden: false,
        },
    )
    .await;
    let at = clock();
    say(
        &mut follower,
        &LinkFrame::Request {
            conn: 1,
            request: RoomRequest::Open {
                room: key.id(),
                hub: Some(ORG.into()),
                at: Some(at),
                auth_key: key.auth_key(),
                proof: key.prove_remote(&challenge, ORG, &sam, at),
                watch: None,
                accept: None,
                keep: None,
            },
        },
    )
    .await;
    assert!(matches!(
        event(&mut follower, 1).await,
        RoomEvent::Opened { .. }
    ));
    // Its server follows the room now, and something waits for it.
    assert_eq!(
        org.db.room_followers(&key.id()).await.unwrap(),
        [NET.to_string()]
    );
    org.db
        .queue_delivery(&[NET.to_string()], &key.id(), crate::history::now(), b"x")
        .await
        .unwrap();

    org.db.set_federation_policy(NET, true).await.unwrap();
    // The link closes, nothing waits for the server any more, and it
    // follows nothing.
    eventually("the link closed", || async {
        org.federation().await.ping(NET).await.is_err()
    })
    .await;
    assert_eq!(heard(&mut follower).await, None);
    eventually("what waited is dropped", || async {
        org.db.deliveries_waiting(NET).await.unwrap().0 == 0
            && org.db.room_followers(&key.id()).await.unwrap().is_empty()
    })
    .await;
    // A new link is refused before anything is said on it.
    let again = net.federation().await.open_link(ORG).await;
    assert!(matches!(again, Err(SendError::Refused { status: 403, .. })));
}

/// Opens a voice link from `from` to `to`, as `from`'s server would:
/// the test then sends on it whatever a faulty or hostile follower
/// might.
async fn voice_link(from: &Server, to: &str) -> super::voice::Dialed {
    super::voice::dial(&*from.federation().await, to)
        .await
        .unwrap()
}

/// Sends an audio frame up the voice link as connection `conn`'s.
fn say_audio(voice: &super::voice::Dialed, conn: u64, seq: u32, fill: u8) {
    let frame = hermod_proto::AudioUp {
        seq,
        payload: vec![fill; 20],
    }
    .encode();
    let framed = hermod_proto::federation::link_audio_up(conn, &frame);
    voice.conn.send_datagram(framed.into()).unwrap();
}

/// The next frame of the hub's that `pick` takes; the others are
/// dropped.
async fn hears<T>(link: &mut Link, mut pick: impl FnMut(LinkFrame) -> Option<T>) -> T {
    loop {
        let frame = heard(link).await.expect("the hub closed the link");
        if let Some(found) = pick(frame) {
            return found;
        }
    }
}

mod speaking;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_is_held_to_the_floor_and_the_frame_rate() {
    let speaking::Speaking {
        link: mut hostile,
        voice,
        room,
        _org,
        _net,
    } = speaking::connected().await.unwrap();

    // Audio before anyone has the floor goes nowhere.
    say_audio(&voice, 2, 0, 9);
    // The first connection takes the floor. The other is told, on the
    // same link.
    say(
        &mut hostile,
        &LinkFrame::Request {
            conn: 1,
            request: RoomRequest::TalkStart {
                room: room.clone(),
                note: b"sam's note".to_vec(),
                quality: hermod_proto::moderation::VoiceQuality::High,
                admin: None,
                owner: None,
            },
        },
    )
    .await;
    hears(&mut hostile, |frame| {
        matches!(
            frame,
            LinkFrame::Events {
                event: RoomEvent::TalkGranted { .. },
                ..
            }
        )
        .then_some(())
    })
    .await;

    // A signature that is not one of a channel's staff takes the floor
    // from nobody.
    say(
        &mut hostile,
        &LinkFrame::Request {
            conn: 2,
            request: RoomRequest::TalkStart {
                room: room.clone(),
                note: b"note".to_vec(),
                quality: hermod_proto::moderation::VoiceQuality::High,
                admin: Some(vec![7; 72]),
                owner: None,
            },
        },
    )
    .await;
    hears(&mut hostile, |frame| match frame {
        LinkFrame::Events {
            to,
            event: RoomEvent::Busy { .. },
        } if to == [2] => Some(()),
        _ => None,
    })
    .await;

    // Its audio is taken. What the follower sends as the connection
    // that does not hold the floor, as one it never named, or as no
    // frame at all, is dropped.
    for seq in 0..5 {
        say_audio(&voice, 1, seq, 1);
        // One datagram to a packet, so they arrive in this order.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    say_audio(&voice, 2, 5, 9);
    say_audio(&voice, 77, 6, 9);
    voice
        .conn
        .send_datagram(Bytes::from_static(&[1, 2, 3]))
        .unwrap();
    // More than anyone talks is cut to what one device may send.
    for seq in 0..600 {
        say_audio(&voice, 1, 100 + seq, 2);
        if seq % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    say(
        &mut hostile,
        &LinkFrame::TalkEnd {
            conn: 1,
            frames: 605,
        },
    )
    .await;

    // The hub kept the turn, and sends it to the follower as a
    // delivery: it shows what the hub took. Nothing of the turn's audio
    // came back down the talker's own link (`heard` would have ended).
    // Before its first batch the hub asks which deliveries the follower
    // has, with an empty one, and sends nothing until it is answered.
    let frames = loop {
        let Some(LinkFrame::Deliver { deliveries }) = heard(&mut hostile).await else {
            continue;
        };
        if deliveries.is_empty() {
            say(&mut hostile, &LinkFrame::Delivered { through: 0 }).await;
            continue;
        }
        let turn = deliveries.into_iter().find_map(|d| match d.item {
            DeliveryItem::Turn { frames, note, .. } => {
                assert_eq!(note, b"sam's note");
                Some(frames)
            }
            _ => None,
        });
        if let Some(frames) = turn {
            break frames;
        }
    };
    assert_eq!(frames[..5], vec![vec![1u8; 20]; 5]);
    assert!(frames.iter().all(|f| f != &vec![9u8; 20]));
    assert!(
        frames.len() >= 100 && frames.len() < 400,
        "{} frames were taken",
        frames.len()
    );
}

/// Two devices of a follower's in a room at the hub, on a link and a
/// voice link the test holds: the first has the floor, the second
/// listens.
async fn one_talking() -> speaking::Speaking {
    let mut peers = speaking::connected().await.unwrap();
    let room = peers.room.clone();
    let link = &mut peers.link;
    say(
        link,
        &LinkFrame::Request {
            conn: 1,
            request: RoomRequest::TalkStart {
                room,
                note: b"note".to_vec(),
                quality: hermod_proto::moderation::VoiceQuality::High,
                admin: None,
                owner: None,
            },
        },
    )
    .await;
    hears(link, |frame| {
        matches!(
            frame,
            LinkFrame::Events {
                event: RoomEvent::TalkGranted { .. },
                ..
            }
        )
        .then_some(())
    })
    .await;
    peers
}

/// The frames of the next turn the hub keeps, as its delivery to the
/// follower shows them.
async fn kept_frames(link: &mut Link) -> Vec<Vec<u8>> {
    loop {
        let Some(LinkFrame::Deliver { deliveries }) = heard(link).await else {
            continue;
        };
        if deliveries.is_empty() {
            say(link, &LinkFrame::Delivered { through: 0 }).await;
            continue;
        }
        let turn = deliveries.into_iter().find_map(|d| match d.item {
            DeliveryItem::Turn { frames, .. } => Some(frames),
            _ => None,
        });
        if let Some(frames) = turn {
            return frames;
        }
    }
}

/// A follower's `talk_end` and the turn's audio come on two
/// connections, and the end can come first: the hub waits for as many
/// frames as the follower says it sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hub_waits_for_the_frames_a_talk_end_says_were_sent() {
    let speaking::Speaking {
        mut link,
        voice,
        _org,
        _net,
        ..
    } = one_talking().await;
    say_audio(&voice, 1, 0, 1);
    // Long enough to be kept.
    tokio::time::sleep(Duration::from_millis(600)).await;
    // The end comes before the last three frames.
    say(&mut link, &LinkFrame::TalkEnd { conn: 1, frames: 4 }).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    for seq in 1..4 {
        say_audio(&voice, 1, seq, 1);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(kept_frames(&mut link).await, vec![vec![1u8; 20]; 4]);
}

/// A frame lost on the way never comes: the turn ends all the same,
/// [`TALK_END_WAIT_MS`] after the follower let go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_talk_end_whose_frames_never_come_ends_the_turn_soon() {
    let speaking::Speaking {
        mut link,
        voice,
        _org,
        _net,
        ..
    } = one_talking().await;
    say_audio(&voice, 1, 0, 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let let_go = std::time::Instant::now();
    say(&mut link, &LinkFrame::TalkEnd { conn: 1, frames: 4 }).await;
    hears(&mut link, |frame| {
        matches!(frame, LinkFrame::Events { to, event: RoomEvent::TalkEnded { .. } } if to.contains(&2))
            .then_some(())
    })
    .await;
    let waited = let_go.elapsed();
    let most = Duration::from_millis(hermod_proto::federation::TALK_END_WAIT_MS);
    assert!(
        waited >= most - Duration::from_millis(20) && waited < most * 4,
        "the turn ended {waited:?} after the follower let go"
    );
}

/// The end of a turn says how many frames it had: a device's own
/// `talk_end`, passed on as a request, closes the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_talk_end_request_on_the_link_closes_it() {
    let speaking::Speaking {
        mut link,
        voice: _voice,
        _org,
        _net,
        ..
    } = one_talking().await;
    say(
        &mut link,
        &LinkFrame::Request {
            conn: 1,
            request: RoomRequest::TalkEnd,
        },
    )
    .await;
    while heard(&mut link).await.is_some() {}
}

/// Why the hub closed a voice link.
async fn voice_closed(voice: &super::voice::Dialed) -> String {
    let closed = tokio::time::timeout(Duration::from_secs(5), voice.conn.closed())
        .await
        .expect("the voice link stayed open");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            String::from_utf8_lossy(&close.reason).into_owned()
        }
        other => panic!("not closed by the hub: {other}"),
    }
}

#[tokio::test]
async fn a_voice_link_opens_only_with_a_ticket_the_hub_gave() {
    use futures_util::{SinkExt, StreamExt};
    use hermod_proto::federation::{QuicTicket, TICKET_LEN, TICKET_PATH, VOICE_OK};
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let federation = net.federation().await;
    // The discovery document says where voice links are taken, and
    // which certificate to expect there.
    let quic = org.info().await.unwrap().quic.expect("no QUIC named");
    assert!(quic.port > 0);
    assert_eq!(quic.cert_sha256.map(|sha| sha.len()), Some(64));

    // A ticket must be asked for with a signed request.
    let (status, reason) = send(
        &org.base,
        TICKET_PATH,
        HeaderMap::new(),
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::UNAUTHORIZED, refusal::UNSIGNED)
    );

    // What is not a ticket the hub gave closes the connection, whatever
    // its size.
    for forged in [vec![7u8; TICKET_LEN], vec![7u8; 5], Vec::new()] {
        let mut voice = super::voice::connect(&federation, ORG).await.unwrap();
        voice.out.send(Bytes::from(forged)).await.unwrap();
        assert_eq!(voice_closed(&voice).await, refusal::BAD_TICKET);
    }

    // A ticket opens one link, once.
    let ticket: QuicTicket = federation
        .post(ORG, TICKET_PATH, &serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(ticket.ticket.len(), TICKET_LEN);
    let mut first = super::voice::connect(&federation, ORG).await.unwrap();
    first
        .out
        .send(Bytes::from(ticket.ticket.clone()))
        .await
        .unwrap();
    let answer = first.frames.next().await.unwrap().unwrap();
    assert_eq!(answer.as_ref(), [VOICE_OK]);
    let mut again = super::voice::connect(&federation, ORG).await.unwrap();
    again.out.send(Bytes::from(ticket.ticket)).await.unwrap();
    assert_eq!(voice_closed(&again).await, refusal::BAD_TICKET);

    // A newer link from the same server takes the older one's place.
    let second = voice_link(&net, ORG).await;
    assert_eq!(voice_closed(&first).await, "replaced");
    assert!(second.conn.close_reason().is_none());

    // No more tickets are held unspent than a server needs.
    let mut given = 0;
    let refused = loop {
        match federation
            .post::<_, QuicTicket>(ORG, TICKET_PATH, &serde_json::json!({}))
            .await
        {
            Ok(_) => given += 1,
            Err(e) => break e,
        }
        assert!(given < 50, "tickets are not limited");
    };
    assert!(given >= 1, "no ticket was given");
    assert!(
        matches!(refused, SendError::Busy { seconds, .. } if seconds <= 60),
        "{refused:?}"
    );
}

#[tokio::test]
async fn audio_is_not_taken_on_the_live_link() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let (_org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let mut hostile = link(&net, ORG).await;
    say(
        &mut hostile,
        &LinkFrame::Conn {
            login: None,
            conn: 1,
            account: hermod_proto::address_key("Sam", NET),
            challenge: vec![7u8; 32],
            hidden: false,
        },
    )
    .await;
    let frame = hermod_proto::AudioUp {
        seq: 0,
        payload: vec![1; 20],
    }
    .encode();
    let framed = hermod_proto::federation::link_audio_up(1, &frame);
    hostile.send(Message::Binary(framed.into())).await.unwrap();
    // The hub closes the link for it.
    while heard(&mut hostile).await.is_some() {}
}

#[tokio::test]
async fn a_server_without_quic_gives_no_ticket_and_names_no_port() {
    use hermod_proto::federation::{QuicTicket, TICKET_PATH};
    let (org, net) = (place().await, place().await);
    let mut org_config = config(ORG, &org.base, &[(NET, &net.base)]);
    org_config.quic = None;
    let net_config = config(NET, &net.base, &[(ORG, &org.base)]);
    let org = serve(ORG, org, org_config).await;
    let net = serve(NET, net, net_config).await;
    assert_eq!(org.info().await.unwrap().quic, None);
    assert!(net.info().await.unwrap().quic.is_some());
    let federation = net.federation().await;
    let refused = federation
        .post::<_, QuicTicket>(ORG, TICKET_PATH, &serde_json::json!({}))
        .await
        .unwrap_err();
    assert_eq!(
        refused,
        SendError::Refused {
            domain: ORG.into(),
            status: 404,
            reason: refusal::NO_QUIC.into(),
        }
    );
    // A follower does not ask: the document names no port.
    let dialed = super::voice::dial(&federation, ORG).await;
    assert_eq!(
        dialed.err().map(|e| e.to_string()).as_deref(),
        Some("it takes no QUIC")
    );
}

#[tokio::test]
async fn a_server_over_its_limit_leaves_no_nonces_behind() {
    // One request a second, ten at once.
    let (org, net) = two(|_, section| section.limits.requests_per_second = 1).await;
    let net_fed = net.federation().await;
    let signer = keys::load(&org.db, &org.config.federation, crate::history::now())
        .await
        .unwrap()
        .signer;
    let url = url::Url::parse(&format!("{}/s2s/1/ping", net.base)).unwrap();
    let authority = url.authority().to_string();
    let body = ping_body();
    let mut taken = 0;
    let mut refused = 0;
    for _ in 0..40 {
        let mut headers = sign::sign(&signer, ORG, &url, &body, &Signing::now())
            .await
            .unwrap();
        headers.insert(http::header::HOST, authority.parse().unwrap());
        let received = sign::Received {
            method: &http::Method::POST,
            target: "/s2s/1/ping",
            headers: &headers,
            body: &body,
        };
        match net_fed.accept(&received).await {
            Ok(_) => taken += 1,
            Err(refused_now) => {
                assert_eq!(refused_now.status, StatusCode::TOO_MANY_REQUESTS);
                refused += 1;
            }
        }
    }
    assert!(refused > 0, "the limit never held");
    // Only what was let in is remembered.
    assert_eq!(net_fed.nonces.lock().kept.len(), taken);
}

/// Servers first seen in the last day hold a quarter of the room for
/// nonces together: with that full, a server known for longer is still
/// taken, and each nonce is kept until its signature is too old.
#[test]
fn new_servers_do_not_fill_the_room_for_nonces() {
    use super::{MAX_NEW_NONCES, NonceRefusal, Nonces};
    use hermod_proto::federation::MAX_SIGNATURE_AGE;
    let mut nonces = Nonces::default();
    let key = |n: usize| (format!("s{}.example", n % 300), n.to_string());
    for n in 0..MAX_NEW_NONCES {
        assert_eq!(nonces.take(key(n), 1_000, true, 1_000), Ok(()));
    }
    assert_eq!(
        nonces.take(key(MAX_NEW_NONCES), 1_000, true, 1_000),
        Err(NonceRefusal::Full)
    );
    assert_eq!(
        nonces.take(("old.example".into(), "a".into()), 1_000, false, 1_000),
        Ok(())
    );
    assert_eq!(
        nonces.take(("old.example".into(), "a".into()), 1_000, false, 1_000),
        Err(NonceRefusal::Replayed)
    );
    // Still remembered while the signature can be taken, and no longer.
    let last = 1_000 + MAX_SIGNATURE_AGE;
    assert!(sign::check_age(1_000, last).is_ok());
    assert_eq!(
        nonces.take(key(MAX_NEW_NONCES), 1_000, true, last),
        Err(NonceRefusal::Full)
    );
    assert!(sign::check_age(1_000, last + 1).is_err());
    assert_eq!(
        nonces.take(key(MAX_NEW_NONCES), last + 1, true, last + 1),
        Ok(())
    );
    assert_eq!((nonces.kept.len(), nonces.new), (1, 1));
}

/// Opens `room` at ORG for the account `account` of NET, as connection
/// `conn` of `link`.
async fn open_as(link: &mut Link, conn: u64, account: &str, key: &RoomKey) {
    let challenge = vec![7u8; 32];
    say(
        link,
        &LinkFrame::Conn {
            login: None,
            conn,
            account: account.into(),
            challenge: challenge.clone(),
            hidden: false,
        },
    )
    .await;
    let at = clock();
    say(
        link,
        &LinkFrame::Request {
            conn,
            request: RoomRequest::Open {
                room: key.id(),
                hub: Some(ORG.into()),
                at: Some(at),
                auth_key: key.auth_key(),
                proof: key.prove_remote(&challenge, ORG, account, at),
                watch: None,
                accept: None,
                keep: None,
            },
        },
    )
    .await;
    event_for(link, conn, |event| {
        matches!(event, RoomEvent::Opened { .. }).then_some(())
    })
    .await;
}

#[tokio::test]
async fn a_server_has_one_link_and_a_block_reaches_it() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let key = RoomKey::random();
    started(&org, &key).await;
    let sam = hermod_proto::address_key("Sam", NET);
    let kim = hermod_proto::address_key("Kim", NET);
    // A hostile server opens a link, puts a device in a room, and opens
    // a second link: the first is closed, and its device is out of the
    // room, so nothing of the room goes to a link no block would close.
    let mut first = link(&net, ORG).await;
    open_as(&mut first, 1, &sam, &key).await;
    let mut second = link(&net, ORG).await;
    while heard(&mut first).await.is_some() {}
    open_as(&mut second, 1, &kim, &key).await;

    // Blocked while its link says nothing but answers to pings: the
    // link is closed all the same.
    org.db.set_federation_policy(NET, true).await.unwrap();
    while heard(&mut second).await.is_some() {}
    let again = net.federation().await.open_link(ORG).await;
    assert!(matches!(again, Err(SendError::Refused { status: 403, .. })));
}

#[tokio::test]
async fn an_account_cut_off_while_connected_leaves_its_rooms() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let key = RoomKey::random();
    started(&org, &key).await;
    let sam = hermod_proto::address_key("Sam", NET);
    let kim = hermod_proto::address_key("Kim", NET);
    let mut follower = link(&net, ORG).await;
    open_as(&mut follower, 1, &sam, &key).await;
    open_as(&mut follower, 2, &kim, &key).await;
    assert!(
        org.db
            .set_federation_account_blocked(&sam, true)
            .await
            .unwrap()
    );
    // The link keeps talking while the lists are read again: whenever
    // it is looked at, the account is put out once the new lists are in
    // place, and never missed.
    let mut told = false;
    for _ in 0..200 {
        say(&mut follower, &LinkFrame::Gone { conn: 99 }).await;
        let next = tokio::time::timeout(Duration::from_millis(25), async {
            use futures_util::StreamExt;
            follower.next().await
        })
        .await;
        if let Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text)))) = next
            && let Ok(LinkFrame::Events {
                to,
                event: RoomEvent::Error { message, .. },
            }) = serde_json::from_str::<LinkFrame>(text.as_str())
            && to == vec![1]
        {
            assert_eq!(message, format!("{ORG} has blocked your account."));
            told = true;
            break;
        }
    }
    assert!(told, "the account stayed connected");
}

#[tokio::test]
async fn a_server_cannot_fill_the_database_with_accounts_it_makes_up() {
    let (org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.link_connections = super::LEAST_NEW_ACCOUNTS + 20;
    })
    .await;
    let mut hostile = link(&net, ORG).await;
    let most = org.config.federation.limits.link_connections;
    let intro = |n: u32| LinkFrame::Conn {
        login: None,
        conn: 1,
        account: hermod_proto::address_key(&format!("made-up-{n}"), NET),
        challenge: vec![7u8; 32],
        hidden: false,
    };
    // One name after another on one connection: as many as it may bring
    // in an hour are written down, and no more.
    for n in 0..most + 50 {
        say(&mut hostile, &intro(n)).await;
    }
    assert_eq!(
        error(event(&mut hostile, 1).await),
        "Too many new people from your server joined there in the last hour. Try again later."
    );
    let kept = |n: u32| {
        let db = org.db.clone();
        async move {
            let address = hermod_proto::address_key(&format!("made-up-{n}"), NET);
            db.remote_member(&address, 0, || false).await.unwrap()
        }
    };
    assert!(kept(most - 1).await.is_some());
    for n in most..most + 50 {
        assert_eq!(kept(n).await, None, "made-up-{n} was written down");
    }
    // One it has seen before is still let in.
    say(&mut hostile, &intro(0)).await;
    say(
        &mut hostile,
        &LinkFrame::Request {
            conn: 1,
            request: RoomRequest::Nudge {
                room: RoomKey::random().id(),
                admin: None,
                data: vec![1],
            },
        },
    )
    .await;
    let next = event_for(&mut hostile, 1, |event| match event {
        RoomEvent::Error { message, .. } if message.starts_with("Too many new") => None,
        other => Some(other),
    })
    .await;
    assert!(
        !matches!(&next, RoomEvent::Error { message, .. } if message == "Open the conversation again."),
        "an account seen before was refused: {next:?}"
    );
}

#[tokio::test]
async fn padding_what_is_always_taken_does_not_get_past_the_links_limit() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    // One kilobyte a second, ten seconds' worth at once.
    let (_org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.link_kilobytes_per_second = 1;
    })
    .await;
    let mut hostile = link(&net, ORG).await;
    // A frame that says a device went is taken whatever the limit says.
    // Padded with what is not read, it still counts, and a server that
    // keeps at it loses its link.
    let padded = format!(
        r#"{{"type":"gone","conn":1,"padding":"{}"}}"#,
        "x".repeat(8000)
    );
    assert!(serde_json::from_str::<LinkFrame>(&padded).is_ok());
    for _ in 0..super::host::LINK_STRIKES + 100 {
        if hostile
            .send(Message::Text(padded.clone().into()))
            .await
            .is_err()
        {
            break;
        }
    }
    while heard(&mut hostile).await.is_some() {}
    assert!(matches!(
        net.federation().await.open_link(ORG).await,
        Err(SendError::Busy { .. })
    ));
}

#[tokio::test]
async fn a_hubs_number_that_comes_round_keeps_the_new_item_and_spares_the_old() {
    let db = Db::open_in_memory().await.unwrap();
    let key = crate::db::hub_key("room", ORG);
    let at = crate::history::now();
    let old = db.store_hub_text(&key, 5, at, 0, b"old").await.unwrap();
    assert!(old.is_some());
    // The same item again is the one already kept.
    assert_eq!(
        db.store_hub_text(&key, 5, at, 0, b"old").await.unwrap(),
        old
    );
    // The hub's database was put back, and it numbers a new message as
    // it numbered an older one. The new one is kept, under that number;
    // the old one stays, and no longer answers to it, so that deleting
    // the new one at the hub leaves the old one alone.
    let new = db.store_hub_text(&key, 5, at, 0, b"new").await.unwrap();
    assert!(new.is_some() && new != old, "{new:?} and {old:?}");
    assert_eq!(db.seq_of_hub_item(&key, 5).await.unwrap(), new);
    assert_eq!(db.hub_seq_of(&key, old.unwrap()).await.unwrap(), None);
    assert_eq!(db.hub_seq_of(&key, new.unwrap()).await.unwrap(), Some(5));

    // The same for a voice message, told apart by its sealed talk note.
    let frames = vec![vec![1u8; 20]; 3];
    let turn = |note: &'static [u8]| crate::db::NewTurn {
        room: &key,
        owner: None,
        at,
        note,
        frames: &frames,
        epoch: 1,
        millis: 60,
    };
    let first = db.store_hub_turn(6, turn(b"first")).await.unwrap();
    assert!(first.is_some());
    assert!(
        db.store_hub_turn(6, turn(b"first"))
            .await
            .unwrap()
            .is_none()
    );
    let second = db.store_hub_turn(6, turn(b"second")).await.unwrap();
    assert!(
        second.is_some(),
        "a new voice message was taken for an old one"
    );
    assert_eq!(
        db.seq_of_hub_item(&key, 6).await.unwrap(),
        second.map(|turn| turn.seq)
    );
}

#[tokio::test]
async fn an_account_whose_history_setting_a_room_goes_by_is_not_forgotten() {
    let db = Db::open_in_memory().await.unwrap();
    let kim = hermod_proto::address_key("Kim", NET);
    let ana = hermod_proto::address_key("Ana", NET);
    let long_ago = 1_000;
    let kim_id = db
        .remote_member(&kim, long_ago, || true)
        .await
        .unwrap()
        .unwrap();
    let ana_id = db
        .remote_member(&ana, long_ago, || true)
        .await
        .unwrap()
        .unwrap();
    // Kim chose how long a conversation is kept; Ana only opened a
    // channel.
    let short = hermod_proto::Retention {
        text_days: 1,
        ..hermod_proto::Retention::default()
    };
    db.set_room_retention("room", -kim_id, short).await.unwrap();
    db.note_member("channel", -ana_id).await.unwrap();
    db.tidy_followers(long_ago + 1).await.unwrap();
    // Ana is forgotten, with her place among the channel's members.
    assert_eq!(db.remote_member(&ana, 0, || false).await.unwrap(), None);
    assert_eq!(
        db.member_status("channel", -ana_id).await.unwrap(),
        (0, false)
    );
    // Kim keeps her number, so the setting is still hers to change, and
    // the room still goes by it.
    assert_eq!(
        db.remote_member(&kim, 0, || false).await.unwrap(),
        Some(kim_id)
    );
    assert_eq!(
        db.room_retention("room")
            .await
            .unwrap()
            .map(|r| r.text_days),
        Some(1)
    );
}

#[tokio::test]
async fn a_report_passed_on_names_items_by_the_numbers_of_the_server_it_goes_to() {
    use hermod_proto::{ReportAbout, ReportCategory, ReportedItem, ReportedKind};
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    account(&org, "Sam", 1).await;
    // A conversation ORG hosts, which NET follows for its people. NET
    // keeps what ORG numbered 41 under a number of its own.
    let room = RoomKey::random().id();
    let at = crate::history::now();
    net.db.opened_hub_room(&room, ORG, at).await.unwrap();
    let key = crate::db::hub_key(&room, ORG);
    for filler in [b"a", b"b", b"c"] {
        net.db.store_hub_text(&key, 0, at, 0, filler).await.unwrap();
    }
    let own = net
        .db
        .store_hub_text(&key, 41, at, 0, b"sealed")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(own, 41);
    let said = |seq: u64, text: &str| ReportedItem {
        seq: Some(seq),
        from: format!("sam@{ORG}"),
        at: at - 5,
        kind: ReportedKind::Text { text: text.into() },
    };
    // The reporter's device names items by its own server's numbers:
    // one NET keeps, and one it has no hub number for.
    let items = [said(own, "the words"), said(own + 1000, "more words")];
    let id = uuid::Uuid::now_v7().as_hyphenated().to_string();
    let about = ReportAbout::Person {
        address: format!("sam@{ORG}"),
    };
    assert!(
        net.db
            .add_report(&crate::db::NewReportRow {
                id: &id,
                reporter: None,
                from: &format!("kim@{NET}"),
                about: &about,
                category: ReportCategory::Harassment,
                note: "",
                items: &items,
                room: Some(&room),
                channel: None,
                hub: Some(ORG),
                forward: true,
                forward_with_name: false,
                forward_note: false,
                forwarded_by: None,
                origin_id: None,
                at,
            })
            .await
            .unwrap()
    );
    let passed = net
        .federation()
        .await
        .forward_report(&id, "operator")
        .await
        .unwrap();
    assert!(passed.is_ok(), "{passed:?}");
    // ORG answers before it keeps the report.
    reports_worked(&net, &org).await;
    // ORG's staff read ORG's own number for the item, and none for the
    // one NET could not name: never NET's number, which names another
    // item at ORG, or none.
    let kept = org.db.reports(false).await.unwrap();
    assert_eq!(kept.len(), 1);
    let seqs: Vec<Option<u64>> = kept[0].report.items.iter().map(|i| i.seq).collect();
    assert_eq!(seqs, [Some(41), None]);
}

#[tokio::test]
async fn a_report_from_another_server_is_no_larger_than_one_made_here() {
    use hermod_proto::federation::ForwardedReport;
    use hermod_proto::{ReportAbout, ReportCategory, ReportedItem, ReportedKind};
    let (org, net) = (place().await, place().await);
    let org_config = config(ORG, &org.base, &[(NET, &net.base)]);
    let mut net_config = config(NET, &net.base, &[(ORG, &org.base)]);
    // The operator of NET takes reports of 20,000 bytes at most.
    net_config.reports.max_bytes = 20_000;
    net_config.federation.limits.new_peer_percent = 100;
    let (org, net) = (
        serve(ORG, org, org_config).await,
        serve(NET, net, net_config).await,
    );
    account(&net, "Sam", 1).await;
    let report = |recording: usize| {
        let mut audio = b"OggS".to_vec();
        audio.resize(recording, 0);
        ForwardedReport {
            id: uuid::Uuid::now_v7().as_hyphenated().to_string(),
            about: ReportAbout::Person {
                address: format!("sam@{NET}"),
            },
            from: None,
            room: None,
            channel: None,
            category: ReportCategory::Harassment,
            note: None,
            items: vec![ReportedItem {
                seq: None,
                from: format!("sam@{NET}"),
                at: crate::history::now() - 80,
                kind: ReportedKind::Voice {
                    millis: 3000,
                    audio: Some(audio),
                    kept_audio: 0,
                },
            }],
            at: crate::history::now() - 60,
        }
    };
    // Well within what the protocol allows, and more than this server
    // takes from its own people: refused.
    let (status, reason) = signed_post(&org, &net, "/report", &report(40_000)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reason}");
    assert!(net.db.reports(false).await.unwrap().is_empty());
    let (status, _) = signed_post(&org, &net, "/report", &report(4_000)).await;
    assert_eq!(status, StatusCode::OK);
    reports_worked(&org, &net).await;
    assert_eq!(net.db.reports(false).await.unwrap().len(), 1);
}

/// A voice link is one more way in. A server that is blocked while its
/// voice link is open loses it, and is given no ticket for another.
#[tokio::test]
async fn blocking_a_server_closes_its_voice_link_and_gives_it_no_other() {
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    let voice = voice_link(&net, ORG).await;
    assert!(voice.conn.close_reason().is_none());

    org.db.set_federation_policy(NET, true).await.unwrap();
    assert_eq!(
        voice_closed(&voice).await,
        "this server no longer talks to yours"
    );
    let again = super::voice::dial(&*net.federation().await, ORG).await;
    assert!(again.is_err(), "a blocked server got another voice link");
}

/// Each server's queue has its own limit. Any number of servers can
/// follow a public channel and then not answer, and each gets a copy of
/// what the channel keeps, so the queues are held to a total as well:
/// past it, the server most waits for loses its oldest.
#[tokio::test]
async fn many_servers_together_cannot_fill_the_disk_with_what_waits_for_them() {
    const KB: usize = 1024;
    let (org, _net) = two(|_, section| section.limits.queue_total_megabytes = 1).await;
    let federation = org.federation().await;
    let now = crate::history::now();
    let queue = |domain: &'static str, at: i64, size: usize| {
        let db = &org.db;
        async move {
            db.queue_delivery(&[domain.to_string()], "room", at, &vec![b'x'; size])
                .await
                .unwrap()
        }
    };
    let waits = |domain: &'static str| {
        let db = &org.db;
        async move {
            let waiting = db.waiting_deliveries(domain, 100).await.unwrap();
            let gaps = waiting
                .iter()
                .filter(|w| {
                    matches!(
                        serde_json::from_slice::<DeliveryItem>(&w.item),
                        Ok(DeliveryItem::Gap { .. })
                    )
                })
                .count();
            (waiting.len() - gaps, gaps)
        }
    };

    // Under the total, nothing is dropped, however it is shared out.
    for n in 0..3 {
        queue(NET, now - 30 + n, 300 * KB).await;
    }
    assert!(federation.hold_queues().await.unwrap().is_empty());
    assert_eq!(waits(NET).await, (3, 0));

    // Another server's queue takes the total past a megabyte. The one
    // most waits for loses its oldest, and is left a note of the gap.
    // The other, with little waiting, loses nothing.
    queue(COM, now - 20, 200 * KB).await;
    assert_eq!(
        federation.hold_queues().await.unwrap(),
        [(NET.to_string(), 1)]
    );
    assert_eq!(waits(NET).await, (2, 1));
    assert_eq!(waits(COM).await, (1, 0));

    // Whoever has the most waiting pays, not whoever was there first.
    for n in 0..3 {
        queue(COM, now - 10 + n, 300 * KB).await;
    }
    assert_eq!(
        federation.hold_queues().await.unwrap(),
        [(COM.to_string(), 3)]
    );
    assert_eq!(waits(NET).await, (2, 1));
    assert_eq!(waits(COM).await, (1, 1));
    let sizes = org.db.queue_sizes().await.unwrap();
    let total: u64 = sizes.iter().map(|(_, bytes)| bytes).sum();
    assert!(total <= 1024 * 1024, "{sizes:?}");

    // A hundred servers that each hold a little are held to it too:
    // none is under its own limit's way, and all of them lose.
    let many: Vec<String> = (0..100)
        .map(|n| format!("s{n}.example.hermod.test"))
        .collect();
    org.db
        .queue_delivery(&many, "room", now, &vec![b'x'; 50 * KB])
        .await
        .unwrap();
    let lost = federation.hold_queues().await.unwrap();
    assert!(!lost.is_empty());
    let sizes = org.db.queue_sizes().await.unwrap();
    let total: u64 = sizes.iter().map(|(_, bytes)| bytes).sum();
    assert!(total <= 1024 * 1024, "{total}");
    // And once it fits, nothing more goes.
    assert!(federation.hold_queues().await.unwrap().is_empty());
}

/// Audio over the link's byte limit is dropped without a word, as audio
/// is. A server that keeps sending it is treated as one that keeps
/// sending requests past the limit: it loses both links for a while.
#[tokio::test]
async fn a_server_that_floods_the_voice_link_loses_both_its_links() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    // One kilobyte a second, ten seconds' worth at once.
    let (_org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
        section.limits.link_kilobytes_per_second = 1;
    })
    .await;
    let mut live = link(&net, ORG).await;
    say(
        &mut live,
        &LinkFrame::Conn {
            login: None,
            conn: 1,
            account: hermod_proto::address_key("Sam", NET),
            challenge: vec![7u8; 32],
            hidden: false,
        },
    )
    .await;
    let voice = voice_link(&net, ORG).await;
    // A few frames over the limit are dropped, and nothing else
    // happens: a burst is not abuse.
    for _ in 0..40 {
        let framed = hermod_proto::federation::link_audio_up(1, &[0u8; 500]);
        voice.conn.send_datagram(framed.into()).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(voice.conn.close_reason().is_none());
    assert!(net.federation().await.barred(ORG).is_none());
    // It keeps at it, in small batches so that none is lost on the
    // way, and the voice link is closed with the reason.
    'flood: for _ in 0..(super::host::LINK_STRIKES + 100) / 20 {
        for _ in 0..20 {
            let framed = hermod_proto::federation::link_audio_up(1, &[0u8; 500]);
            if voice.conn.send_datagram(framed.into()).is_err() {
                break 'flood;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        voice_closed(&voice).await,
        "your server kept sending past its limits"
    );
    // The live link goes with it, at the next thing it says.
    let leave = serde_json::to_string(&LinkFrame::Request {
        conn: 1,
        request: RoomRequest::Nudge {
            room: RoomKey::random().id(),
            admin: None,
            data: vec![1],
        },
    })
    .unwrap();
    let _ = live.send(Message::Text(leave.into())).await;
    while heard(&mut live).await.is_some() {}
    // It may not open another of either for a while, and is told for
    // how long.
    match net.federation().await.open_link(ORG).await {
        Err(SendError::Busy { domain, seconds }) => {
            assert_eq!(domain, ORG);
            assert!((1..=300).contains(&seconds), "{seconds}");
        }
        other => panic!("a new link was not refused: {:?}", other.map(|_| ())),
    }
    let again = super::voice::dial(&*net.federation().await, ORG).await;
    assert!(again.is_err(), "a new voice link was not refused");
}

/// A server withdraws a report it passed on, when its reporter takes
/// it back: only its own, only while the copy is open, and what the
/// copy held goes.
#[tokio::test]
async fn a_server_withdraws_only_the_reports_it_passed_on() {
    use hermod_proto::federation::{ForwardedReport, WithdrawnReport};
    use hermod_proto::{
        ReportAbout, ReportCategory, ReportOutcome, ReportState, ReportedItem, ReportedKind,
    };
    let (org, net) = two(|_, section| section.limits.new_peer_percent = 100).await;
    account(&net, "Sam", 1).await;
    let sam = format!("sam@{NET}");
    let about = ReportAbout::Person {
        address: sam.clone(),
    };
    let items = vec![
        ReportedItem {
            seq: None,
            from: sam.clone(),
            at: crate::history::now() - 90,
            kind: ReportedKind::Text {
                text: "the words".into(),
            },
        },
        ReportedItem {
            seq: None,
            from: sam.clone(),
            at: crate::history::now() - 80,
            kind: ReportedKind::Voice {
                millis: 3000,
                audio: Some(b"OggS a recording".to_vec()),
                kept_audio: 0,
            },
        },
    ];
    let report = || ForwardedReport {
        id: uuid::Uuid::now_v7().as_hyphenated().to_string(),
        about: about.clone(),
        from: Some(format!("kim@{ORG}")),
        room: None,
        channel: None,
        category: ReportCategory::Harassment,
        note: Some("Every day.".into()),
        items: items.clone(),
        at: crate::history::now() - 60,
    };
    let (first, second) = (report(), report());
    for passed in [&first, &second] {
        assert_eq!(
            signed_post(&org, &net, "/report", passed).await.0,
            StatusCode::OK
        );
    }
    reports_worked(&org, &net).await;
    // One that a third server passed on, under the same id as the
    // first: a server's ids are its own.
    let other = uuid::Uuid::now_v7().as_hyphenated().to_string();
    net.db
        .add_report(&crate::db::NewReportRow {
            id: &other,
            reporter: None,
            from: "",
            about: &about,
            category: ReportCategory::Spam,
            note: "",
            items: &items,
            room: None,
            channel: None,
            hub: None,
            forward: false,
            forward_with_name: false,
            forward_note: false,
            forwarded_by: Some("example.edu.hermod.test"),
            origin_id: Some(&first.id),
            at: crate::history::now() - 60,
        })
        .await
        .unwrap();
    let kept = || async { net.db.reports(true).await.unwrap() };
    let copy_of = |id: &str| {
        let (net, id) = (&net, id.to_string());
        async move {
            let all = net.db.reports(true).await.unwrap();
            let mut mine = all
                .into_iter()
                .filter(|k| k.report.forwarded_by.as_deref() == Some(ORG));
            // In the order they were passed on.
            if id == "first" {
                mine.next()
            } else {
                mine.nth(1)
            }
            .unwrap()
        }
    };
    assert_eq!(kept().await.len(), 3);
    let withdraw = |id: &str| {
        let (org, net) = (&org, &net);
        let body = WithdrawnReport { id: id.into() };
        async move {
            let answer = signed_post(org, net, "/report/withdraw", &body).await;
            if answer.0 == StatusCode::OK {
                reports_worked(org, net).await;
            }
            answer
        }
    };

    // What is no id is refused. One this server never got is answered
    // like any other, and nothing changes.
    let (status, said) = withdraw("not an id").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
    let unknown = uuid::Uuid::now_v7().as_hyphenated().to_string();
    assert_eq!(withdraw(&unknown).await.0, StatusCode::OK);
    // Nor does the id this server gave its copy work: the sender knows
    // only its own.
    let here = copy_of("first").await.report.id;
    assert_eq!(withdraw(&here).await.0, StatusCode::OK);
    assert!(
        kept()
            .await
            .iter()
            .all(|k| k.report.state == ReportState::Open && k.contents)
    );

    // The staff resolved the second already: it stays as they left it.
    let second_here = copy_of("second").await.report.id;
    assert!(
        net.db
            .resolve_report(
                &second_here,
                ReportOutcome::Acted,
                "root",
                crate::history::now()
            )
            .await
            .unwrap()
    );
    assert_eq!(withdraw(&second.id).await.0, StatusCode::OK);
    let resolved = copy_of("second").await;
    assert_eq!(resolved.report.state, ReportState::Resolved);
    assert!(resolved.contents);

    // The first is withdrawn: nothing it held is kept, the recording
    // included, and only that it was withdrawn stays.
    assert_eq!(withdraw(&first.id).await.0, StatusCode::OK);
    let gone = net.db.report_with_audio(&here).await.unwrap().unwrap();
    assert_eq!(gone.report.state, ReportState::Withdrawn);
    assert!(!gone.contents);
    assert!(gone.report.note.is_empty() && gone.report.items.is_empty());
    assert_eq!(gone.report.about, about);
    // Again is answered the same, and changes nothing.
    assert_eq!(withdraw(&first.id).await.0, StatusCode::OK);
    // The other server's report, under the same id of its own, is
    // untouched.
    let theirs = net.db.report_with_audio(&other).await.unwrap().unwrap();
    assert_eq!(theirs.report.state, ReportState::Open);
    assert!(theirs.contents);
    assert_eq!(theirs.report.items, items);
}

/// Sends a signed request from `from` to `to`'s server and gives the
/// status and the whole answer as it came.
async fn signed_answer(
    from: &Server,
    to: &Server,
    path: &str,
    body: &impl serde::Serialize,
) -> (StatusCode, String) {
    let body: Bytes = serde_json::to_vec(body).unwrap().into();
    let signer = keys::load(&from.db, &from.config.federation, crate::history::now())
        .await
        .unwrap()
        .signer;
    let url = url::Url::parse(&format!("{}/s2s/1{path}", to.base)).unwrap();
    let headers = sign::sign(&signer, &from.config.domain, &url, &body, &Signing::now())
        .await
        .unwrap();
    let response = reqwest::Client::new()
        .post(format!("{}/s2s/1{path}", to.base))
        .headers(headers)
        .body(body)
        .send()
        .await
        .unwrap();
    (response.status(), response.text().await.unwrap())
}

#[tokio::test]
async fn an_account_local_to_its_server_is_answered_like_one_that_is_not_there() {
    let (org, net) = two(|_, section| {
        section.limits.new_peer_percent = 100;
    })
    .await;
    let (kim, _) = account(&net, "Kim", 1).await;
    net.db.set_profile(kim, b"sealed profile").await.unwrap();
    let ask = |name: &str| {
        let (org, net) = (&org, &net);
        let names = vec![name.to_string()];
        async move {
            signed_answer(
                org,
                net,
                "/directory",
                &DirectoryQuery {
                    names,
                    log_size: None,
                },
            )
            .await
        }
    };
    let leave = |to: &str| {
        let (org, net) = (&org, &net);
        let note = Note {
            to: to.into(),
            from: format!("Sam@{ORG}"),
            data: vec![0; hermod_proto::MAX_NOTE],
        };
        async move { signed_post(org, net, "/inbox", &note).await }
    };
    let waiting = || async { net.db.inbox(kim).await.unwrap().len() };
    let nobody = (StatusCode::NOT_FOUND, refusal::NO_SUCH_INBOX.to_string());

    // As any account, it is found and takes notes.
    let (status, found) = ask("Kim").await;
    assert_eq!(status, StatusCode::OK);
    let found: DirectoryAnswer = serde_json::from_str(&found).unwrap();
    assert!(found.entries[0].identity.is_some());
    assert_eq!(leave("Kim").await.0, StatusCode::OK);
    assert_eq!(waiting().await, 1);

    // Local to its server, whoever set it: the answer about it is the
    // answer about a name no account has, to the letter, and a note for
    // it is refused as one for nobody is. Nothing is kept.
    for locked in [false, true] {
        assert!(net.db.set_local_account(kim, true, locked).await.unwrap());
        assert_eq!(
            net.db.local_account(kim).await.unwrap(),
            (true, locked),
            "{locked}"
        );
        for spelled in ["Kim", "kim", " KIM "] {
            let (status, local) = ask(spelled).await;
            assert_eq!(status, StatusCode::OK);
            let (_, missing) = ask(&spelled.to_lowercase().replace("kim", "bob")).await;
            assert_eq!(
                local.to_lowercase().replace("kim", "bob"),
                missing,
                "{spelled}"
            );
            assert!(!local.contains("identity") || local.contains("\"identity\":null"));
        }
        assert_eq!(leave("Kim").await, nobody);
        assert_eq!(leave("Nobody").await, nobody);
        assert_eq!(waiting().await, 1);
    }
    // The other server's own lookup finds nobody, and says no more.
    let asked = org
        .federation()
        .await
        .lookup("Kim", NET, false)
        .await
        .unwrap();
    assert_eq!((asked.name.as_str(), asked.identity), ("Kim", None));
    assert!(asked.devices.is_empty() && asked.device_list.is_none() && asked.profile.is_none());

    // Let reach other servers again, it is found and takes notes again.
    // Only an admin's setting is locked.
    assert!(net.db.set_local_account(kim, false, true).await.unwrap());
    assert_eq!(net.db.local_account(kim).await.unwrap(), (false, false));
    let (_, found) = ask("Kim").await;
    let found: DirectoryAnswer = serde_json::from_str(&found).unwrap();
    assert!(found.entries[0].identity.is_some());
    assert_eq!(leave("Kim").await.0, StatusCode::OK);
    assert_eq!(waiting().await, 2);
}

// --- pairing ---------------------------------------------------------------

use hermod_proto::JoinTicket;
use hermod_proto::federation::{PAIR_ANSWER_TAG, PairAnswer, PairRequest, PairingTicket};

use super::pair_with;
use crate::db::PAIR_SCOPE;

/// Three servers that know where each other are. Each talks only to the
/// servers on its allow list, unless `change` says otherwise.
async fn three_listed(change: impl Fn(&str, &mut FederationSection)) -> (Server, Server, Server) {
    let (org, net, com) = (place().await, place().await, place().await);
    let all = [
        (ORG, org.base.clone()),
        (NET, net.base.clone()),
        (COM, com.base.clone()),
    ];
    let make = |domain: &str, base: &str| {
        let peers: Vec<(&str, &str)> = all
            .iter()
            .filter(|(other, _)| *other != domain)
            .map(|(other, base)| (*other, base.as_str()))
            .collect();
        let mut config = config(domain, base, &peers);
        config.federation.mode = FederationMode::Allowlist;
        change(domain, &mut config.federation);
        config
    };
    let (org_config, net_config, com_config) = (
        make(ORG, &org.base),
        make(NET, &net.base),
        make(COM, &com.base),
    );
    (
        serve(ORG, org, org_config).await,
        serve(NET, net, net_config).await,
        serve(COM, com, com_config).await,
    )
}

/// A pairing ticket that `server`'s operator made.
async fn pairing_ticket(server: &Server) -> PairingTicket {
    super::make_ticket(&server.db, &server.config.domain, "operator", None)
        .await
        .unwrap()
        .unwrap()
        .0
}

/// The domains on `server`'s allow list, as pairing and the command
/// line keep it.
async fn allowed(server: &Server) -> Vec<String> {
    server.db.federation_policy().await.unwrap().0
}

/// How many pairing tickets of `server` still pair a server.
async fn open_tickets(server: &Server) -> usize {
    server.db.tickets(PAIR_SCOPE, None).await.unwrap().len()
}

/// What `server`'s audit record says, a line for each entry.
async fn audit(server: &Server) -> Vec<String> {
    server
        .db
        .audit_list(0)
        .await
        .unwrap()
        .iter()
        .map(|e| format!("{} {} {}: {}", e.admin, e.action, e.about, e.detail))
        .collect()
}

/// What a refused pairing came to.
fn not_paired(domain: &str, reason: &str) -> Result<(), SendError> {
    Err(SendError::Refused {
        domain: domain.into(),
        status: 403,
        reason: reason.into(),
    })
}

#[tokio::test]
async fn two_servers_pair_with_a_ticket_and_talk_both_ways() {
    let (org, net, com) = three_listed(|_, _| {}).await;
    let net_fed = net.federation().await;
    // Neither talks to the other yet.
    assert_eq!(
        net_fed.ping(ORG).await.unwrap_err(),
        SendError::NotAllowed(ORG.into())
    );
    let ticket = pairing_ticket(&org).await;
    assert_eq!(ticket.domain, ORG);
    assert_eq!(open_tickets(&org).await, 1);

    // The operator of example.net uses it.
    let paired = pair_with(&net.db, &net_fed, &ticket, "operator").await;
    assert_eq!(paired.unwrap(), Ok(()));
    assert_eq!(allowed(&org).await, [NET]);
    assert_eq!(allowed(&net).await, [ORG]);
    assert_eq!(open_tickets(&org).await, 0);
    // They talk both ways: example.org at once, example.net as soon as
    // its running server has read its lists.
    net_fed.reload().await.unwrap();
    net_fed.ping(ORG).await.unwrap();
    let org_fed = org.federation().await;
    eventually("example.net takes requests from example.org", || async {
        org_fed.ping(NET).await.is_ok()
    })
    .await;
    // Nobody else is let in by it.
    let com_fed = com.federation().await;
    assert_eq!(
        com_fed.ping(ORG).await.unwrap_err(),
        SendError::NotAllowed(ORG.into())
    );

    // Both wrote it down, and neither wrote the ticket.
    let (org_audit, net_audit) = (audit(&org).await, audit(&net).await);
    assert_eq!(
        org_audit,
        [
            format!("operator made a pairing ticket for {ORG}: number 1"),
            format!("operator paired this server with {NET}: with pairing ticket number 1"),
        ]
    );
    assert_eq!(
        net_audit,
        [format!(
            "operator paired this server with {ORG}: with a pairing ticket that server made"
        )]
    );
    let secret = ticket.ticket.to_text();
    assert!(!format!("{org_audit:?}{net_audit:?}{ticket:?}").contains(&secret));

    // It pairs one server, once: not the same one again.
    let again = pair_with(&net.db, &net_fed, &ticket, "operator").await;
    assert_eq!(again.unwrap(), not_paired(ORG, refusal::PAIR_USED));
    // A third server that example.org does not list is refused as any
    // unlisted server is while no ticket is open, before anything of it
    // is fetched.
    let third = pair_with(&com.db, &com_fed, &ticket, "operator").await;
    assert_eq!(third.unwrap(), not_paired(ORG, refusal::NOT_FEDERATING));
    let known = org.db.federation_peers().await.unwrap();
    assert!(known.iter().all(|peer| peer.domain != COM), "{known:?}");
    // With another ticket open it is told that its own was used.
    let second = pairing_ticket(&org).await;
    let third = pair_with(&com.db, &com_fed, &ticket, "operator").await;
    assert_eq!(third.unwrap(), not_paired(ORG, refusal::PAIR_USED));
    // And a ticket that example.org never made pairs nothing. A server
    // that example.org does not list is answered as while no ticket is
    // open, so the answer does not say that one is, and nothing of the
    // sender is fetched or kept.
    let made_up = PairingTicket {
        domain: ORG.into(),
        ticket: JoinTicket::random(),
    };
    let third = pair_with(&com.db, &com_fed, &made_up, "operator").await;
    assert_eq!(third.unwrap(), not_paired(ORG, refusal::NOT_FEDERATING));
    // A server it lists already is told that the ticket is not one of
    // its own.
    let listed = pair_with(&net.db, &net_fed, &made_up, "operator").await;
    assert_eq!(listed.unwrap(), not_paired(ORG, refusal::PAIR_UNKNOWN));
    assert_eq!(allowed(&org).await, [NET]);
    assert!(allowed(&com).await.is_empty());
    assert_eq!(open_tickets(&org).await, 1);

    // A revoked ticket is one the server never made.
    let id = org.db.tickets(PAIR_SCOPE, None).await.unwrap()[0].id;
    assert!(org.db.revoke_ticket(PAIR_SCOPE, id, None).await.unwrap());
    let third = pair_with(&com.db, &com_fed, &second, "operator").await;
    assert_eq!(third.unwrap(), not_paired(ORG, refusal::NOT_FEDERATING));
    assert!(allowed(&com).await.is_empty());
    assert_eq!(audit(&com).await, Vec::<String>::new());
}

#[tokio::test]
async fn an_expired_pairing_ticket_pairs_nothing() {
    let (org, net, _com) = three_listed(|_, _| {}).await;
    // A ticket whose time is over.
    let ticket = JoinTicket::random();
    org.db
        .create_ticket(
            PAIR_SCOPE,
            &ticket.hash(),
            "operator",
            None,
            Some(crate::history::now() - 1),
            Some(1),
        )
        .await
        .unwrap()
        .unwrap();
    let expired = PairingTicket {
        domain: ORG.into(),
        ticket,
    };
    assert_eq!(open_tickets(&org).await, 0);
    let net_fed = net.federation().await;
    // With no ticket open, the server is refused like any unlisted one.
    let paired = pair_with(&net.db, &net_fed, &expired, "operator").await;
    assert_eq!(paired.unwrap(), not_paired(ORG, refusal::NOT_FEDERATING));
    assert!(org.db.federation_peers().await.unwrap().is_empty());
    // With another one open, it is told why.
    let open = pairing_ticket(&org).await;
    let paired = pair_with(&net.db, &net_fed, &expired, "operator").await;
    assert_eq!(paired.unwrap(), not_paired(ORG, refusal::PAIR_EXPIRED));
    assert!(allowed(&org).await.is_empty() && allowed(&net).await.is_empty());
    assert_eq!(open_tickets(&org).await, 1);
    // The open one still pairs.
    let paired = pair_with(&net.db, &net_fed, &open, "operator").await;
    assert_eq!(paired.unwrap(), Ok(()));

    // A ticket lasts from a minute to a day, and is kept by a hash.
    for seconds in [0, 59, 86_401] {
        let kept = super::keep_ticket(&org.db, ORG, "operator", &[7; 32], Some(seconds)).await;
        assert!(kept.unwrap().is_err(), "{seconds}");
    }
    let kept = super::keep_ticket(&org.db, ORG, "operator", &[7; 31], None).await;
    assert!(kept.unwrap().is_err());
    let (_, ends) = super::keep_ticket(&org.db, ORG, "operator", &[7; 32], None)
        .await
        .unwrap()
        .unwrap();
    let lasts = ends - crate::history::now();
    assert!((1790..=1800).contains(&lasts), "{lasts}");
    // The same ticket is not kept twice.
    let kept = super::keep_ticket(&org.db, ORG, "operator", &[7; 32], None).await;
    assert!(kept.unwrap().is_err());
}

#[tokio::test]
async fn a_pairing_ticket_pairs_only_the_server_that_made_it_and_the_one_that_signed() {
    let (org, net, com) = three_listed(|domain, section| {
        if domain == COM {
            section.mode = FederationMode::Open;
        }
    })
    .await;
    let ticket = pairing_ticket(&org).await;
    let net_fed = net.federation().await;

    // Taken to another server than the one that made it.
    let moved = PairingTicket {
        domain: COM.into(),
        ticket: ticket.ticket.clone(),
    };
    let paired = pair_with(&net.db, &net_fed, &moved, "operator").await;
    assert_eq!(paired.unwrap(), not_paired(COM, refusal::PAIR_UNKNOWN));
    assert!(allowed(&net).await.is_empty() && allowed(&com).await.is_empty());

    // A server that says it is another one: example.net signs with its
    // own key and names example.com.
    let body: Bytes = serde_json::to_vec(&PairRequest {
        ticket: ticket.ticket.clone(),
        nonce: vec![1, 2, 3],
    })
    .unwrap()
    .into();
    let signer = keys::load(&net.db, &net.config.federation, crate::history::now())
        .await
        .unwrap()
        .signer;
    let url = url::Url::parse(&format!("{}/s2s/1/pair", org.base)).unwrap();
    let headers = sign::sign(&signer, COM, &url, &body, &Signing::now())
        .await
        .unwrap();
    assert_eq!(
        send(&org.base, "/pair", headers, body.clone()).await,
        (StatusCode::UNAUTHORIZED, refusal::UNKNOWN_KEY.into())
    );
    // An unsigned request, and one whose body was changed on the way.
    let (status, reason) = send(&org.base, "/pair", HeaderMap::new(), body.clone()).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::UNAUTHORIZED, refusal::UNSIGNED)
    );
    let headers = sign::sign(&signer, NET, &url, &body, &Signing::now())
        .await
        .unwrap();
    let other: Bytes = serde_json::to_vec(&PairRequest {
        ticket: ticket.ticket.clone(),
        nonce: vec![4, 5, 6],
    })
    .unwrap()
    .into();
    assert_eq!(
        send(&org.base, "/pair", headers, other).await,
        (StatusCode::UNAUTHORIZED, refusal::BAD_DIGEST.into())
    );
    // None of that used the ticket up or let anyone in.
    assert_eq!(open_tickets(&org).await, 1);
    assert!(allowed(&org).await.is_empty());
    assert_eq!(audit(&org).await.len(), 1);

    // The ticket itself, with the server that made it, still pairs.
    let paired = pair_with(&net.db, &net_fed, &ticket, "operator").await;
    assert_eq!(paired.unwrap(), Ok(()));
    assert_eq!(allowed(&org).await, [NET]);
}

/// How a server that is not what it should be answers a pairing
/// request.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Wrong {
    /// With no signature.
    Unsigned,
    /// Signed as requests are, not as a pairing answer is.
    RequestTag,
    /// Signed with a key its discovery document does not list.
    OtherKey,
    /// Signed, and the body changed afterwards.
    Changed,
    /// Signed an hour ago.
    Old,
    /// Signed well, naming another server than the one that asked.
    OtherPeer,
    /// Signed well, with another nonce than the request's.
    OtherNonce,
}

/// A server for `domain` that takes every pairing request and answers
/// it as `wrong` says at the time.
async fn pairs_wrongly(
    domain: &'static str,
    place: Place,
    wrong: Arc<parking_lot::Mutex<Wrong>>,
) -> tokio::task::JoinHandle<()> {
    use httpsig_hyper::prelude::{AlgorithmName, PublicKey, SecretKey};
    let db = Db::open_in_memory().await.unwrap();
    let config = config(domain, &place.base, &[]);
    let info = Federation::open(&db, &config).await.unwrap().info();
    let document = serde_json::json!({ "domain": domain, "federation": info });
    let signer = keys::load(&db, &config.federation, crate::history::now())
        .await
        .unwrap()
        .signer;
    let stranger = {
        let secret = SecretKey::from_bytes(&AlgorithmName::Ed25519, &[9; 32]).unwrap();
        let PublicKey::Ed25519(public) = secret.public_key() else {
            unreachable!()
        };
        Arc::new(keys::Signer {
            id: key_id(public.as_slice()),
            secret,
        })
    };
    let app = axum::Router::new()
        .route(
            "/.well-known/hermod",
            axum::routing::get(move || {
                let document = document.clone();
                async move { axum::Json(document) }
            }),
        )
        .route(
            "/s2s/1/pair",
            axum::routing::post(move |body: Bytes| {
                let (signer, stranger, wrong) = (signer.clone(), stranger.clone(), *wrong.lock());
                async move {
                    let asked: PairRequest = serde_json::from_slice(&body).unwrap();
                    let answer = |peer: &str, nonce: &[u8]| -> Bytes {
                        serde_json::to_vec(&PairAnswer {
                            domain: domain.into(),
                            peer: peer.into(),
                            nonce: nonce.to_vec(),
                        })
                        .unwrap()
                        .into()
                    };
                    let honest = answer(NET, &asked.nonce);
                    let now = Signing {
                        tag: PAIR_ANSWER_TAG,
                        ..Signing::now()
                    };
                    let signed = async |signer: &keys::Signer, body: &Bytes, how: &Signing| {
                        sign::sign_answer(signer, StatusCode::OK, body, how)
                            .await
                            .unwrap()
                    };
                    match wrong {
                        Wrong::Unsigned => (HeaderMap::new(), honest),
                        Wrong::RequestTag => {
                            (signed(&signer, &honest, &Signing::now()).await, honest)
                        }
                        Wrong::OtherKey => (signed(&stranger, &honest, &now).await, honest),
                        Wrong::Changed => {
                            (signed(&signer, &honest, &now).await, answer(NET, &[0; 16]))
                        }
                        Wrong::Old => {
                            let old = Signing {
                                created: crate::history::now() - 3600,
                                ..now
                            };
                            (signed(&signer, &honest, &old).await, honest)
                        }
                        Wrong::OtherPeer => {
                            let body = answer(ORG, &asked.nonce);
                            (signed(&signer, &body, &now).await, body)
                        }
                        Wrong::OtherNonce => {
                            let body = answer(NET, &[0; 16]);
                            (signed(&signer, &body, &now).await, body)
                        }
                    }
                }
            }),
        );
    tokio::spawn(async move {
        axum::serve(place.listener, app).await.unwrap();
    })
}

#[tokio::test]
async fn an_answer_that_does_not_prove_the_other_server_pairs_nothing() {
    let (net, com) = (place().await, place().await);
    let mut net_config = config(NET, &net.base, &[(COM, &com.base)]);
    net_config.federation.mode = FederationMode::Allowlist;
    let net = serve(NET, net, net_config).await;
    let wrong = Arc::new(parking_lot::Mutex::new(Wrong::Unsigned));
    let _com = pairs_wrongly(COM, com, wrong.clone()).await;
    let net_fed = net.federation().await;
    let ticket = PairingTicket {
        domain: COM.into(),
        ticket: JoinTicket::random(),
    };
    let unproven = |why: &str| SendError::Unproven {
        domain: COM.into(),
        why: why.into(),
    };
    let unread = SendError::BadAnswer { domain: COM.into() };
    for (how, error) in [
        (Wrong::Unsigned, unproven(refusal::UNSIGNED)),
        (Wrong::RequestTag, unproven(refusal::UNSIGNED)),
        (Wrong::OtherKey, unproven(refusal::UNKNOWN_KEY)),
        (Wrong::Changed, unproven(refusal::BAD_DIGEST)),
        (Wrong::Old, unproven(refusal::TOO_OLD)),
        (Wrong::OtherPeer, unread.clone()),
        (Wrong::OtherNonce, unread.clone()),
    ] {
        *wrong.lock() = how;
        let paired = pair_with(&net.db, &net_fed, &ticket, "operator").await;
        assert_eq!(paired.unwrap(), Err(error), "{how:?}");
        assert!(allowed(&net).await.is_empty(), "{how:?}");
    }
    assert_eq!(audit(&net).await, Vec::<String>::new());
}

/// The running server reads its lists again a moment after the
/// operator changes them. A pairing request that comes in between does
/// not put an allow in the place of the block.
#[tokio::test]
async fn a_block_set_a_moment_before_a_server_pairs_is_kept() {
    let (org, net, _com) = three_listed(|_, _| {}).await;
    let ticket = pairing_ticket(&org).await;
    org.db.set_federation_policy(NET, true).await.unwrap();
    let net_fed = net.federation().await;
    let paired = pair_with(&net.db, &net_fed, &ticket, "operator").await;
    assert_eq!(paired.unwrap(), not_paired(ORG, refusal::NOT_FEDERATING));
    assert_eq!(
        org.db.federation_policy().await.unwrap(),
        (Vec::new(), vec![NET.to_string()])
    );
    assert!(allowed(&net).await.is_empty());
    assert_eq!(open_tickets(&org).await, 1);
    // The same holds on the side that uses a ticket.
    assert!(!org.db.allow_unless_blocked(NET).await.unwrap());
    assert!(org.db.allow_unless_blocked(COM).await.unwrap());
    assert_eq!(allowed(&org).await, [COM]);
}

#[tokio::test]
async fn pairing_lifts_no_block() {
    // example.org blocks example.net in its config, and has a ticket
    // open.
    let (org, net, com) = three_listed(|domain, section| {
        if domain == ORG {
            section.block = vec![NET.into()];
        }
    })
    .await;
    let ticket = pairing_ticket(&org).await;
    let net_fed = net.federation().await;
    let paired = pair_with(&net.db, &net_fed, &ticket, "operator").await;
    assert_eq!(paired.unwrap(), not_paired(ORG, refusal::NOT_FEDERATING));
    assert_eq!(open_tickets(&org).await, 1);
    assert!(allowed(&org).await.is_empty() && allowed(&net).await.is_empty());
    // Nothing of the blocked server was fetched.
    assert!(org.db.federation_peers().await.unwrap().is_empty());

    // And a server sends no ticket to one it blocks: its operator takes
    // the block away first.
    com.db.set_federation_policy(ORG, true).await.unwrap();
    let com_fed = com.federation().await;
    let paired = pair_with(&com.db, &com_fed, &ticket, "operator").await;
    assert_eq!(paired.unwrap(), Err(SendError::NotAllowed(ORG.into())));
    assert_eq!(
        com.db.federation_policy().await.unwrap(),
        (Vec::new(), vec![ORG.to_string()])
    );
    assert_eq!(open_tickets(&org).await, 1);
    // Nor does a server pair with itself.
    let org_fed = org.federation().await;
    assert_eq!(
        org_fed.pair(&ticket).await.unwrap_err(),
        SendError::NotAllowed(ORG.into())
    );
    assert_eq!(open_tickets(&org).await, 1);
}

#[tokio::test]
async fn nothing_pairs_with_a_server_whose_federation_is_off() {
    let (org, com) = (place().await, place().await);
    let mut org_config = config(ORG, &org.base, &[(COM, &com.base)]);
    org_config.federation.mode = FederationMode::Allowlist;
    let com_config = Config {
        domain: COM.into(),
        ..Config::default()
    };
    let org = serve(ORG, org, org_config).await;
    let com = serve(COM, com, com_config).await;

    // It takes no pairing request, signed or not.
    let asked = PairRequest {
        ticket: JoinTicket::random(),
        nonce: vec![1, 2, 3],
    };
    let body: Bytes = serde_json::to_vec(&asked).unwrap().into();
    let (status, _) = send(&com.base, "/pair", HeaderMap::new(), body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = signed_post(&org, &com, "/pair", &asked).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A ticket that names it pairs nothing.
    let ticket = PairingTicket {
        domain: COM.into(),
        ticket: asked.ticket.clone(),
    };
    let org_fed = org.federation().await;
    let paired = pair_with(&org.db, &org_fed, &ticket, "operator").await;
    assert_eq!(
        paired.unwrap(),
        Err(SendError::Unreachable {
            domain: COM.into(),
            why: "it does not federate".into()
        })
    );
    assert!(allowed(&org).await.is_empty());
    assert_eq!(audit(&org).await, Vec::<String>::new());
    // And it has nothing to use one with.
    assert!(Federation::open(&com.db, &com.config).await.is_err());
}

#[tokio::test]
async fn retirement_after_a_public_member_aged_out_reaches_only_the_asking_copy()
-> anyhow::Result<()> {
    use hermod_proto::{
        Reach, ServerMessage,
        moderation::{Admin, ChannelState, Level, NextRoster},
        record::Signed,
        retirement::{Answer, CopyState, Decision},
        wire::AccountResult,
    };
    let (host, home) = two(|_, _| {}).await;
    let fed = home.federation().await;
    let (owner, key) = account(&host, "Kim", 1).await;
    let room = RoomKey::for_channel("Club", ORG, Reach::Federated);
    let id = room.id();
    let admin = Admin {
        address: format!("kim@{ORG}"),
        key: key.identity_key(),
        level: Level::Owner,
    };
    let state = ChannelState::start(
        &id,
        key.sign_roster(&NextRoster::first(&id).roster(vec![admin])),
    )
    .unwrap();
    let operator = public::operator(&host.db).await;
    let make = || {
        host.db
            .create_channel("Club", ORG, &state, operator, Reach::Federated)
    };
    assert!(make().await?.unwrap().is_some());
    // The returning device's home has no current follower row. The
    // public member never needed a ticket. One of the owner's devices
    // has acknowledged before either returning device checks.
    host.db.follow_room(&id, NET, 1).await?;
    host.db.tidy_followers(crate::history::now()).await?;
    assert!(host.db.room_followers(&id).await?.is_empty());
    assert!(host.db.close_channel(&id).await?.is_some());
    let Some(ServerMessage::AccountControl { answer }) = host.db.next_notice(owner, None).await?
    else {
        panic!("missing notice")
    };
    let AccountResult::Change { notice } = *answer else {
        panic!("missing change")
    };
    let ack = Some((notice.id, notice.revision));
    assert!(host.db.next_notice(owner, ack).await?.is_none());
    let mut old = CopyState::new(None);
    let pending = old.check(ORG, &id);
    let q = room.retirement(&pending).unwrap();
    let a: Signed<Answer> = fed.post(ORG, "/retirement", &q).await.unwrap();
    let keys = host.info().await.unwrap().keys;
    let record = a.open(&keys[0].key).unwrap().ended.unwrap();
    assert_eq!(record.channel, notice.channel);
    assert!(record.group.is_none());
    assert_eq!(
        pending.settle(&mut old, &a, ORG, &keys, crate::history::now()),
        Some(Decision::Ask)
    );
    assert!(old.closed());

    assert!(make().await?.unwrap().is_some());
    let mut second = CopyState::new(Some(record));
    let pending = second.check(ORG, &id);
    let b: Signed<Answer> = fed
        .post(ORG, "/retirement", &room.retirement(&pending).unwrap())
        .await
        .unwrap();
    assert_eq!(
        pending.settle(&mut second, &b, ORG, &keys, crate::history::now()),
        Some(Decision::Ask)
    );
    // An answer for one copy is useless on another, even if it has
    // the very same room secret. An old receipt cannot clear a later
    // creation's notice.
    let mut later = CopyState::new(None);
    let p = later.check(ORG, &id);
    assert_eq!(
        p.settle(&mut later, &a, ORG, &keys, crate::history::now()),
        None
    );
    assert!(!later.closed());
    assert!(host.db.channel_by_room(&id).await?.is_some());
    assert!(host.db.close_channel(&id).await?.is_some());
    assert!(host.db.next_notice(owner, ack).await?.is_none());
    let Some(ServerMessage::AccountControl { answer }) = host.db.next_notice(owner, None).await?
    else {
        panic!("lost new notice")
    };
    let AccountResult::Change { notice: new } = *answer else {
        panic!("missing later change")
    };
    assert_ne!(new.channel.creation, notice.channel.creation);
    let mut current = CopyState::new(Some(hermod_proto::retirement::End {
        channel: new.channel,
        generation: 1,
        group: None,
    }));
    let p = current.check(ORG, &id);
    assert_eq!(
        p.settle(&mut current, &b, ORG, &keys, crate::history::now()),
        None
    );
    let mut forged = q;
    forged.check.room = RoomKey::random().id();
    assert!(
        fed.post::<_, Signed<Answer>>(ORG, "/retirement", &forged)
            .await
            .is_err()
    );
    Ok(())
}
