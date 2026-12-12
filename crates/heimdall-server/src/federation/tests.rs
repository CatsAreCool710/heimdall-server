//! Two and three servers talking to each other, and servers that are
//! faulty or hostile. Each server here is a real one on a local port,
//! under a `.test` name; `federation.test_peers` says where the others
//! are.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use heimdall_proto::federation::{FederationInfo, Ping, Refusal, key_id, refusal};
use http::{HeaderMap, StatusCode};
use tokio::net::TcpListener;

use super::sign::{self, Signing};
use super::{Federation, OVER_LIMIT, SendError, keys};
use crate::config::{FederationMode, FederationSection};
use crate::db::Db;
use crate::{Config, serve_with};

const ORG: &str = "example.org.heimdall.test";
const NET: &str = "example.net.heimdall.test";
const COM: &str = "example.com.heimdall.test";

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
        let text = reqwest::get(format!("{}/.well-known/heimdall", self.base))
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
        federation: FederationSection {
            enabled: true,
            endpoint: Some(format!("{base}/s2s/1")),
            test_peers: peers
                .iter()
                .map(|(domain, base)| (domain.to_string(), base.to_string()))
                .collect(),
            ..FederationSection::default()
        },
        ..Config::default()
    }
}

async fn serve(domain: &'static str, place: Place, config: Config) -> Server {
    let db = Db::open_in_memory().await.unwrap();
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
        if reqwest::get(format!("{}/.well-known/heimdall", server.base))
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
    let cache = reqwest::get(format!("{}/.well-known/heimdall", org.base))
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
    let plain = reqwest::get(format!("{}/.well-known/heimdall", com.base))
        .await
        .unwrap();
    assert!(!plain.headers().contains_key("cache-control"));
    // No signing key was made for it.
    assert!(com.db.federation_keys().await.unwrap().is_empty());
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
    let elsewhere = url::Url::parse("http://heimdall.example.com/s2s/1/ping").unwrap();
    let mut headers = sign::sign(&signer, ORG, &elsewhere, &ping_body(), &Signing::now())
        .await
        .unwrap();
    headers.insert(http::header::HOST, "heimdall.example.com".parse().unwrap());
    let (status, reason) = send(&net.base, "/ping", headers, ping_body()).await;
    assert_eq!(
        (status, reason.as_str()),
        (StatusCode::UNAUTHORIZED, refusal::WRONG_HOST)
    );

    // A body larger than any message.
    let headers = sign::sign(&signer, ORG, &url, &ping_body(), &Signing::now())
        .await
        .unwrap();
    let huge = Bytes::from(vec![b' '; heimdall_proto::MAX_FRAME + 1]);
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
