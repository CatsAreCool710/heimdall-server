//! Other servers' `federation` objects: fetched from their discovery
//! documents, kept for as long as they allow and a day at most, and kept
//! in the database so a restart does not forget every peer's keys.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use governor::{DefaultDirectRateLimiter, DefaultKeyedRateLimiter, Quota, RateLimiter};
use hermod_proto::federation::{
    FederationInfo, MAX_DISCOVERY_AGE, MAX_KEY_AGE, MAX_SERVER_KEYS, key_id,
};
use parking_lot::Mutex;

use crate::db::Db;

/// The largest discovery document read, in bytes.
const MAX_DOCUMENT: usize = 64 * 1024;

/// How long a fetch may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The shortest a document is kept, in seconds, whatever its
/// `Cache-Control` says, so no peer can have itself fetched on every
/// request.
const MIN_AGE: u64 = 60;

/// How long a domain whose document could not be fetched is left alone,
/// in seconds.
const RETRY_AFTER: i64 = 60;

/// Documents fetched a second for domains never fetched before, after a
/// burst: anyone can name any domain in an unsigned request. Counted
/// apart for the domains that requests to this server name and for
/// those this server itself turns to, so that requests nobody signed
/// cannot keep the people here from a server they have not met.
const NEW_PER_SECOND: u32 = 5;
const NEW_BURST: u32 = 50;

/// The longest contact line a discovery document may have, in bytes:
/// it is kept with the server and shown to the operator.
const MAX_CONTACT: usize = 256;

/// The longest id of a revoked key, in bytes. A key's own id has 22
/// characters.
const MAX_KEY_ID: usize = 64;

/// Why nothing is known of a server whose discovery document says it
/// talks to no other server.
pub(crate) const NO_FEDERATION: &str = "it does not federate";

/// What is known of another server.
#[derive(Debug)]
pub(crate) struct Peer {
    pub(crate) info: FederationInfo,
    /// When its document was fetched.
    pub(crate) fetched_at: i64,
    /// Until when the document is used without fetching again.
    fresh_until: i64,
    /// When this server first had to do with it.
    pub(crate) first_seen: i64,
}

pub(crate) struct Peers {
    /// This server's own domain.
    domain: String,
    db: Db,
    /// Where test servers are (`federation.test_peers`).
    test_peers: BTreeMap<String, String>,
    http: reqwest::Client,
    /// For test peers only: takes plain HTTP and local addresses.
    test_http: reqwest::Client,
    /// For live links, and the same for test peers.
    link_http: reqwest::Client,
    test_link_http: reqwest::Client,
    /// What each server publishes, as last read: the newest of
    /// [`MAX_CACHED`] servers. One that falls out is read again from
    /// the database, where every one of them is kept.
    cached: moka::sync::Cache<String, Arc<Peer>>,
    /// Domains whose document could not be fetched: when, and why.
    failed: Mutex<HashMap<String, (i64, String)>>,
    /// Fetching again for a key id the cached document does not list:
    /// once a minute for each domain.
    again: DefaultKeyedRateLimiter<String>,
    /// First fetches for domains this server itself turns to.
    new: DefaultDirectRateLimiter,
    /// First fetches for domains that requests to this server name.
    new_named: DefaultDirectRateLimiter,
    /// The fetches that servers asked for when their keys changed.
    changed: Refetches,
}

/// The fetches of discovery documents that servers ask for when their
/// keys change (`/keys-changed`): one at a time for each domain, and
/// never one asked for lost.
///
/// A notice that comes while that domain's document is being fetched,
/// or while a fetch waits to start, is folded into one more fetch after
/// it. So a flood of notices costs at most one fetch running and one
/// waiting, and a revocation published while a fetch runs is still read
/// by the fetch after it. No time limit holds a fetch back: a stolen key
/// could otherwise send notices to keep the true server's revocation
/// from being read for as long as the limit lasts.
///
/// Written here, as a map of flags, because a library's single-flight
/// call hands a notice that comes during a fetch the result of that
/// fetch, which may be from before the change it announces.
#[derive(Default)]
pub(crate) struct Refetches(Mutex<HashMap<String, bool>>);

impl Refetches {
    /// Fetches for `domain` with `fetch`, unless a fetch for it runs
    /// now: then that one fetches once more when it is done. Returns
    /// once nothing more is asked for `domain`, or at once when another
    /// call does the fetching.
    pub(crate) async fn run<F, Fut>(&self, domain: &str, fetch: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        {
            let mut running = self.0.lock();
            if let Some(again) = running.get_mut(domain) {
                *again = true;
                return;
            }
            running.insert(domain.to_string(), false);
        }
        // Taken out again if the task is dropped mid-fetch, so the
        // domain is never left marked as running.
        struct Running<'a>(&'a Refetches, &'a str, bool);
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                if self.2 {
                    self.0.0.lock().remove(self.1);
                }
            }
        }
        let mut guard = Running(self, domain, true);
        loop {
            fetch().await;
            let mut running = self.0.lock();
            match running.get_mut(domain) {
                Some(again) if *again => *again = false,
                _ => {
                    // Under the same lock as the last look, so a notice
                    // that comes now starts a fetch of its own.
                    running.remove(domain);
                    guard.2 = false;
                    return;
                }
            }
        }
    }
}

fn new_quota() -> Quota {
    Quota::per_second(NonZeroU32::new(NEW_PER_SECOND).expect("not zero"))
        .allow_burst(NonZeroU32::new(NEW_BURST).expect("not zero"))
}

/// The most servers whose documents are held in memory at once.
const MAX_CACHED: u64 = 4096;

/// An HTTP client for talking to other servers: no proxy, no redirects,
/// and only public addresses over HTTPS, unless `local` (test peers).
pub(crate) fn client(local: bool) -> anyhow::Result<reqwest::Client> {
    Ok(builder(local).timeout(Duration::from_secs(20)).build()?)
}

/// As [`client`], for the live link: HTTP/1.1, which a WebSocket is an
/// upgrade of, and no end to how long the connection may last.
fn link_client(local: bool) -> anyhow::Result<reqwest::Client> {
    Ok(builder(local)
        .http1_only()
        .connect_timeout(Duration::from_secs(10))
        .build()?)
}

fn builder(local: bool) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        // A proxy would look names up itself, past the filter below.
        .no_proxy()
        // A redirect would have this server sign for, or fetch from,
        // somewhere the domain's own certificate does not vouch for.
        .redirect(reqwest::redirect::Policy::none())
        .https_only(!local)
        .user_agent(crate::SERVER_NAME)
        .dns_resolver(Arc::new(crate::push::PublicOnly { allow_local: local }))
}

impl Peers {
    pub(crate) fn new(
        domain: &str,
        db: Db,
        test_peers: BTreeMap<String, String>,
    ) -> anyhow::Result<Peers> {
        Ok(Peers {
            domain: domain.to_string(),
            db,
            test_peers,
            http: client(false)?,
            test_http: client(true)?,
            link_http: link_client(false)?,
            test_link_http: link_client(true)?,
            cached: moka::sync::Cache::new(MAX_CACHED),
            failed: Mutex::default(),
            again: RateLimiter::keyed(Quota::per_minute(NonZeroU32::MIN)),
            new: RateLimiter::direct(new_quota()),
            new_named: RateLimiter::direct(new_quota()),
            changed: Refetches::default(),
        })
    }

    /// The client requests to `domain` go through.
    pub(crate) fn http(&self, domain: &str) -> &reqwest::Client {
        if self.test_peers.contains_key(domain) {
            &self.test_http
        } else {
            &self.http
        }
    }

    /// Whether `domain` is a test peer, which may be at a local address.
    pub(crate) fn is_test(&self, domain: &str) -> bool {
        self.test_peers.contains_key(domain)
    }

    /// The client a live link to `domain` is opened with.
    pub(crate) fn link_http(&self, domain: &str) -> &reqwest::Client {
        if self.test_peers.contains_key(domain) {
            &self.test_link_http
        } else {
            &self.link_http
        }
    }

    /// What is known of `domain`: as cached while that is fresh, or else
    /// as fetched now. When it cannot be fetched, what was fetched before
    /// is used for as long as its keys may be trusted. An error says why
    /// nothing is known.
    pub(crate) async fn get(&self, domain: &str) -> Result<Arc<Peer>, String> {
        self.get_as(domain, false).await
    }

    /// As [`Peers::get`], for a domain that a request to this server
    /// names as its sender, before its signature is checked.
    pub(crate) async fn named(&self, domain: &str) -> Result<Arc<Peer>, String> {
        self.get_as(domain, true).await
    }

    async fn get_as(&self, domain: &str, named: bool) -> Result<Arc<Peer>, String> {
        let now = crate::history::now();
        let mut known = self.cached.get(domain);
        if let Some(peer) = &known
            && now < peer.fresh_until
        {
            return Ok(peer.clone());
        }
        if known.is_none() {
            known = self.stored(domain).await;
        }
        match self.fetch(domain, known.as_deref(), now, named).await {
            Ok(peer) => Ok(peer),
            Err(why) => match known {
                Some(old) if now < old.fetched_at + MAX_KEY_AGE => {
                    // Used as it is for a while, so every request does
                    // not try the fetch again.
                    let peer = Arc::new(Peer {
                        info: old.info.clone(),
                        fetched_at: old.fetched_at,
                        fresh_until: now + RETRY_AFTER,
                        first_seen: old.first_seen,
                    });
                    self.cached.insert(domain.to_string(), peer.clone());
                    Ok(peer)
                }
                _ => Err(why),
            },
        }
    }

    /// Fetches `domain`'s document again because a request named a key id
    /// the cached one does not list: at most once a minute for each
    /// domain. None when it was fetched too lately, or cannot be.
    pub(crate) async fn again(&self, domain: &str) -> Option<Arc<Peer>> {
        self.again.check_key(&domain.to_string()).ok()?;
        self.refetch(domain).await
    }

    /// `domain` said its keys changed: fetches its document again, one
    /// fetch at a time ([`Refetches`]). False if the last fetch failed.
    pub(crate) async fn keys_changed(&self, domain: &str) -> bool {
        let fetched = std::sync::atomic::AtomicBool::new(true);
        self.changed
            .run(domain, || async {
                let ok = self.refetch(domain).await.is_some();
                fetched.store(ok, std::sync::atomic::Ordering::Relaxed);
            })
            .await;
        fetched.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Fetches `domain`'s document again whatever is cached: it said its
    /// keys changed.
    pub(crate) async fn refetch(&self, domain: &str) -> Option<Arc<Peer>> {
        let known = self.cached.get(domain);
        self.failed.lock().remove(domain);
        self.fetch(domain, known.as_deref(), crate::history::now(), false)
            .await
            .ok()
    }

    /// Whether the document of one more domain never fetched before
    /// may be fetched now: one a request names as its sender (`named`),
    /// or one this server turns to.
    fn may_meet(&self, named: bool) -> bool {
        let limit = if named { &self.new_named } else { &self.new };
        limit.check().is_ok()
    }

    /// Forgets everything cached, so it is read or fetched again.
    pub(crate) fn clear(&self) {
        self.cached.invalidate_all();
        self.failed.lock().clear();
    }

    /// Forgets failures older than they matter.
    pub(crate) fn tidy(&self) {
        let now = crate::history::now();
        self.failed
            .lock()
            .retain(|_, (at, _)| now < *at + RETRY_AFTER);
        self.again.retain_recent();
    }

    /// What the database has of `domain`: used only when a fetch fails.
    async fn stored(&self, domain: &str) -> Option<Arc<Peer>> {
        let row = self.db.federation_peer(domain).await.ok()??;
        let info = serde_json::from_str(row.info.as_deref()?).ok()?;
        Some(Arc::new(Peer {
            info,
            fetched_at: row.fetched_at,
            // Stale: a restart is a good time to look again.
            fresh_until: 0,
            first_seen: row.first_seen,
        }))
    }

    async fn fetch(
        &self,
        domain: &str,
        known: Option<&Peer>,
        now: i64,
        named: bool,
    ) -> Result<Arc<Peer>, String> {
        if let Some((at, why)) = self.failed.lock().get(domain)
            && now < *at + RETRY_AFTER
        {
            return Err(why.clone());
        }
        if known.is_none() && !self.may_meet(named) {
            return Err("too many new servers at once; try again in a moment".into());
        }
        let fetched = tokio::time::timeout(FETCH_TIMEOUT, self.fetch_document(domain))
            .await
            .unwrap_or_else(|_| Err("its discovery document took too long".into()));
        let (info, max_age) = match fetched {
            Ok(fetched) => fetched,
            Err(why) => {
                tracing::debug!(peer = domain, "fetching a discovery document: {why}");
                self.failed
                    .lock()
                    .insert(domain.to_string(), (now, why.clone()));
                return Err(why);
            }
        };
        if let Ok(text) = serde_json::to_string(&info)
            && let Err(e) = self.db.save_federation_peer(domain, &text, now).await
        {
            tracing::warn!("keeping a server's discovery document: {e:#}");
        }
        let age = max_age
            .unwrap_or(MAX_DISCOVERY_AGE)
            .clamp(MIN_AGE, MAX_DISCOVERY_AGE);
        let peer = Arc::new(Peer {
            info,
            fetched_at: now,
            fresh_until: now + i64::try_from(age).unwrap_or(0),
            first_seen: known.map_or(now, |k| k.first_seen),
        });
        self.cached.insert(domain.to_string(), peer.clone());
        Ok(peer)
    }

    /// Fetches and checks `domain`'s discovery document. Gives its
    /// federation object and how long its `Cache-Control` lets it be
    /// kept, in seconds.
    async fn fetch_document(&self, domain: &str) -> Result<(FederationInfo, Option<u64>), String> {
        let test = self.test_peers.get(domain);
        let url = match test {
            Some(base) => format!("{}/.well-known/hermod", base.trim_end_matches('/')),
            None => format!("https://{domain}/.well-known/hermod"),
        };
        let response =
            self.http(domain).get(&url).send().await.map_err(|e| {
                format!("its discovery document could not be fetched: {}", cause(&e))
            })?;
        if !response.status().is_success() {
            return Err(format!(
                "its discovery document could not be fetched: status {}",
                response.status().as_u16()
            ));
        }
        let max_age = max_age(response.headers());
        let body = http_body_util::Limited::new(reqwest::Body::from(response), MAX_DOCUMENT);
        let text = match http_body_util::BodyExt::collect(body).await {
            Ok(read) => read.to_bytes(),
            Err(e) if e.is::<http_body_util::LengthLimitError>() => {
                return Err("its discovery document is too large".into());
            }
            Err(e) => {
                let why = match e.downcast_ref::<reqwest::Error>() {
                    Some(e) => cause(e),
                    None => "the request failed".to_string(),
                };
                return Err(format!("its discovery document could not be read: {why}"));
            }
        };
        let document: serde_json::Value = serde_json::from_slice(&text)
            .map_err(|_| "its discovery document is not JSON".to_string())?;
        if document.get("domain").and_then(|d| d.as_str()) != Some(domain) {
            return Err("its discovery document is for another domain".into());
        }
        let info = match document.get("federation") {
            None | Some(serde_json::Value::Null) => {
                return Err(NO_FEDERATION.into());
            }
            Some(info) => serde_json::from_value::<FederationInfo>(info.clone())
                .map_err(|_| "its discovery document's federation object is not valid")?,
        };
        check(&info, test.is_some())?;
        if info.keys.iter().any(|k| k.id.is_empty()) || domain == self.domain {
            return Err("its discovery document's federation object is not valid".into());
        }
        Ok((info, max_age))
    }
}

/// The innermost cause of a failed request, which says the most: "dns
/// error", "certificate has expired". Never the URL.
fn cause(e: &reqwest::Error) -> String {
    let mut source: &dyn std::error::Error = e;
    while let Some(next) = source.source() {
        source = next;
    }
    if std::ptr::addr_eq(source, e) {
        // reqwest's own message names the URL; say only what kind it was.
        if e.is_timeout() {
            "timed out".into()
        } else if e.is_connect() {
            "could not connect".into()
        } else {
            "the request failed".into()
        }
    } else {
        source.to_string()
    }
}

/// `max-age` of the `Cache-Control` header, in seconds; zero for
/// `no-cache` and `no-store`.
fn max_age(headers: &http::HeaderMap) -> Option<u64> {
    use headers::Header;
    // A directive's name is compared without regard to case (RFC 9111,
    // section 5.2), and the headers crate knows them in lower case
    // only. The values are numbers, which lowering leaves alone.
    let lowered: Vec<http::HeaderValue> = headers
        .get_all(http::header::CACHE_CONTROL)
        .iter()
        .filter_map(|value| {
            http::HeaderValue::from_bytes(&value.as_bytes().to_ascii_lowercase()).ok()
        })
        .collect();
    let control = headers::CacheControl::decode(&mut lowered.iter()).ok()?;
    if control.no_cache() || control.no_store() {
        return Some(0);
    }
    control.max_age().map(|age| age.as_secs())
}

/// Whether a federation object is one to go by. `test`: of a test peer,
/// whose endpoint may be plain HTTP.
fn check(info: &FederationInfo, test: bool) -> Result<(), String> {
    let invalid = || "its discovery document's federation object is not valid".to_string();
    let endpoint = url::Url::parse(&info.endpoint).map_err(|_| invalid())?;
    let scheme_ok = endpoint.scheme() == "https" || (test && endpoint.scheme() == "http");
    if !scheme_ok
        || endpoint.host_str().is_none()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
    {
        return Err(invalid());
    }
    // A name is looked up through a resolver that keeps only public
    // addresses; an address written out never is, so one inside the
    // network is refused here.
    let inside = match endpoint.host() {
        Some(url::Host::Ipv4(ip)) => !crate::push::is_public(ip.into()),
        Some(url::Host::Ipv6(ip)) => !crate::push::is_public(ip.into()),
        _ => false,
    };
    if inside && !test {
        return Err(invalid());
    }
    if info.keys.is_empty()
        || info.keys.len() > MAX_SERVER_KEYS
        || info.revoked.len() > MAX_SERVER_KEYS
    {
        return Err(invalid());
    }
    // What is kept with the server and shown to its operator, or put
    // in a log line, is no longer than it need be and is what it says.
    if info
        .contact
        .as_ref()
        .is_some_and(|c| c.len() > MAX_CONTACT || c.chars().any(char::is_control))
        || info.revoked.iter().any(|r| r.id.len() > MAX_KEY_ID)
    {
        return Err(invalid());
    }
    if let Some(quic) = &info.quic {
        let host_ok = quic
            .host
            .as_ref()
            .is_none_or(|host| host.len() <= 253 && url::Host::parse(host).is_ok());
        let cert_ok = quic.cert_sha256.as_ref().is_none_or(|sha256| {
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        if !host_ok || !cert_ok {
            return Err(invalid());
        }
    }
    // An id is fixed by its key, so a server cannot list one key under
    // an id another key had.
    if info
        .keys
        .iter()
        .any(|k| k.key.len() != 32 || k.id != key_id(&k.key))
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_proto::federation::ServerKey;

    fn info() -> FederationInfo {
        FederationInfo {
            endpoint: "https://hermod.example.net/s2s/1".into(),
            keys: vec![ServerKey {
                id: key_id(&[7; 32]),
                key: vec![7; 32],
                generation: 1,
                since: 0,
                expires: i64::MAX,
            }],
            revoked: Vec::new(),
            quic: None,
            contact: None,
            max_frame: hermod_proto::MAX_FRAME,
        }
    }

    fn quic(
        host: Option<&str>,
        cert_sha256: Option<&str>,
    ) -> hermod_proto::federation::FederationQuic {
        hermod_proto::federation::FederationQuic {
            port: 7374,
            host: host.map(str::to_string),
            cert_sha256: cert_sha256.map(str::to_string),
        }
    }

    /// Requests nobody signed name any domain they like. They use up
    /// their own count of servers not met before, and leave this
    /// server's own first contacts theirs.
    #[tokio::test]
    async fn named_domains_do_not_use_up_this_servers_own_first_contacts() {
        let db = Db::open_in_memory().await.unwrap();
        let peers = Peers::new("example.org", db, BTreeMap::new()).unwrap();
        for _ in 0..NEW_BURST {
            assert!(peers.may_meet(true));
        }
        assert!(!peers.may_meet(true));
        assert!(peers.may_meet(false));
    }

    /// A fetch that runs until it is let go, reading what the server
    /// publishes when it starts, for the tests of [`Refetches`].
    struct Slow {
        started: tokio::sync::mpsc::UnboundedSender<()>,
        go: tokio::sync::Semaphore,
        /// What the server publishes now.
        published: Mutex<u32>,
        /// What each fetch read, in order.
        read: Mutex<Vec<u32>>,
    }

    impl Slow {
        fn new() -> (Arc<Slow>, tokio::sync::mpsc::UnboundedReceiver<()>) {
            let (started, rx) = tokio::sync::mpsc::unbounded_channel();
            let slow = Slow {
                started,
                go: tokio::sync::Semaphore::new(0),
                published: Mutex::new(0),
                read: Mutex::default(),
            };
            (Arc::new(slow), rx)
        }

        async fn fetch(&self) {
            let now = *self.published.lock();
            let _ = self.started.send(());
            self.go.acquire().await.unwrap().forget();
            self.read.lock().push(now);
        }
    }

    /// Sends `/keys-changed` for example.net: the task that fetches.
    fn notice(changed: &Arc<Refetches>, slow: &Arc<Slow>) -> tokio::task::JoinHandle<()> {
        let (changed, slow) = (changed.clone(), slow.clone());
        tokio::spawn(async move { changed.run("example.net", || slow.fetch()).await })
    }

    /// Runs `test`, which fails if it takes longer than a few seconds:
    /// a fetch that waits for another one does not hang the tests.
    async fn within(test: impl std::future::Future<Output = ()>) {
        tokio::time::timeout(Duration::from_secs(10), test)
            .await
            .expect("a notice waited for a fetch it should not have");
    }

    /// Lets the tasks that are ready run.
    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_flood_of_key_notices_makes_one_fetch_at_a_time_and_one_more() {
        within(flood()).await;
    }

    async fn flood() {
        let changed = Arc::new(Refetches::default());
        let (slow, mut started) = Slow::new();
        let first = notice(&changed, &slow);
        started.recv().await.unwrap();
        // A thousand more while the first fetch runs: none starts a
        // fetch of its own, and each returns at once.
        for _ in 0..1000 {
            notice(&changed, &slow).await.unwrap();
        }
        settle().await;
        assert!(started.try_recv().is_err(), "a second fetch ran at once");
        slow.go.add_permits(1);
        // They are folded into one more.
        started.recv().await.unwrap();
        slow.go.add_permits(1);
        first.await.unwrap();
        assert_eq!(slow.read.lock().len(), 2);
        assert!(started.try_recv().is_err());
        // With nothing running, the next notice fetches again.
        let next = notice(&changed, &slow);
        started.recv().await.unwrap();
        slow.go.add_permits(1);
        next.await.unwrap();
        assert_eq!(slow.read.lock().len(), 3);
        // Another domain is never held up by this one.
        let (other, mut other_started) = Slow::new();
        let held = notice(&changed, &slow);
        started.recv().await.unwrap();
        let elsewhere = {
            let (changed, other) = (changed.clone(), other.clone());
            tokio::spawn(async move { changed.run("example.com", || other.fetch()).await })
        };
        other_started.recv().await.unwrap();
        other.go.add_permits(1);
        elsewhere.await.unwrap();
        slow.go.add_permits(1);
        held.await.unwrap();
    }

    #[tokio::test]
    async fn a_revocation_published_while_a_fetch_runs_is_still_fetched() {
        within(revocation()).await;
    }

    async fn revocation() {
        let changed = Arc::new(Refetches::default());
        let (slow, mut started) = Slow::new();
        // A stolen key sends a notice: the fetch reads the document as
        // it is, before the revocation.
        let first = notice(&changed, &slow);
        started.recv().await.unwrap();
        // The true server revokes the key and says so while that fetch
        // runs; the stolen key keeps sending notices.
        *slow.published.lock() = 1;
        notice(&changed, &slow).await.unwrap();
        for _ in 0..10 {
            notice(&changed, &slow).await.unwrap();
        }
        slow.go.add_permits(1);
        started.recv().await.unwrap();
        slow.go.add_permits(1);
        first.await.unwrap();
        assert_eq!(
            *slow.read.lock(),
            [0, 1],
            "the fetch after the notice reads the revocation"
        );
    }

    #[test]
    fn only_sound_federation_objects_are_taken() {
        assert!(check(&info(), false).is_ok());
        let with = |change: fn(&mut FederationInfo)| {
            let mut info = info();
            change(&mut info);
            info
        };
        for bad in [
            with(|i| i.endpoint = "http://hermod.example.net/s2s/1".into()),
            with(|i| i.endpoint = "hermod.example.net".into()),
            with(|i| i.endpoint = "https://kim:pw@hermod.example.net/s2s/1".into()),
            with(|i| i.endpoint = "https://hermod.example.net/s2s/1?x=1".into()),
            // An address inside the network, written out.
            with(|i| i.endpoint = "https://10.0.0.5/s2s/1".into()),
            with(|i| i.endpoint = "https://127.0.0.1:8443/s2s/1".into()),
            with(|i| i.endpoint = "https://[::1]/s2s/1".into()),
            with(|i| i.endpoint = "https://169.254.169.254/s2s/1".into()),
            with(|i| i.keys.clear()),
            with(|i| i.keys[0].id = "another".into()),
            with(|i| i.keys[0].key = vec![7; 31]),
            with(|i| i.keys = vec![i.keys[0].clone(); MAX_SERVER_KEYS + 1]),
            // What is kept and shown is short, and a host is a host.
            with(|i| i.contact = Some("x".repeat(MAX_CONTACT + 1))),
            with(|i| i.contact = Some("ops@example.net\nrefused a request".into())),
            with(|i| {
                i.revoked = vec![hermod_proto::federation::RevokedKey {
                    id: "x".repeat(MAX_KEY_ID + 1),
                    at: 0,
                }]
            }),
            with(|i| i.quic = Some(quic(Some("voice.example.net\nfrom kim"), None))),
            with(|i| i.quic = Some(quic(Some("voice example net"), None))),
            with(|i| i.quic = Some(quic(None, Some("AB12")))),
            with(|i| i.quic = Some(quic(None, Some(&"G".repeat(64))))),
        ] {
            assert!(check(&bad, false).is_err(), "{bad:?}");
        }
        for good in [
            with(|i| i.contact = Some("ops@example.net".into())),
            with(|i| i.quic = Some(quic(Some("voice.example.net"), Some(&"0a".repeat(32))))),
            with(|i| i.quic = Some(quic(Some("192.0.2.7"), None))),
        ] {
            assert!(check(&good, false).is_ok(), "{good:?}");
        }
        // Plain HTTP is for test peers only.
        let plain = with(|i| i.endpoint = "http://127.0.0.1:7373/s2s/1".into());
        assert!(check(&plain, true).is_ok());
        assert!(check(&plain, false).is_err());
    }

    #[test]
    fn cache_control_says_how_long() {
        let max_age = |value: &'static str| {
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static(value),
            );
            max_age(&headers)
        };
        assert_eq!(max_age("max-age=3600"), Some(3600));
        assert_eq!(max_age("public, Max-Age=60"), Some(60));
        assert_eq!(max_age("no-store"), Some(0));
        assert_eq!(max_age("max-age=600, no-cache"), Some(0));
        assert_eq!(max_age("public"), None);
        assert_eq!(max_age("max-age=soon"), None);
        assert_eq!(max_age("No-Store, max-age=\"60\""), Some(0));
        assert_eq!(max_age("max-age=\"60\""), Some(60));
        assert_eq!(super::max_age(&http::HeaderMap::new()), None);
    }
}
