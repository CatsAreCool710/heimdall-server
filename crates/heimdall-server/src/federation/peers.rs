//! Other servers' `federation` objects: fetched from their discovery
//! documents, kept for as long as they allow and a day at most, and kept
//! in the database so a restart does not forget every peer's keys.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use governor::{DefaultDirectRateLimiter, DefaultKeyedRateLimiter, Quota, RateLimiter};
use heimdall_proto::federation::{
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
/// burst: anyone can name any domain in an unsigned request.
const NEW_PER_SECOND: u32 = 5;
const NEW_BURST: u32 = 50;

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
    new: DefaultDirectRateLimiter,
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
            new: RateLimiter::direct(
                Quota::per_second(NonZeroU32::new(NEW_PER_SECOND).expect("not zero"))
                    .allow_burst(NonZeroU32::new(NEW_BURST).expect("not zero")),
            ),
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
        match self.fetch(domain, known.as_deref(), now).await {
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

    /// Fetches `domain`'s document again whatever is cached: it said its
    /// keys changed.
    pub(crate) async fn refetch(&self, domain: &str) -> Option<Arc<Peer>> {
        let known = self.cached.get(domain);
        self.failed.lock().remove(domain);
        self.fetch(domain, known.as_deref(), crate::history::now())
            .await
            .ok()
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
    ) -> Result<Arc<Peer>, String> {
        if let Some((at, why)) = self.failed.lock().get(domain)
            && now < *at + RETRY_AFTER
        {
            return Err(why.clone());
        }
        if known.is_none() && self.new.check().is_err() {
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
            Some(base) => format!("{}/.well-known/heimdall", base.trim_end_matches('/')),
            None => format!("https://{domain}/.well-known/heimdall"),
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
    use heimdall_proto::federation::ServerKey;

    fn info() -> FederationInfo {
        FederationInfo {
            endpoint: "https://heimdall.example.net/s2s/1".into(),
            keys: vec![ServerKey {
                id: key_id(&[7; 32]),
                key: vec![7; 32],
                expires: i64::MAX,
            }],
            revoked: Vec::new(),
            quic: None,
            contact: None,
            max_frame: heimdall_proto::MAX_FRAME,
        }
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
            with(|i| i.endpoint = "http://heimdall.example.net/s2s/1".into()),
            with(|i| i.endpoint = "heimdall.example.net".into()),
            with(|i| i.endpoint = "https://kim:pw@heimdall.example.net/s2s/1".into()),
            with(|i| i.endpoint = "https://heimdall.example.net/s2s/1?x=1".into()),
            // An address inside the network, written out.
            with(|i| i.endpoint = "https://10.0.0.5/s2s/1".into()),
            with(|i| i.endpoint = "https://127.0.0.1:8443/s2s/1".into()),
            with(|i| i.endpoint = "https://[::1]/s2s/1".into()),
            with(|i| i.endpoint = "https://169.254.169.254/s2s/1".into()),
            with(|i| i.keys.clear()),
            with(|i| i.keys[0].id = "another".into()),
            with(|i| i.keys[0].key = vec![7; 31]),
            with(|i| i.keys = vec![i.keys[0].clone(); MAX_SERVER_KEYS + 1]),
        ] {
            assert!(check(&bad, false).is_err(), "{bad:?}");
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
