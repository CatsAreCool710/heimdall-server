//! Push notifications for devices that are not connected, through
//! UnifiedPush (or any Web Push endpoint).
//!
//! A phone that sleeps keeps no connection open. There are two kinds of
//! subscription: a logged-in device's, which hears only that its inbox has
//! something (`Inbox`), and watches on rooms, which hear only that someone
//! talks in that room (`Talk`). Watches are stored without the account.
//! The event is encrypted to the device
//! (RFC 8291), so the push service in between learns only that something
//! arrived, and requests are signed with the server's VAPID key (RFC 8292).
//!
//! Endpoints come from users, so the server would otherwise POST wherever
//! it is told: only `https` endpoints on public addresses are used, checked
//! again when the name is resolved, and redirects are not followed.
//! TLS is rustls, checking certificates against the system's roots, so the
//! server links no OpenSSL.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use heimdall_proto::PushEvent;
use web_push_native::jwt_simple::algorithms::{ECDSAP256PublicKeyLike, ES256KeyPair};
use web_push_native::{Auth, WebPushBuilder, p256};

use crate::db::{Db, PushTarget, PushTo};
use crate::{AppState, Config};

const KEY_SETTING: &str = "vapid_private_key";

/// Least time between two notifications about the same conversation to
/// the same device.
const COOLDOWN: Duration = Duration::from_secs(60);

/// Pushes being sent at once, whatever they are for.
pub(crate) const CONCURRENT: usize = 32;
/// How long a push waits for its turn before it is dropped.
const QUEUE_WAIT: Duration = Duration::from_secs(10);
/// Pushes to one host per second, after a burst. Endpoints come from users,
/// so without this many watches on one URL would have the server flood it.
pub(crate) const PER_HOST_PER_SECOND: u32 = 10;
pub(crate) const PER_HOST_BURST: u32 = 100;

pub(crate) struct Push {
    key: ES256KeyPair,
    public_key: String,
    contact: String,
    allow_local: bool,
    http: reqwest::Client,
    recent: Mutex<HashMap<PushTo, Instant>>,
    sending: tokio::sync::Semaphore,
    per_host: DefaultKeyedRateLimiter<String>,
}

impl Push {
    /// Loads the server's VAPID key, making one on first start.
    pub(crate) async fn load(db: &Db, config: &Config) -> anyhow::Result<Push> {
        let key = match db.setting(KEY_SETTING).await? {
            Some(stored) => ES256KeyPair::from_bytes(&URL_SAFE_NO_PAD.decode(stored)?)
                .map_err(|e| anyhow::anyhow!("stored VAPID key is unreadable: {e}"))?,
            None => {
                let key = ES256KeyPair::generate();
                db.set_setting(KEY_SETTING, &URL_SAFE_NO_PAD.encode(key.to_bytes()))
                    .await?;
                tracing::info!("made a new VAPID key for push notifications");
                key
            }
        };
        let public_key =
            URL_SAFE_NO_PAD.encode(key.public_key().public_key().to_bytes_uncompressed());
        let http = reqwest::Client::builder()
            // A proxy would look names up itself, past the filter below.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .dns_resolver(std::sync::Arc::new(PublicOnly {
                allow_local: config.push_allow_local,
            }))
            .build()?;
        Ok(Push {
            key,
            public_key,
            contact: config
                .push_contact
                .clone()
                .unwrap_or_else(|| format!("https://{}", config.domain)),
            allow_local: config.push_allow_local,
            http,
            recent: Mutex::new(HashMap::new()),
            sending: tokio::sync::Semaphore::new(config.limits.pushes_at_once),
            // Checked non-zero when the config was read.
            per_host: RateLimiter::keyed(
                Quota::per_second(
                    NonZeroU32::new(config.limits.pushes_per_second_per_service)
                        .unwrap_or(NonZeroU32::MIN),
                )
                .allow_burst(NonZeroU32::new(config.limits.push_burst).unwrap_or(NonZeroU32::MIN)),
            ),
        })
    }

    /// The VAPID public key clients pass to their push distributor.
    pub(crate) fn public_key(&self) -> &str {
        &self.public_key
    }

    /// Checks a subscription from a client and decodes its keys.
    pub(crate) fn check(
        &self,
        endpoint: &str,
        p256dh: &str,
        auth: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        check_endpoint(endpoint, self.allow_local)?;
        let p256dh = URL_SAFE_NO_PAD
            .decode(p256dh.trim_end_matches('='))
            .map_err(|_| "bad p256dh key".to_string())?;
        p256::PublicKey::from_sec1_bytes(&p256dh).map_err(|_| "bad p256dh key".to_string())?;
        let auth = URL_SAFE_NO_PAD
            .decode(auth.trim_end_matches('='))
            .map_err(|_| "bad auth secret".to_string())?;
        if auth.len() != 16 {
            return Err("the auth secret must be 16 bytes".into());
        }
        Ok((p256dh, auth))
    }

    /// Forgets hosts not pushed to lately.
    pub(crate) fn tidy(&self) {
        self.per_host.retain_recent();
    }

    /// Whether `to` was woken too recently to be woken again.
    fn cooling_down(&self, to: &PushTo) -> bool {
        let mut recent = self.recent.lock();
        let now = Instant::now();
        recent.retain(|_, at| now.duration_since(*at) < COOLDOWN);
        let key = to.clone();
        if recent.contains_key(&key) {
            return true;
        }
        recent.insert(key, now);
        false
    }

    /// Sends one event to one device. Subscriptions the push service says
    /// are gone are deleted.
    async fn send(
        &self,
        db: &Db,
        target: &PushTarget,
        event: &PushEvent,
        ttl: Duration,
        urgency: &'static str,
    ) {
        let request = match self.build(target, event, ttl) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("could not make a push message: {e:#}");
                return;
            }
        };
        let host = request.url().host_str().unwrap_or_default().to_lowercase();
        if self.per_host.check_key(&host).is_err() {
            tracing::debug!("too many pushes to one host; dropping one");
            return;
        }
        let Ok(Ok(_permit)) = tokio::time::timeout(QUEUE_WAIT, self.sending.acquire()).await else {
            tracing::debug!("too many pushes at once; dropping one");
            return;
        };
        match self.http.execute(request).await {
            Ok(res) if res.status().is_success() => {
                tracing::debug!("push sent");
            }
            Ok(res) if matches!(res.status().as_u16(), 404 | 410) => {
                tracing::debug!("push endpoint is gone; dropping it");
                let removed = match &target.to {
                    PushTo::Device(token_id) => db.remove_push(*token_id).await,
                    PushTo::Watch { room, watch } => db.unwatch(room, watch).await,
                };
                if let Err(e) = removed {
                    tracing::error!("dropping a push subscription: {e:#}");
                }
            }
            Ok(res) => tracing::warn!(status = %res.status(), urgency, "push refused"),
            Err(e) => tracing::warn!("push failed: {e}"),
        }
    }

    fn build(
        &self,
        target: &PushTarget,
        event: &PushEvent,
        ttl: Duration,
    ) -> anyhow::Result<reqwest::Request> {
        check_endpoint(&target.endpoint, self.allow_local).map_err(anyhow::Error::msg)?;
        let ua_public = p256::PublicKey::from_sec1_bytes(&target.p256dh)?;
        let ua_auth: Auth = target.auth.as_slice().try_into()?;
        let body = serde_json::to_vec(event)?;
        let request = WebPushBuilder::new(target.endpoint.parse()?, ua_public, ua_auth)
            .with_valid_duration(ttl)
            .with_vapid(&self.key, &self.contact)
            .build(body)?;
        Ok(reqwest::Request::try_from(request)?)
    }
}

/// Endpoints must be `https` on a public host. `allow_local` also lets
/// plain `http` and local addresses through, for tests.
fn check_endpoint(endpoint: &str, allow_local: bool) -> Result<(), String> {
    let url =
        url::Url::parse(endpoint).map_err(|_| "the push endpoint is not a URL".to_string())?;
    if allow_local {
        return if matches!(url.scheme(), "https" | "http") {
            Ok(())
        } else {
            Err("push endpoints are https URLs".into())
        };
    }
    if url.scheme() != "https" {
        return Err("push endpoints must use https".into());
    }
    match url.host() {
        Some(url::Host::Domain(name))
            if !name.eq_ignore_ascii_case("localhost") && name.contains('.') =>
        {
            Ok(())
        }
        Some(url::Host::Ipv4(ip)) if is_public(IpAddr::V4(ip)) => Ok(()),
        Some(url::Host::Ipv6(ip)) if is_public(IpAddr::V6(ip)) => Ok(()),
        _ => Err("push endpoints must be on a public host".into()),
    }
}

/// Whether an address is on the public internet.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
                || (a == 192 && b == 0 && v4.octets()[2] == 0) // IETF protocol
                || (a == 198 && (b == 18 || b == 19))) // benchmarking
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let segments = v6.segments();
            let first = segments[0];
            // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) carry an IPv4
            // address that a gateway would reach.
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [a, b] = segments[6].to_be_bytes();
                let [c, d] = segments[7].to_be_bytes();
                return is_public(IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)));
            }
            if first == 0x2002 {
                let [a, b] = segments[1].to_be_bytes();
                let [c, d] = segments[2].to_be_bytes();
                return is_public(IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local
                || (first & 0xffc0) == 0xfe80 // link local
                || (first & 0xffc0) == 0xfec0 // old site local
                || first == 0x2001 && v6.segments()[1] == 0x0db8) // documentation
        }
    }
}

/// Resolves names, keeping only public addresses, so a push endpoint whose
/// name points inside the network is never reached.
struct PublicOnly {
    allow_local: bool,
}

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_local = self.allow_local;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let found = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let addrs: Vec<SocketAddr> =
                found.filter(|a| allow_local || is_public(a.ip())).collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Wakes the devices watching a room that someone started talking in,
/// except those listening right now (`listening`, by watch id). The event
/// names only the room id, which the device knows.
pub(crate) async fn talk(
    state: AppState,
    room: String,
    listening: std::collections::HashSet<String>,
) {
    let Some(push) = state.push.clone() else {
        return;
    };
    let targets = match state.db.watches(&room).await {
        Ok(t) => t,
        Err(e) => return tracing::error!("push targets: {e:#}"),
    };
    let event = PushEvent::Talk { room };
    for (watch, target) in targets {
        if !listening.contains(&watch) && !push.cooling_down(&target.to) {
            push.send(&state.db, &target, &event, Duration::from_secs(300), "high")
                .await;
        }
    }
}

/// Tells an account offline on every device that its inbox has something.
pub(crate) async fn inbox(state: AppState, user_id: i64) {
    let Some(push) = state.push.clone() else {
        return;
    };
    let targets = match state.db.push_targets_for(user_id).await {
        Ok(t) => t,
        Err(e) => return tracing::error!("push targets: {e:#}"),
    };
    for target in targets {
        if !push.cooling_down(&target.to) {
            push.send(
                &state.db,
                &target,
                &PushEvent::Inbox,
                Duration::from_secs(12 * 3600),
                "normal",
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_https_endpoints() {
        assert!(check_endpoint("https://ntfy.sh/upAbC123", false).is_ok());
        assert!(check_endpoint("https://push.example.org:8443/x", false).is_ok());
        for bad in [
            "http://ntfy.sh/up",
            "https://localhost/up",
            "https://127.0.0.1/up",
            "https://10.0.0.5/up",
            "https://192.168.1.1/up",
            "https://169.254.169.254/latest",
            "https://[::1]/up",
            "https://[fd00::1]/up",
            "https://[::ffff:10.0.0.1]/up",
            "https://intranet/up",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(
                check_endpoint(bad, false).is_err(),
                "{bad} should be refused"
            );
        }
        assert!(check_endpoint("http://127.0.0.1:9000/up", true).is_ok());
    }
}
