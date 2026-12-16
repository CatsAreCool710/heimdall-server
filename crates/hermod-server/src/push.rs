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

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::StreamExt;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use hermod_proto::PushEvent;
use web_push_native::jwt_simple::algorithms::{ECDSAP256PublicKeyLike, ES256KeyPair};
use web_push_native::{Auth, WebPushBuilder, p256};

use crate::db::{Db, PushTarget, PushTo};
use crate::{AppState, Config};

const KEY_SETTING: &str = "vapid_private_key";

/// Least time between two notifications about the same conversation to
/// the same device.
const COOLDOWN: Duration = Duration::from_secs(60);

/// Least time between two pushes to one device that talk in rooms one
/// other server hosts brings about, whichever of its rooms it is in.
///
/// The server that hosts a room asks for a wake at most once a minute
/// for it, but a server that does not keep to that, or that hosts many
/// rooms a device watches, could otherwise have every one of those
/// rooms wake the device once a minute ([`COOLDOWN`]). With this gap
/// it wakes a device at most twice a minute in all. A device that a
/// push woke connects within seconds, and then hears every room it has
/// open there: a wake for another of them in the meantime adds nothing.
/// The gap is kept for each device apart, so it never holds back
/// another device's wake, and for each hosting server apart, so one
/// server's flood never holds back another's.
pub(crate) const HUB_WAKE_GAP: Duration = Duration::from_secs(30);

/// Pushes being sent at once, whatever they are for. With
/// [`PER_HOST_PER_SECOND`] and [`PER_HOST_BURST`], room for a channel of
/// about 1,000 phones going live at once.
pub(crate) const CONCURRENT: usize = 128;
/// How long a push waits for its turn before it is dropped.
const QUEUE_WAIT: Duration = Duration::from_secs(10);
/// Pushes to one host per second, after a burst. Endpoints come from users,
/// so without this many watches on one URL would have the server flood it.
pub(crate) const PER_HOST_PER_SECOND: u32 = 200;
pub(crate) const PER_HOST_BURST: u32 = 1_000;
// The defaults leave room for a channel of about 1,000 phones woken at
// once, as the docs say; checked when the server is built.
const _: () = assert!(PER_HOST_BURST >= 1_000 && PER_HOST_PER_SECOND >= 200 && CONCURRENT >= 128);

/// The least time between two warnings that pushes were dropped.
const DROP_WARNING_GAP: Duration = Duration::from_secs(60);

/// Pushes dropped for one limit, said in the log at most once a
/// [`DROP_WARNING_GAP`], with how many and which setting to raise.
struct Dropped {
    setting: &'static str,
    since_warning: std::sync::Mutex<(u64, Option<std::time::Instant>)>,
}

impl Dropped {
    fn new(setting: &'static str) -> Dropped {
        Dropped {
            setting,
            since_warning: std::sync::Mutex::new((0, None)),
        }
    }

    /// Counts one dropped push, and says so when the last warning is
    /// old enough. Returns the number said, for tests.
    fn one(&self) -> Option<u64> {
        let mut held = self.since_warning.lock().unwrap_or_else(|e| e.into_inner());
        held.0 += 1;
        let now = std::time::Instant::now();
        if held
            .1
            .is_some_and(|last| now.duration_since(last) < DROP_WARNING_GAP)
        {
            return None;
        }
        let count = std::mem::take(&mut held.0);
        held.1 = Some(now);
        tracing::warn!(
            "{count} push notifications were dropped: more than [limits] {} allows. Raise it if this goes on.",
            self.setting
        );
        Some(count)
    }
}

pub(crate) struct Push {
    key: ES256KeyPair,
    public_key: String,
    contact: String,
    allow_local: bool,
    http: reqwest::Client,
    /// One push per device and conversation per [`COOLDOWN`].
    recent: DefaultKeyedRateLimiter<PushTo>,
    /// The devices that talk at another server woke lately, by that
    /// server and the device's push address: one push per
    /// [`HUB_WAKE_GAP`]. A watch is kept without the account, so its
    /// address is what tells one device's watches in different rooms
    /// together. Held in memory only, and forgotten after the gap.
    hub_woken: moka::sync::Cache<(String, String), ()>,
    sending: tokio::sync::Semaphore,
    /// Pushes one event sends at once.
    at_once: usize,
    per_host: DefaultKeyedRateLimiter<String>,
    dropped_per_host: Dropped,
    dropped_at_once: Dropped,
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
            recent: cooldowns(),
            hub_woken: moka::sync::Cache::builder()
                .time_to_live(HUB_WAKE_GAP)
                .build(),
            sending: tokio::sync::Semaphore::new(config.limits.pushes_at_once),
            at_once: config.limits.pushes_at_once,
            // Checked non-zero when the config was read.
            per_host: RateLimiter::keyed(
                Quota::per_second(
                    NonZeroU32::new(config.limits.pushes_per_second_per_service)
                        .unwrap_or(NonZeroU32::MIN),
                )
                .allow_burst(NonZeroU32::new(config.limits.push_burst).unwrap_or(NonZeroU32::MIN)),
            ),
            dropped_per_host: Dropped::new("pushes_per_second_per_service and push_burst"),
            dropped_at_once: Dropped::new("pushes_at_once"),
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
        let p256dh =
            hermod_proto::from_b64(p256dh).ok_or_else(|| "Invalid push key.".to_string())?;
        p256::PublicKey::from_sec1_bytes(&p256dh).map_err(|_| "Invalid push key.".to_string())?;
        let auth =
            hermod_proto::from_b64(auth).ok_or_else(|| "Invalid push secret.".to_string())?;
        if auth.len() != 16 {
            return Err("Invalid push secret.".into());
        }
        Ok((p256dh, auth))
    }

    /// Forgets hosts and devices not pushed to lately.
    pub(crate) fn tidy(&self) {
        self.per_host.retain_recent();
        self.recent.retain_recent();
        self.hub_woken.run_pending_tasks();
    }

    /// Whether `to` was woken too recently to be woken again.
    fn cooling_down(&self, to: &PushTo) -> bool {
        self.recent.check_key(to).is_err()
    }

    /// Whether `target` was woken about talk at `hub` in the last
    /// [`HUB_WAKE_GAP`].
    fn hub_woke(&self, hub: &str, target: &PushTarget) -> bool {
        self.hub_woken
            .contains_key(&(hub.to_string(), target.endpoint.clone()))
    }

    /// Notes that `target` is woken about talk at `hub` now. False if
    /// another push noted it first.
    fn hub_wakes(&self, hub: &str, target: &PushTarget) -> bool {
        self.hub_woken
            .entry((hub.to_string(), target.endpoint.clone()))
            .or_insert(())
            .is_fresh()
    }

    /// Sends one event to each target not cooling down, a few at a time.
    /// With `hub`, the talk at that other server brought it about, and a
    /// device it woke in the last [`HUB_WAKE_GAP`] is left alone.
    async fn send_all(
        &self,
        db: &Db,
        targets: Vec<PushTarget>,
        event: &PushEvent,
        ttl: Duration,
        urgency: &'static str,
        hub: Option<&str>,
    ) {
        futures_util::stream::iter(targets)
            .filter(|target| {
                // The gap is looked at before the conversation's own
                // cooldown is used up, and taken only once that lets
                // the push go.
                let go = match hub {
                    None => !self.cooling_down(&target.to),
                    Some(hub) => {
                        !self.hub_woke(hub, target)
                            && !self.cooling_down(&target.to)
                            && self.hub_wakes(hub, target)
                    }
                };
                std::future::ready(go)
            })
            .for_each_concurrent(self.at_once, |target| async move {
                self.send(db, &target, event, ttl, urgency).await;
            })
            .await;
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
            self.dropped_per_host.one();
            return;
        }
        let Ok(Ok(_permit)) = tokio::time::timeout(QUEUE_WAIT, self.sending.acquire()).await else {
            self.dropped_at_once.one();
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
            // The error's text would name the endpoint, which is a secret.
            Err(e) => tracing::warn!("push failed: {}", e.without_url()),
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

/// One push per device and conversation per [`COOLDOWN`].
fn cooldowns() -> DefaultKeyedRateLimiter<PushTo> {
    RateLimiter::keyed(Quota::with_period(COOLDOWN).expect("the cooldown is not zero"))
}

/// Endpoints must be `https` on a public host. `allow_local` also lets
/// plain `http` and local addresses through, for tests.
fn check_endpoint(endpoint: &str, allow_local: bool) -> Result<(), String> {
    let url = url::Url::parse(endpoint)
        .map_err(|_| "The push endpoint is not a valid URL.".to_string())?;
    if allow_local {
        return if matches!(url.scheme(), "https" | "http") {
            Ok(())
        } else {
            Err("Push endpoints must use https.".into())
        };
    }
    if url.scheme() != "https" {
        return Err("Push endpoints must use https.".into());
    }
    match url.host() {
        Some(url::Host::Domain(name))
            if !name.eq_ignore_ascii_case("localhost") && name.contains('.') =>
        {
            Ok(())
        }
        Some(url::Host::Ipv4(ip)) if is_public(IpAddr::V4(ip)) => Ok(()),
        Some(url::Host::Ipv6(ip)) if is_public(IpAddr::V6(ip)) => Ok(()),
        _ => Err("Push endpoints must be on a public host.".into()),
    }
}

/// Whether an address is on the public internet.
pub(crate) fn is_public(ip: IpAddr) -> bool {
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
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || (first & 0xffc0) == 0xfec0 // old site local
                || first == 0x2001 && v6.segments()[1] == 0x0db8) // documentation
        }
    }
}

/// Resolves names, keeping only public addresses, so a push endpoint whose
/// name points inside the network is never reached.
pub(crate) struct PublicOnly {
    pub(crate) allow_local: bool,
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
    talk_in(state, None, room.clone(), room, listening).await;
}

/// As [`talk`], for a room whose watches are filed under `filed`: with
/// `hub`, one that server hosts, and a device is woken about its rooms
/// at most once per [`HUB_WAKE_GAP`].
pub(crate) async fn talk_in(
    state: AppState,
    hub: Option<String>,
    filed: String,
    room: String,
    listening: std::collections::HashSet<String>,
) {
    let Some(push) = state.push.clone() else {
        return;
    };
    let targets = match state.db.watches(&filed).await {
        Ok(t) => t,
        Err(e) => return tracing::error!("push targets: {e:#}"),
    };
    let targets = targets
        .into_iter()
        .filter(|(watch, _)| !listening.contains(watch))
        .map(|(_, target)| target)
        .collect();
    let event = PushEvent::Talk { room };
    push.send_all(
        &state.db,
        targets,
        &event,
        Duration::from_secs(300),
        "high",
        hub.as_deref(),
    )
    .await;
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
    push.send_all(
        &state.db,
        targets,
        &PushEvent::Inbox,
        Duration::from_secs(12 * 3600),
        "normal",
        None,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_pushes_are_said_once_a_minute_with_the_count() {
        let dropped = Dropped::new("pushes_at_once");
        assert_eq!(dropped.one(), Some(1), "the first is said at once");
        for _ in 0..5 {
            assert_eq!(dropped.one(), None, "then held back for a minute");
        }
        // As if the minute had passed: the five held back are said together.
        dropped.since_warning.lock().unwrap().1 =
            Some(std::time::Instant::now() - DROP_WARNING_GAP);
        assert_eq!(dropped.one(), Some(6));
    }

    #[test]
    fn only_public_https_endpoints() {
        assert!(check_endpoint("https://push.example.org/upAbC123", false).is_ok());
        assert!(check_endpoint("https://push.example.org:8443/x", false).is_ok());
        for bad in [
            "http://push.example.org/up",
            "https://localhost/up",
            "https://127.0.0.1/up",
            "https://10.0.0.5/up",
            "https://192.168.1.1/up",
            "https://169.254.169.254/latest",
            "https://[::1]/up",
            "https://[fd00::1]/up",
            "https://[fe80::1]/up",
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

    #[test]
    fn a_push_target_shows_no_endpoint_or_keys() {
        let target = PushTarget {
            to: PushTo::Device(7),
            endpoint: "https://push.example.org/secret-endpoint".into(),
            p256dh: vec![0xab; 65],
            auth: vec![0xcd; 16],
        };
        let shown = format!("{target:?}");
        assert!(!shown.contains("secret-endpoint"), "{shown}");
        assert!(!shown.contains("171"), "{shown}");
        assert!(shown.contains("Device(7)"), "{shown}");
    }

    #[test]
    fn a_device_is_pushed_to_once_per_cooldown() {
        let recent = cooldowns();
        let to = PushTo::Device(1);
        assert!(recent.check_key(&to).is_ok());
        assert!(recent.check_key(&to).is_err());
        assert!(recent.check_key(&PushTo::Device(2)).is_ok());
    }
}
