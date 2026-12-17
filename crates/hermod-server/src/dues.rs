//! Changes to rooms' encrypted groups that are due
//! ([`hermod_proto::due`]). The server holds none of a group's keys and
//! makes no change itself: it keeps each due and asks one connection at a
//! time to carry the room's dues out. Another is asked after [`CARRY`]
//! without a commit, or once the one asked refuses. A due is done once
//! the server takes a commit that names it; then the room's other
//! connections are told of those their apps say something about.

use std::time::{Duration, Instant};

use hermod_proto::RoomEvent;
use hermod_proto::due::{CARRY_SECONDS, Due, DueRefusal};
use hermod_proto::keys::SignedDeviceList;

use crate::rooms::RoomConnId;
use crate::{AppState, history};

/// How long the connection asked to carry a room's dues has before
/// another is asked.
pub(crate) const CARRY: Duration = Duration::from_secs(CARRY_SECONDS);

/// How often rooms whose carrier left or took too long are looked for.
const CHECK_EVERY: Duration = Duration::from_secs(5);

/// How often rooms due fresh keys, and dues the command line raised, are
/// looked for.
const LOOK_EVERY: Duration = Duration::from_secs(30);

/// How long a due nobody carried out is kept, in seconds.
pub(crate) const KEEP_SECONDS: i64 = 7 * 86_400;

/// The account whose end a due is about, as servers compare addresses:
/// its devices are not asked to carry it.
pub(crate) fn subject(due: &Due) -> Option<String> {
    match due {
        Due::GuestEnded { account, .. } => Some(hermod_proto::account_key(account)),
        Due::Kicked { action } => Some(hermod_proto::account_key(&action.action.account)),
        Due::Closed { closure } => Some(hermod_proto::account_key(&closure.account)),
        _ => None,
    }
}

/// Whether the room's apps say something of a due once it is carried
/// out: who was put out, and why.
fn told(due: &Due) -> bool {
    matches!(
        due,
        Due::Kicked { .. } | Due::Banned { .. } | Due::GuestEnded { .. } | Due::Closed { .. }
    )
}

/// Keeps `due` for `room` and asks someone to carry it out, unless
/// someone carries the room's dues already: then they are asked for it
/// too. New rules or a new staff list (`rules`) go to every connection
/// instead, which fetches them before it acts on any later due; no
/// commit carries it.
pub(crate) async fn raise(state: &AppState, room: &str, due: Due) -> anyhow::Result<u64> {
    let id = state.db.add_due(room, &due, history::now()).await?;
    if due == Due::Rules {
        state.db.dues_done(room, &[id]).await?;
        state.rooms.lock().broadcast_all(
            room,
            &RoomEvent::Due {
                room: room.to_string(),
                id,
                carry: false,
                due,
            },
        );
    } else {
        assign(state, room, Instant::now()).await?;
    }
    Ok(id)
}

/// Asks a connection in `room` to carry its dues, if any wait and
/// nobody was asked lately.
pub(crate) async fn assign(state: &AppState, room: &str, now: Instant) -> anyhow::Result<()> {
    let dues = state.db.dues(room).await?;
    state.rooms.lock().ask_carrier(room, &dues, now);
    Ok(())
}

/// The account `user_id`, at `address`, signed a new list of its
/// devices: the rooms it is known to be in (the invite-only channels it
/// is a member of, and those its connections have open) are due taking
/// out the devices that are not on it. The account's own devices carry
/// the list into every other room they are in.
pub(crate) async fn devices_changed(
    state: &AppState,
    user_id: i64,
    address: &str,
    list: &SignedDeviceList,
) -> anyhow::Result<()> {
    let due = Due::Devices {
        address: address.to_string(),
        list: list.clone(),
    };
    // The hubs of the rooms this server's devices have open elsewhere,
    // unless the account keeps to this server.
    if let Some(federation) = &state.federation
        && !state
            .db
            .account_by_id(user_id)
            .await?
            .is_some_and(|account| account.local)
    {
        federation.tell_hubs(&state.db, &due).await?;
    }
    in_rooms_of(state, user_id, address, due).await
}

/// Raises `due`, about the account at `address`, numbered `user_id`
/// here (below zero for another server's), in each room this server
/// hosts that the account is a member of or has open.
pub(crate) async fn in_rooms_of(
    state: &AppState,
    user_id: i64,
    address: &str,
    due: Due,
) -> anyhow::Result<()> {
    let mut rooms = state.db.member_rooms(user_id).await?;
    let open = if user_id > 0 {
        state.rooms.lock().open_rooms_of(&[user_id], &[])
    } else {
        let remote = [hermod_proto::account_key(address)];
        state.rooms.lock().open_rooms_of(&[], &remote)
    };
    rooms.extend(open);
    rooms.sort_unstable();
    rooms.dedup();
    for room in rooms {
        if user_id > 0 && matches!(due, Due::Devices { .. }) && state.db.observes(&room).await? {
            // The directory transaction covered all hosted admissions.
            continue;
        }
        raise(state, &room, due.clone()).await?;
    }
    Ok(())
}

/// Sends the closures this server made since it last looked to the
/// hubs it has live links to. A hub with no link learns of one from the
/// account's directory entry.
pub(crate) async fn send_closures(state: &AppState) -> anyhow::Result<()> {
    let Some(federation) = &state.federation else {
        return Ok(());
    };
    for closure in state.db.take_unsent_closures().await? {
        federation
            .tell_hubs(&state.db, &Due::Closed { closure })
            .await?;
    }
    Ok(())
}

/// A connection opened `room`: if dues wait there and nobody carries
/// them, someone is asked, after a restart too.
pub(crate) async fn opened(state: &AppState, room: &str) -> anyhow::Result<()> {
    assign(state, room, Instant::now()).await
}

/// The server took a commit of `conn`'s in `room` that carries out the
/// dues `ids`: they are done, the room's other connections are told of
/// those their apps say something about, and someone is asked for the
/// rest.
pub(crate) async fn carried(
    state: &AppState,
    conn: RoomConnId,
    room: &str,
    ids: &[u64],
) -> anyhow::Result<()> {
    let done = state.db.dues_done(room, ids).await?;
    {
        let mut rooms = state.rooms.lock();
        rooms.carried(room, conn);
        for (id, due) in done.into_iter().filter(|(_, due)| told(due)) {
            rooms.broadcast_except(
                room,
                conn,
                &RoomEvent::Due {
                    room: room.to_string(),
                    id,
                    carry: false,
                    due,
                },
            );
        }
    }
    assign(state, room, Instant::now()).await
}

/// `conn` will not carry the due `id` of `room`: another connection is
/// asked. One that every connection in the room refused is given up.
pub(crate) async fn refused(
    state: &AppState,
    conn: RoomConnId,
    room: &str,
    id: u64,
    reason: DueRefusal,
) -> anyhow::Result<()> {
    tracing::debug!(id, ?reason, "a due was refused");
    if state.rooms.lock().due_refused(room, id, conn) {
        state.db.dues_done(room, &[id]).await?;
    }
    assign(state, room, Instant::now()).await
}

/// Asks again in rooms whose carrier left or took too long, asks for
/// fresh keys where they are due, and gives up dues nobody carried out
/// for a week, for as long as the server runs.
pub(crate) async fn sweeper(state: AppState) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut swept = Instant::now();
    let mut looked = Instant::now();
    loop {
        tick.tick().await;
        crate::rooms::nomination::pending(&state).await;
        if let Err(e) = retry(&state, Instant::now()).await {
            tracing::error!("asking for dues to be carried: {e:#}");
        }
        if looked.elapsed() >= LOOK_EVERY {
            looked = Instant::now();
            if let Err(e) = ask_refreshes(&state, history::now()).await {
                tracing::error!("asking for fresh keys: {e:#}");
            }
            if let Err(e) = pick_up(&state).await {
                tracing::error!("asking for dues raised elsewhere: {e:#}");
            }
            // The live change owns delivery through its session teardown.
            let _publishing = state.account_changes.lock().await;
            if let Err(e) = send_closures(&state).await {
                tracing::error!("telling other servers of closed accounts: {e:#}");
            }
        }
        if swept.elapsed() >= Duration::from_secs(3600) {
            swept = Instant::now();
            if let Err(e) = state.db.sweep_dues(history::now() - KEEP_SECONDS).await {
                tracing::error!("giving up old dues: {e:#}");
            }
            if let Err(e) = state.db.sweep_handoffs(history::now() - KEEP_SECONDS).await {
                tracing::error!("dropping old history bundles: {e:#}");
            }
        }
    }
}

/// Asks the members of each room where something was said since its
/// keys were last refreshed, long enough ago, for fresh keys, and to take
/// out the devices that stayed away longer than the server allows. A
/// room nobody has open waits for someone to open it, and a room that
/// has a refresh waiting gets no other.
pub(crate) async fn ask_refreshes(state: &AppState, now: i64) -> anyhow::Result<()> {
    let settings = state.settings();
    let every = i64::from(settings.refresh_hours) * 3600;
    for room in state.db.refreshes_due(now, every).await? {
        if !state.rooms.lock().has_anyone(&room) {
            continue;
        }
        let waiting = state.db.dues(&room).await?;
        if !waiting.iter().any(|(_, due)| *due == Due::Refresh) {
            raise(state, &room, Due::Refresh).await?;
        }
        if state.db.observes(&room).await? {
            let _writing = state.room_locks.lock(&room).await;
            state
                .observe_idle(&room, now, crate::clock::may_delete_by_time())
                .await?;
            state.rooms.lock().stop_paused();
        } else if !waiting
            .iter()
            .any(|(_, due)| matches!(due, Due::Idle { .. }))
        {
            raise(
                state,
                &room,
                Due::Idle {
                    days: settings.idle_days,
                },
            )
            .await?;
        }
        state.db.refreshed(&room, now).await?;
    }
    Ok(())
}

/// Asks someone in each open room for the dues another process raised
/// there, such as the command line closing an account.
async fn pick_up(state: &AppState) -> anyhow::Result<()> {
    for room in state.db.rooms_with_dues().await? {
        if state.rooms.lock().has_anyone(&room) {
            assign(state, &room, Instant::now()).await?;
        }
    }
    Ok(())
}

/// Asks someone else in each room whose carrier left or took too long
/// at `now`.
pub(crate) async fn retry(state: &AppState, now: Instant) -> anyhow::Result<()> {
    let waiting = state.rooms.lock().waiting_for_carrier(now);
    for room in waiting {
        assign(state, &room, now).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use crate::hub::{OutRx, Outbound, SendBudget, out_queue};
    use crate::rooms::Sink;

    async fn state(db: Db) -> AppState {
        state_with(db, crate::config::KeysSection::default()).await
    }

    async fn state_with(db: Db, keys: crate::config::KeysSection) -> AppState {
        let config = crate::Config {
            domain: "example.org".into(),
            keys,
            ..crate::Config::default()
        };
        AppState::open(std::sync::Arc::new(config), db, false)
            .await
            .unwrap()
    }

    /// The dues a connection was asked to carry, as they came.
    fn asked(rx: &mut OutRx) -> Vec<Due> {
        let mut out = Vec::new();
        while let Some(Outbound::Text(text)) = rx.try_next() {
            if let Ok(hermod_proto::ServerMessage::Room {
                event: RoomEvent::Due {
                    carry: true, due, ..
                },
            }) = hermod_proto::ServerMessage::from_json(&text)
            {
                out.push(due);
            }
        }
        out
    }

    /// A room where something was said is asked for fresh keys once the
    /// time comes, with how long devices may stay away; one nobody has
    /// open waits until someone does; neither is asked again before
    /// something is said again, and never twice while one waits.
    #[tokio::test]
    async fn rooms_where_something_was_said_are_asked_for_fresh_keys() {
        let keys = crate::config::KeysSection {
            refresh_hours: 4,
            idle_days: 45,
        };
        let state = state_with(Db::open_in_memory().await.unwrap(), keys).await;
        let (_kim, mut kim_rx) = connect(&state, "kim@example.org", "used");
        let now = history::now();
        for room in ["used", "empty"] {
            state.db.note_said(room, now).await.unwrap();
        }
        let every = 4 * 3600;
        ask_refreshes(&state, now + every - 1).await.unwrap();
        assert!(asked(&mut kim_rx).is_empty());
        ask_refreshes(&state, now + every).await.unwrap();
        assert_eq!(asked(&mut kim_rx), [Due::Refresh, Due::Idle { days: 45 }]);
        assert_eq!(
            state.db.refreshes_due(now + every, every).await.unwrap(),
            ["empty"]
        );
        // Nothing said since: not asked again.
        ask_refreshes(&state, now + 3 * every).await.unwrap();
        assert!(asked(&mut kim_rx).is_empty());
        // Said again, with the first still waiting: no second one.
        state.db.note_said("used", now + 3 * every).await.unwrap();
        ask_refreshes(&state, now + 3 * every).await.unwrap();
        assert!(asked(&mut kim_rx).is_empty());
        assert_eq!(state.db.dues("used").await.unwrap().len(), 2);
    }

    /// What a server's owners set from the apps counts over the config
    /// file, and stays after a restart.
    #[tokio::test]
    async fn the_owners_key_times_count_over_the_config() {
        let keys = crate::config::KeysSection {
            refresh_hours: 4,
            idle_days: 45,
        };
        let db = Db::open_in_memory().await.unwrap();
        let state = state_with(db.clone(), keys.clone()).await;
        let change = hermod_proto::SettingsChange {
            refresh_hours: Some(6),
            idle_days: Some(60),
            ..Default::default()
        };
        let after = state.settings().changed(&change).unwrap();
        crate::settings::save(&state.db, &change, &after)
            .await
            .unwrap();
        // As after a restart, with the same config.
        let state = state_with(db, keys).await;
        assert_eq!(
            (state.settings().refresh_hours, state.settings().idle_days),
            (6, 60)
        );
        let (_kim, mut kim_rx) = connect(&state, "kim@example.org", "used");
        let now = history::now();
        state.db.note_said("used", now).await.unwrap();
        ask_refreshes(&state, now + 4 * 3600).await.unwrap();
        assert!(asked(&mut kim_rx).is_empty());
        ask_refreshes(&state, now + 6 * 3600).await.unwrap();
        assert_eq!(asked(&mut kim_rx), [Due::Refresh, Due::Idle { days: 60 }]);
    }

    /// A connection of `account` with `room` open, and what it is sent.
    fn connect(state: &AppState, account: &str, room: &str) -> (RoomConnId, OutRx) {
        let (tx, rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
        let mut rooms = state.rooms.lock();
        let conn = rooms.connect(Sink::Device(tx), account.into(), 1, None);
        rooms.open(conn, room, vec![1], None, 10).unwrap();
        (conn, rx)
    }

    /// The dues a connection was sent, with whether it was asked to
    /// carry each; other events are skipped.
    fn dues(rx: &mut OutRx) -> Vec<(u64, bool)> {
        let mut out = Vec::new();
        while let Some(Outbound::Text(text)) = rx.try_next() {
            if let Ok(hermod_proto::ServerMessage::Room {
                event: RoomEvent::Due { id, carry, .. },
            }) = hermod_proto::ServerMessage::from_json(&text)
            {
                out.push((id, carry));
            }
        }
        out
    }

    /// While someone talks, nobody is asked to carry a due, so that no
    /// commit lands in the voice message; once it ends, one is asked.
    #[tokio::test]
    async fn no_due_is_carried_during_a_talk() {
        use hermod_proto::moderation::{PacketLength, VoiceQuality};
        let state = state(Db::open_in_memory().await.unwrap()).await;
        let (kim, mut kim_rx) = connect(&state, "kim@example.org", "r");
        let (_bo, mut bo_rx) = connect(&state, "bo@example.org", "r");
        let limits = (VoiceQuality::High, PacketLength::default());
        let permit = state
            .db
            .send_permit("r", 1, None, None)
            .await
            .unwrap()
            .unwrap();
        let talking = state.rooms.lock().talk_start(
            kim,
            "r",
            &permit,
            Vec::new(),
            None,
            None,
            None,
            VoiceQuality::Standard,
            limits,
        );
        assert!(talking.is_some());
        let due = raise(&state, "r", Due::Refresh).await.unwrap();
        retry(&state, Instant::now() + CARRY).await.unwrap();
        assert!(dues(&mut kim_rx).is_empty());
        assert!(dues(&mut bo_rx).is_empty());

        state.rooms.lock().talk_end(kim, None);
        retry(&state, Instant::now()).await.unwrap();
        assert_eq!(dues(&mut kim_rx), [(due, true)]);
    }

    /// One connection at a time carries a room's dues; another is asked
    /// when it takes too long or refuses; a commit that names them makes
    /// them done.
    #[tokio::test]
    async fn one_carrier_at_a_time() {
        let state = state(Db::open_in_memory().await.unwrap()).await;
        let (kim, mut kim_rx) = connect(&state, "kim@example.org", "r");
        let (bo, mut bo_rx) = connect(&state, "bo@example.org", "r");
        let first = raise(&state, "r", Due::Refresh).await.unwrap();
        let second = raise(&state, "r", Due::Idle { days: 90 }).await.unwrap();
        // Kim's device, longest in the room, is asked to carry both;
        // nobody else hears of them.
        assert_eq!(dues(&mut kim_rx), [(first, true), (second, true)]);
        assert!(dues(&mut bo_rx).is_empty());

        // Not long enough: nobody else is asked.
        retry(&state, Instant::now() + CARRY / 2).await.unwrap();
        assert!(dues(&mut bo_rx).is_empty());
        // Too long: Bo's device is asked.
        retry(&state, Instant::now() + CARRY).await.unwrap();
        assert_eq!(dues(&mut bo_rx), [(first, true), (second, true)]);
        assert!(dues(&mut kim_rx).is_empty());

        // Bo's refuses the refresh: Kim's is asked again.
        refused(&state, bo, "r", first, DueRefusal::NotYet)
            .await
            .unwrap();
        assert_eq!(dues(&mut kim_rx), [(first, true), (second, true)]);
        // Kim's refuses it too: everyone did, and it is given up.
        refused(&state, kim, "r", first, DueRefusal::NotYet)
            .await
            .unwrap();
        assert_eq!(state.db.dues("r").await.unwrap().len(), 1);
        // Bo's is asked for the other.
        assert_eq!(dues(&mut bo_rx), [(second, true)]);

        // A commit that carries the other out makes it done; nobody is
        // told of a refresh or an idle device's going.
        carried(&state, bo, "r", &[second]).await.unwrap();
        assert!(state.db.dues("r").await.unwrap().is_empty());
        assert!(
            state
                .rooms
                .lock()
                .waiting_for_carrier(Instant::now() + CARRY)
                .is_empty()
        );
        assert!(dues(&mut kim_rx).is_empty());
        assert!(dues(&mut bo_rx).is_empty());
    }

    /// Nobody carries out the end of their own account, and the others
    /// hear of it once it is carried out.
    #[tokio::test]
    async fn nobody_carries_their_own_end() {
        use hermod_proto::due::{ClosureKind, ServerAccountClosure};
        let state = state(Db::open_in_memory().await.unwrap()).await;
        let (_sam, mut sam_rx) = connect(&state, "sam@example.org", "r");
        let (kim, mut kim_rx) = connect(&state, "kim@example.org", "r");
        let (_bo, mut bo_rx) = connect(&state, "bo@example.org", "r");
        let closure = ServerAccountClosure {
            account: "Sam@example.org".into(),
            kind: ClosureKind::Deleted,
            at: 1,
            key: "k".into(),
            signature: Vec::new(),
        };
        let id = raise(&state, "r", Due::Closed { closure }).await.unwrap();
        assert!(dues(&mut sam_rx).is_empty());
        assert_eq!(dues(&mut kim_rx), [(id, true)]);
        carried(&state, kim, "r", &[id]).await.unwrap();
        assert_eq!(dues(&mut bo_rx), [(id, false)]);
        assert_eq!(dues(&mut sam_rx), [(id, false)]);
        assert!(dues(&mut kim_rx).is_empty());
    }

    /// Dues are kept across a restart, and one who opens the room then
    /// is asked to carry them. New rules go to everyone, and are not
    /// kept.
    #[tokio::test]
    async fn dues_outlast_a_restart() {
        let db = Db::open_in_memory().await.unwrap();
        let before = state(db.clone()).await;
        let id = raise(&before, "r", Due::Refresh).await.unwrap();
        drop(before);
        let after = state(db).await;
        let (_kim, mut kim_rx) = connect(&after, "kim@example.org", "r");
        opened(&after, "r").await.unwrap();
        assert_eq!(dues(&mut kim_rx), [(id, true)]);
        let rules = raise(&after, "r", Due::Rules).await.unwrap();
        assert_eq!(dues(&mut kim_rx), [(rules, false)]);
        assert_eq!(after.db.dues("r").await.unwrap(), [(id, Due::Refresh)]);
    }
}
