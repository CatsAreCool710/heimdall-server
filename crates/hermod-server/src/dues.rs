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

use crate::rooms::RoomConnId;
use crate::{AppState, history};

/// How long the connection asked to carry a room's dues has before
/// another is asked.
pub(crate) const CARRY: Duration = Duration::from_secs(CARRY_SECONDS);

/// How often rooms whose carrier left or took too long are looked for.
const CHECK_EVERY: Duration = Duration::from_secs(5);

/// How long a due nobody carried out is kept, in seconds.
const KEEP_SECONDS: i64 = 7 * 86_400;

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
    tracing::debug!(room, id, ?reason, "a due was refused");
    if state.rooms.lock().due_refused(room, id, conn) {
        state.db.dues_done(room, &[id]).await?;
    }
    assign(state, room, Instant::now()).await
}

/// Asks again in rooms whose carrier left or took too long, and gives
/// up dues nobody carried out for a week, for as long as the server runs.
pub(crate) async fn sweeper(state: AppState) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut swept = Instant::now();
    loop {
        tick.tick().await;
        if let Err(e) = retry(&state, Instant::now()).await {
            tracing::error!("asking for dues to be carried: {e:#}");
        }
        if swept.elapsed() >= Duration::from_secs(3600) {
            swept = Instant::now();
            if let Err(e) = state.db.sweep_dues(history::now() - KEEP_SECONDS).await {
                tracing::error!("giving up old dues: {e:#}");
            }
        }
    }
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
        let config = crate::Config {
            domain: "example.org".into(),
            ..crate::Config::default()
        };
        AppState::open(std::sync::Arc::new(config), db, false)
            .await
            .unwrap()
    }

    /// A connection of `account` with `room` open, and what it is sent.
    fn connect(state: &AppState, account: &str, room: &str) -> (RoomConnId, OutRx) {
        let (tx, rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
        let mut rooms = state.rooms.lock();
        let conn = rooms.connect(Sink::Device(tx), account.into(), 1);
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
