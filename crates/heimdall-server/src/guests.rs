//! Guest passes: the server puts a guest out of an invite-only channel
//! when the pass ends, and tells the channel's admins and owners when
//! the channel is due a move to a new key, which the guests who left
//! still hold.

use std::collections::BTreeMap;
use std::time::Duration;

use heimdall_proto::RoomEvent;
use heimdall_proto::moderation::Level;

use crate::{AppState, history};

/// How often the passes that are over are looked for.
const CHECK_EVERY: Duration = Duration::from_secs(2);

/// Ends guest passes as they run out, for as long as the server runs.
pub(crate) async fn sweeper(state: AppState) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(e) = end_guests(&state, None).await {
            tracing::error!("ending guest passes: {e:#}");
        }
        if let Err(e) = tell_key_moves(&state).await {
            tracing::error!("telling of key moves that are due: {e:#}");
        }
    }
}

/// Ends the guest passes that are over, in `room` only if one is given:
/// each guest's connections are put out and told, the membership is
/// forgotten, and the room is told who left and who is still a guest.
/// Someone on the channel's staff is kept, as a member whose time does
/// not end.
pub(crate) async fn end_guests(state: &AppState, room: Option<&str>) -> anyhow::Result<()> {
    let now = history::now();
    let domain = &state.config.domain;
    let over = state.db.guests(room, Some(now), domain).await?;
    if over.is_empty() {
        return Ok(());
    }
    let mut ended: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unwatch = Vec::new();
    for guest in over {
        let staff = state
            .db
            .channel_by_room(&guest.room)
            .await?
            .and_then(|(_, channel)| channel)
            .and_then(|c| c.admins(None))
            .is_some_and(|a| a.roster.level_of(&guest.address).is_some());
        if staff {
            state.db.keep_guest(&guest.room, guest.user_id).await?;
            ended.entry(guest.room).or_default();
            continue;
        }
        if !state.db.end_guest(&guest.room, guest.user_id, now).await? {
            continue;
        }
        let watches = state.rooms.lock().put_out_account(
            &guest.room,
            guest.user_id,
            &guest.address,
            &RoomEvent::GuestEnded {
                room: guest.room.clone(),
            },
        );
        unwatch.extend(watches.into_iter().map(|w| (guest.room.clone(), w)));
        ended.entry(guest.room).or_default().push(guest.address);
    }
    for (room, who) in ended {
        let guests = state.db.guest_infos(&room, domain).await?;
        let rooms = state.rooms.lock();
        if !who.is_empty() {
            rooms.broadcast_all(
                &room,
                &RoomEvent::GuestsEnded {
                    room: room.clone(),
                    who,
                },
            );
        }
        rooms.broadcast_all(
            &room,
            &RoomEvent::Passes {
                room: room.clone(),
                guests,
            },
        );
    }
    for (room, watch) in unwatch {
        state.db.unwatch(&room, &watch).await?;
    }
    Ok(())
}

/// Tells the connected admins and owners of each channel that is due a
/// move to a new key. A channel none of them has open is told of when
/// one opens it.
async fn tell_key_moves(state: &AppState) -> anyhow::Result<()> {
    let now = history::now();
    for room in state.db.key_moves_to_tell(now).await? {
        let told = state.rooms.lock().tell_staff(
            &room,
            Level::Admin,
            &RoomEvent::KeyMoveDue { room: room.clone() },
        );
        if told {
            state.db.told_key_move(&room, now).await?;
        }
    }
    Ok(())
}
