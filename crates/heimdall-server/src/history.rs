//! Stored history: recording turns for those who miss them, how long each
//! conversation keeps what, and the server's announcements and message of
//! the day.
//!
//! Everything stored here is sealed on the devices: the server keeps the
//! bytes for a while, numbers them, and deletes them on time, but cannot
//! open them. Only announcements and the message of the day are the
//! server's own words, and say so.

use std::time::{Duration, Instant};

use heimdall_proto::moderation::ChannelState;
use heimdall_proto::{Retention, RoomEvent, ServerMessage};

use crate::AppState;

/// The most one recording keeps: a turn at the longest allowed, at a
/// generous bitrate. Frames past it are relayed but not kept.
const MAX_RECORDING: usize = 8 << 20;

/// Turns shorter than this are a stray key press, and are not kept.
const SHORTEST_TURN: Duration = Duration::from_millis(500);

/// How often what is past its time is deleted.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// The settings key of the message of the day set by an admin.
const MOTD_SETTING: &str = "motd";

pub(crate) fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A turn being recorded as it is relayed: its sealed frames, which the
/// server cannot open.
pub struct Recording {
    room: String,
    owner: Option<Vec<u8>>,
    note: Vec<u8>,
    epoch: u64,
    at: i64,
    started: Instant,
    frames: Vec<Vec<u8>>,
    bytes: usize,
}

impl Recording {
    pub fn new(room: &str, owner: Option<Vec<u8>>, note: Vec<u8>, epoch: u64) -> Recording {
        Recording {
            room: room.to_string(),
            owner,
            note,
            epoch,
            at: now(),
            started: Instant::now(),
            frames: Vec::new(),
            bytes: 0,
        }
    }

    pub fn add(&mut self, frame: &[u8]) {
        if self.bytes + frame.len() <= MAX_RECORDING {
            self.bytes += frame.len();
            self.frames.push(frame.to_vec());
        }
    }

    pub fn worth_keeping(&self) -> bool {
        !self.frames.is_empty() && self.started.elapsed() >= SHORTEST_TURN
    }
}

/// How much of a room's history is kept: the server's setting, lowered by
/// a channel's signed rules or by the people of a contact conversation.
pub(crate) async fn retention(
    state: &AppState,
    room: &str,
    channel: Option<&Option<ChannelState>>,
) -> anyhow::Result<Retention> {
    let server = state.config.history;
    Ok(match channel {
        Some(state) => server.min(channel_retention(room, state.as_ref())),
        None => server.min(
            state
                .db
                .room_retention(room)
                .await?
                .unwrap_or(Retention::ANY),
        ),
    })
}

/// What a channel's rules say about its history.
pub(crate) fn channel_retention(room: &str, channel: Option<&ChannelState>) -> Retention {
    channel
        .and_then(|c| crate::rooms::server_rules(c, room))
        .and_then(|p| p.history)
        .unwrap_or(Retention::ANY)
}

/// What a person may be given of a room's text and voice: the room's
/// setting lowered by their own.
pub(crate) fn person(room: Retention, keep: Retention) -> Retention {
    room.min(keep)
}

/// Stores finished recordings, and tells the room each one is there.
pub(crate) fn start_recorder(state: &AppState) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Recording>();
    state.rooms.lock().set_recorder(tx);
    let state = state.clone();
    tokio::spawn(async move {
        while let Some(r) = rx.recv().await {
            let millis = r.started.elapsed().as_millis().min(u32::MAX as u128) as u32;
            let stored = state
                .db
                .store_turn(crate::db::NewTurn {
                    room: &r.room,
                    owner: r.owner.as_deref(),
                    at: r.at,
                    note: &r.note,
                    frames: &r.frames,
                    epoch: r.epoch,
                    millis,
                })
                .await;
            match stored {
                Ok(turn) => {
                    let retention = state.rooms.lock().retention(&r.room);
                    if let Some(retention) = retention
                        && let Err(e) = state.db.prune_room(&r.room, retention, now()).await
                    {
                        tracing::error!("pruning a room's history: {e:#}");
                    }
                    state.rooms.lock().broadcast_all(
                        &r.room,
                        &RoomEvent::TurnStored {
                            room: r.room.clone(),
                            turn,
                        },
                    );
                }
                Err(e) => tracing::error!("storing a turn: {e:#}"),
            }
        }
    });
}

/// Every minute: deletes history past its time, holds stored voice under
/// its cap, and sends announcements and message-of-the-day changes made
/// from the command line while the server runs.
pub(crate) fn start_sweeper(state: &AppState) {
    let state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_EVERY);
        let mut announced = state.db.last_announcement_id().await.unwrap_or(0);
        let mut motd = current_motd(&state).await.ok().flatten();
        loop {
            tick.tick().await;
            if let Err(e) = sweep(&state).await {
                tracing::error!("sweeping history: {e:#}");
            }
            match state.db.announcements_after(announced, now()).await {
                Ok(new) => {
                    for (id, at, text) in new {
                        send_announcement(&state, id, at, &text).await;
                        announced = announced.max(id);
                    }
                }
                Err(e) => tracing::error!("checking announcements: {e:#}"),
            }
            if let Ok(current) = current_motd(&state).await
                && current != motd
            {
                motd = current.clone();
                send_all(&state, &ServerMessage::Motd { motd: current });
            }
        }
    });
}

async fn sweep(state: &AppState) -> anyhow::Result<()> {
    let now = now();
    for room in state.db.rooms_with_items().await? {
        let channel = state.db.channel_by_room(&room).await?.map(|(_, c)| c);
        let keep = retention(state, &room, channel.as_ref()).await?;
        state.db.prune_room(&room, keep, now).await?;
    }
    state.db.cap_voice(state.config.voice_total).await?;
    state.db.sweep_announcements(now).await
}

/// Sends a message to every logged-in connection.
fn send_all(state: &AppState, msg: &ServerMessage) -> Vec<i64> {
    let mut hub = state.hub.lock();
    let sessions = hub.sessions();
    for s in &sessions {
        hub.send(s.conn, msg);
    }
    sessions.into_iter().map(|s| s.user_id).collect()
}

/// Sends an announcement to everyone logged in, and notes they have it.
async fn send_announcement(state: &AppState, id: i64, at: i64, text: &str) {
    let msg = ServerMessage::Announcement {
        id,
        at,
        text: text.to_string(),
    };
    let mut users = send_all(state, &msg);
    users.sort_unstable();
    users.dedup();
    for user in users {
        if let Err(e) = state.db.set_seen_announcement(user, id).await {
            tracing::error!("noting an announcement: {e:#}");
        }
    }
}

/// Checks an announcement's or message of the day's text.
pub(crate) fn check_text(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.chars().count() > heimdall_proto::MAX_ANNOUNCEMENT_CHARS {
        return Err(format!(
            "that is longer than {} characters",
            heimdall_proto::MAX_ANNOUNCEMENT_CHARS
        ));
    }
    Ok(text.to_string())
}

/// Sends an announcement to every user: now to those logged in, at their
/// next login to the others, until it expires. Returns its id.
pub(crate) async fn announce(state: &AppState, text: &str) -> Result<i64, String> {
    let text = check_text(text)?;
    if text.is_empty() {
        return Err("an announcement needs some text".into());
    }
    let at = now();
    let expires = at + i64::from(state.config.announcement_days) * 86_400;
    let id = state
        .db
        .add_announcement(at, &text, expires)
        .await
        .map_err(|e| {
            tracing::error!("storing an announcement: {e:#}");
            "server error".to_string()
        })?;
    send_announcement(state, id, at, &text).await;
    Ok(id)
}

/// The message of the day: the one an admin set, or the config's.
pub(crate) async fn current_motd(state: &AppState) -> anyhow::Result<Option<String>> {
    Ok(match state.db.setting(MOTD_SETTING).await? {
        Some(set) => Some(set).filter(|m| !m.is_empty()),
        None => state.config.motd.clone(),
    })
}

/// Sets the message of the day (`None` for none), and sends it to everyone
/// logged in.
pub(crate) async fn set_motd(state: &AppState, motd: Option<&str>) -> Result<(), String> {
    let motd = match motd {
        Some(text) => check_text(text)?,
        None => String::new(),
    };
    state
        .db
        .set_setting(MOTD_SETTING, &motd)
        .await
        .map_err(|e| {
            tracing::error!("storing the message of the day: {e:#}");
            "server error".to_string()
        })?;
    let motd = Some(motd).filter(|m| !m.is_empty());
    send_all(state, &ServerMessage::Motd { motd });
    Ok(())
}

/// Announcements an account has not been given yet, oldest first. Note
/// them given ([`crate::db::Db::set_seen_announcement`]) once they went out.
pub(crate) async fn waiting_announcements(
    state: &AppState,
    user_id: i64,
) -> anyhow::Result<Vec<ServerMessage>> {
    let seen = state.db.seen_announcement(user_id).await?;
    let waiting = state.db.announcements_after(seen, now()).await?;
    Ok(waiting
        .into_iter()
        .map(|(id, at, text)| ServerMessage::Announcement { id, at, text })
        .collect())
}

/// For the command line: removes an admin's message of the day, so the
/// config's holds again.
pub async fn reset_motd(db: &crate::Db) -> anyhow::Result<()> {
    db.delete_setting(MOTD_SETTING).await
}

/// For the command line: sets the message of the day, `""` for none.
pub async fn store_motd(db: &crate::Db, motd: &str) -> anyhow::Result<()> {
    let motd = check_text(motd).map_err(|e| anyhow::anyhow!(e))?;
    db.set_setting(MOTD_SETTING, &motd).await
}

/// For the command line: stores an announcement. The running server sends
/// it within a minute.
pub async fn store_announcement(db: &crate::Db, text: &str, keep_days: u32) -> anyhow::Result<i64> {
    let text = check_text(text).map_err(|e| anyhow::anyhow!(e))?;
    anyhow::ensure!(!text.is_empty(), "an announcement needs some text");
    let at = now();
    db.add_announcement(at, &text, at + i64::from(keep_days) * 86_400)
        .await
}
