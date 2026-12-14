//! Stored history: recording turns for those who miss them, how long each
//! conversation keeps what, and the server's announcements and message of
//! the day.
//!
//! Everything stored here is sealed on the devices: the server keeps the
//! bytes for a while, numbers them, and deletes them on time, but cannot
//! open them. Only announcements and the message of the day are the
//! server's own words, and say so.

use std::time::{Duration, Instant};

use hermod_proto::moderation::ChannelState;
use hermod_proto::{
    MAX_FRAME, MAX_NOTE, MAX_STORED_TURN, MAX_TURN_PART, Retention, RoomEvent, ServerMessage,
};

use crate::AppState;

/// The most frames one recording keeps: a talk as long as the longest
/// talk time limit, with frames shorter than the apps send; frames past
/// it are relayed but not kept. Bytes are capped by [`MAX_STORED_TURN`].
pub(crate) const MAX_TURN_FRAMES: usize =
    crate::throttle::FRAMES_PER_SECOND as usize * hermod_proto::MOST_TALK_SECONDS as usize;

/// Room for everything else in a `Turn` answer: the JSON around it and the
/// room id.
const TURN_ENVELOPE: usize = 4 * 1024;

// Each part of a stored talk, with its talk note, fits one frame of the
// connection.
const _: () = assert!(MAX_TURN_PART + MAX_NOTE.div_ceil(3) * 4 + TURN_ENVELOPE <= MAX_FRAME);

/// The answer to `FetchTurn` for `turn`, stored in `room`: its parts, in
/// order ([`hermod_proto::turn_parts`]).
pub(crate) fn turn_answer(room: &str, turn: &crate::db::StoredTurn) -> Vec<RoomEvent> {
    let parts = hermod_proto::turn_parts(&turn.frames);
    let last = parts.len().saturating_sub(1);
    parts
        .into_iter()
        .enumerate()
        .map(|(n, (from, frames))| RoomEvent::Turn {
            room: room.to_string(),
            seq: turn.seq,
            at: turn.at,
            epoch: turn.epoch,
            note: turn.note.clone(),
            from,
            frames: frames.to_vec(),
            more: n < last,
        })
        .collect()
}

/// Finished recordings waiting to be stored. Past it they are dropped,
/// and the turns were only live.
const RECORDER_QUEUE: usize = 64;

/// Turns shorter than this are a stray key press, and are not kept.
const SHORTEST_TURN: Duration = Duration::from_millis(500);

/// How often what is past its time is deleted.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// The settings key of the message of the day set by an admin.
const MOTD_SETTING: &str = "motd";

/// Now, in seconds since 1970, by the server's one clock (a debug build may
/// be set off for tests).
pub fn now() -> i64 {
    jiff::Timestamp::now().as_second() + test_clock_offset()
}

/// Tests set `HERMOD_TEST_CLOCK_OFFSET` (seconds) to run a server whose
/// clock is wrong. Only a debug build reads it: a release build's clock
/// is the system's.
#[cfg(debug_assertions)]
fn test_clock_offset() -> i64 {
    static OFFSET: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::env::var("HERMOD_TEST_CLOCK_OFFSET")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    });
    *OFFSET
}

#[cfg(not(debug_assertions))]
fn test_clock_offset() -> i64 {
    0
}

/// A turn being recorded as it is relayed: its sealed frames, which the
/// server cannot open.
pub struct Recording {
    room: String,
    /// The talker's account, held in memory only, to count what it stores
    /// against its limit; never stored with the turn.
    user_id: i64,
    owner: Option<Vec<u8>>,
    note: Vec<u8>,
    epoch: u64,
    at: i64,
    started: Instant,
    /// How long the turn lasted, set when it ends.
    millis: u32,
    frames: Vec<Vec<u8>>,
    bytes: usize,
}

impl Recording {
    pub fn new(
        room: &str,
        user_id: i64,
        owner: Option<Vec<u8>>,
        note: Vec<u8>,
        epoch: u64,
    ) -> Recording {
        Recording {
            room: room.to_string(),
            user_id,
            owner,
            note,
            epoch,
            at: now(),
            started: Instant::now(),
            millis: 0,
            frames: Vec::new(),
            bytes: 0,
        }
    }

    /// Keeps a frame, unless the recording is full: then it is only
    /// relayed.
    pub fn add(&mut self, frame: &[u8]) {
        if self.frames.len() < MAX_TURN_FRAMES && self.bytes + frame.len() <= MAX_STORED_TURN {
            self.bytes += frame.len();
            self.frames.push(frame.to_vec());
        }
    }

    /// Notes the turn ended now.
    pub fn finish(&mut self) {
        self.millis = self.started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    }

    pub fn worth_keeping(&self) -> bool {
        !self.frames.is_empty() && self.started.elapsed() >= SHORTEST_TURN
    }
}

/// Sends a finished recording to be stored, or drops it if too many wait.
pub(crate) fn queue_recording(recorder: &RecorderTx, mut recording: Recording) {
    recording.finish();
    if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = recorder.try_send(recording) {
        tracing::warn!("too many recordings waiting to be stored; one turn was not kept");
    }
}

/// Where finished recordings go to be stored.
pub(crate) type RecorderTx = tokio::sync::mpsc::Sender<Recording>;

/// How much of a room's history is kept: the server's setting, lowered by
/// a channel's signed rules or by the people of a contact conversation.
pub(crate) async fn retention(
    state: &AppState,
    room: &str,
    channel: Option<&Option<ChannelState>>,
) -> anyhow::Result<Retention> {
    let server = state.settings().history;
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

/// Stores finished recordings, and tells the room each one is there. The
/// task ends once the rooms have let go of the recorder
/// ([`crate::rooms::Rooms::drop_recorder`]) and everything waiting is
/// stored.
pub(crate) fn start_recorder(state: &AppState) -> tokio::task::JoinHandle<()> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Recording>(RECORDER_QUEUE);
    state.rooms.lock().set_recorder(tx);
    let state = state.clone();
    tokio::spawn(async move {
        while let Some(r) = rx.recv().await {
            if let Err(e) = store_recording(&state, r).await {
                tracing::error!("storing a turn: {e:#}");
            }
        }
    })
}

async fn store_recording(state: &AppState, r: Recording) -> anyhow::Result<()> {
    // The room may have been closed while the turn went on.
    if state.db.room(&r.room).await?.is_none() {
        return Ok(());
    }
    // Over the talker's limit: it was live only.
    if !state.throttle.store(r.user_id, r.note.len() + r.bytes) {
        return Ok(());
    }
    // None: the channel moved away from the room as the turn went on.
    let Some(turn) = state
        .db
        .store_turn(crate::db::NewTurn {
            room: &r.room,
            owner: r.owner.as_deref(),
            at: r.at,
            note: &r.note,
            frames: &r.frames,
            epoch: r.epoch,
            millis: r.millis,
        })
        .await?
    else {
        return Ok(());
    };
    let retention = state.rooms.lock().retention(&r.room);
    if let Some(retention) = retention
        && let Err(e) = state.db.prune_room(&r.room, retention, now()).await
    {
        tracing::error!("pruning a room's history: {e:#}");
    }
    {
        let rooms = state.rooms.lock();
        // The servers that follow the room keep the turn for their own
        // people: it reaches them whole, whether or not they heard it,
        // in parts that come one after another.
        if rooms.followed(&r.room) {
            let parts = hermod_proto::turn_parts(&r.frames);
            let last = parts.len().saturating_sub(1);
            for (n, (from, frames)) in parts.into_iter().enumerate() {
                rooms.keep_for_followers(
                    &r.room,
                    r.at,
                    hermod_proto::federation::DeliveryItem::Turn {
                        seq: turn.seq,
                        epoch: r.epoch,
                        millis: r.millis,
                        note: r.note.clone(),
                        from,
                        frames: frames.to_vec(),
                        more: n < last,
                    },
                );
            }
        }
        rooms.broadcast_all(
            &r.room,
            &RoomEvent::TurnStored {
                room: r.room.clone(),
                turn,
            },
        );
    }
    Ok(())
}

/// Every minute: deletes history past its time, holds stored text and
/// voice under their caps, and sends announcements and message-of-the-day
/// changes made from the command line while the server runs. Woken
/// sooner to send an announcement made here.
pub(crate) async fn sweeper(state: AppState) {
    {
        let mut tick = tokio::time::interval(SWEEP_EVERY);
        let mut announced = state.db.last_announcement_id().await.unwrap_or(0);
        let mut motd = current_motd(&state).await.ok().flatten();
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    // The command line may have changed some.
                    if let Err(e) = state.reload_settings().await {
                        tracing::error!("reading the server's settings: {e:#}");
                    }
                    if let Err(e) = sweep(&state).await {
                        tracing::error!("sweeping history: {e:#}");
                    }
                    if let Err(e) = crate::clock::remember(&state.db).await {
                        tracing::error!("keeping the clock's time: {e:#}");
                    }
                    // Reports the command line resolved while the
                    // server runs.
                    crate::reports::tell_reviewed(&state).await;
                }
                _ = state.announce_now.notified() => {}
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
    }
}

async fn sweep(state: &AppState) -> anyhow::Result<()> {
    let now = now();
    if !crate::clock::may_delete_by_time() {
        // Held under its caps meanwhile, which go by count, not time.
        state.db.cap_voice(state.config.voice_total).await?;
        return Ok(());
    }
    for room in state.db.rooms_with_items().await? {
        let channel = state.db.channel_by_room(&room).await?.map(|(_, c)| c);
        let keep = retention(state, &room, channel.as_ref()).await?;
        state.db.prune_room(&room, keep, now).await?;
    }
    state.db.cap_voice(state.config.voice_total).await?;
    state.db.cap_text(state.config.text_total).await?;
    state.db.sweep_announcements(now).await?;
    state.db.sweep_key_moves().await?;
    state
        .db
        .sweep_reports(state.config.reports.times(), now)
        .await?;
    state.db.vacuum_freed().await
}

/// Sends a message to every logged-in connection. Returns the accounts
/// it reached on one of the person's own Hermod apps: another app with
/// an OAuth token may not show it.
pub(crate) fn send_all(state: &AppState, msg: &ServerMessage) -> Vec<i64> {
    let mut hub = state.hub.lock();
    let sessions = hub.sessions();
    for s in &sessions {
        hub.send(s.conn, msg);
    }
    sessions
        .into_iter()
        .filter(|s| s.first_party)
        .map(|s| s.user_id)
        .collect()
}

/// Sends an announcement to everyone logged in, and notes they have it.
/// Only the sweeper calls it, so each goes out once.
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
    if text.chars().count() > hermod_proto::MAX_ANNOUNCEMENT_CHARS {
        return Err(format!(
            "That is too long: at most {} characters.",
            hermod_proto::MAX_ANNOUNCEMENT_CHARS
        ));
    }
    Ok(text.to_string())
}

/// Sends an announcement to every user: in a moment to those logged in,
/// at their next login to the others, until it expires. Returns its id.
pub(crate) async fn announce(state: &AppState, text: &str) -> Result<i64, String> {
    let text = check_text(text)?;
    if text.is_empty() {
        return Err("An announcement needs some text.".into());
    }
    let at = now();
    let expires = at + i64::from(state.settings().announcement_days) * 86_400;
    let id = state
        .db
        .add_announcement(at, &text, expires)
        .await
        .map_err(|e| {
            tracing::error!("storing an announcement: {e:#}");
            "server error".to_string()
        })?;
    // The sweeper sends it, as it does those from the command line.
    state.announce_now.notify_one();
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every part of the answer for a full recording, as sent.
    fn answers(r: &Recording) -> Vec<usize> {
        let turn = crate::db::StoredTurn {
            seq: u64::MAX,
            at: i64::MAX,
            epoch: u64::MAX,
            note: vec![0; MAX_NOTE],
            frames: r.frames.clone(),
        };
        let answer = turn_answer(&"r".repeat(43), &turn);
        // The parts hold every frame, in order.
        let mut from = 0;
        for event in &answer {
            let RoomEvent::Turn {
                from: at, frames, ..
            } = event
            else {
                unreachable!()
            };
            assert_eq!(*at as usize, from);
            from += frames.len();
        }
        assert_eq!(from, r.frames.len());
        answer
            .into_iter()
            .map(|event| ServerMessage::Room { event }.to_json().len())
            .collect()
    }

    #[test]
    fn a_full_recording_goes_in_parts_that_each_fit_one_frame() {
        // A talk as long as the longest talk time limit, at the highest
        // quality in the shortest packets, is kept whole.
        let packet = (hermod_proto::moderation::VoiceQuality::High
            .packet_bytes(hermod_proto::moderation::PacketLength::Ms10)
            + hermod_proto::moderation::AUDIO_SEAL_ROOM) as usize;
        let mut r = Recording::new("r", 1, None, Vec::new(), 0);
        let talk = hermod_proto::MOST_TALK_SECONDS as usize * 100;
        for _ in 0..talk {
            r.add(&vec![1; packet]);
        }
        assert_eq!(r.frames.len(), talk);
        let parts = answers(&r);
        assert!(parts.len() > 1);
        assert!(parts.iter().all(|len| *len <= MAX_FRAME), "{parts:?}");
        // Large frames: held by the byte limit.
        let mut r = Recording::new("r", 1, None, Vec::new(), 0);
        for _ in 0..(MAX_STORED_TURN / 1000 + 10) {
            r.add(&[1; 1000]);
        }
        assert!(r.bytes <= MAX_STORED_TURN && r.bytes > MAX_STORED_TURN - 1000);
        assert!(answers(&r).iter().all(|len| *len <= MAX_FRAME));
        // Tiny frames: held by their count, and parts still fit.
        let mut r = Recording::new("r", 1, None, Vec::new(), 0);
        for _ in 0..MAX_TURN_FRAMES + 10 {
            r.add(&[1]);
        }
        assert_eq!(r.frames.len(), MAX_TURN_FRAMES);
        assert!(answers(&r).iter().all(|len| *len <= MAX_FRAME));
        // Frames of every size in between.
        let mut r = Recording::new("r", 1, None, Vec::new(), 0);
        for n in 0..100_000 {
            r.add(&vec![1; n % 40]);
        }
        assert!(answers(&r).iter().all(|len| *len <= MAX_FRAME));
    }
}
