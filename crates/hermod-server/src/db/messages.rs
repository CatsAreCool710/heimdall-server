//! Stored history: sealed text messages and voice turns the server keeps
//! for a while but cannot open, how long each conversation keeps them, and
//! the server's own announcements.

use bytes::{Bytes, BytesMut};
use hermod_proto::{HistoryItem, MAX_HISTORY_BYTES, Retention, StoredMessage, TurnInfo};
use sqlx::Row;
use tokio_util::codec::{Decoder, Encoder, LengthDelimitedCodec};

use super::Db;

/// Of each history total (`[history] voice_total_mb` and
/// `text_total_mb`), the rooms that any one other server hosts take at
/// most this part: a quarter. Past it, the oldest of that server's go
/// first. As with a channel's places and its requests to join, no one
/// other server can fill what is kept for everyone.
pub const OTHER_SERVER_SHARE: u64 = 4;

/// What a stored item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text = 0,
    Voice = 1,
}

/// A stored voice turn, to send to a device that plays it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTurn {
    pub seq: u64,
    pub at: i64,
    pub epoch: u64,
    pub note: Vec<u8>,
    pub frames: Vec<Vec<u8>>,
}

/// What a person may be given of a room's history: items no older than
/// `since`, and no more than the newest `count` of their kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub since: i64,
    pub count: u32,
}

impl Window {
    /// Lets nothing through.
    const NOTHING: Window = Window {
        since: i64::MAX,
        count: 0,
    };

    /// The text a retention lets through, as of `now`.
    pub fn text(retention: Retention, now: i64) -> Window {
        if !retention.keeps_text() {
            return Window::NOTHING;
        }
        Window {
            since: now.saturating_sub(i64::from(retention.text_days).saturating_mul(86_400)),
            count: retention.text_count,
        }
    }

    /// The voice turns a retention lets through, as of `now`.
    pub fn voice(retention: Retention, now: i64) -> Window {
        if !retention.keeps_voice() {
            return Window::NOTHING;
        }
        Window {
            since: now.saturating_sub(i64::from(retention.voice_hours).saturating_mul(3_600)),
            count: retention.voice_count,
        }
    }
}

/// A voice turn to store: its sealed talk note and frames, recorded in
/// `epoch`.
pub struct NewTurn<'a> {
    pub room: &'a str,
    /// The SHA-256 of the token that deletes it, if the talker gave one.
    pub owner: Option<&'a [u8]>,
    pub at: i64,
    pub note: &'a [u8],
    pub frames: &'a [Vec<u8>],
    pub epoch: u64,
    pub millis: u32,
}

/// One item to store.
struct NewItem<'a> {
    room: &'a str,
    kind: Kind,
    owner: Option<&'a [u8]>,
    at: i64,
    data: &'a [u8],
    frames: Option<&'a [u8]>,
    epoch: u64,
    millis: u32,
}

fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .length_field_length(4)
        .max_frame_length(hermod_proto::MAX_MESSAGE)
        .new_codec()
}

/// A turn's frames as one blob, each with its length in front.
fn pack(frames: &[Vec<u8>]) -> anyhow::Result<Vec<u8>> {
    let mut codec = codec();
    let mut out = BytesMut::new();
    for frame in frames {
        codec.encode(Bytes::copy_from_slice(frame), &mut out)?;
    }
    Ok(out.to_vec())
}

fn unpack(blob: &[u8]) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut codec = codec();
    let mut buf = BytesMut::from(blob);
    let mut frames = Vec::new();
    while let Some(frame) = codec.decode(&mut buf)? {
        frames.push(frame.to_vec());
    }
    anyhow::ensure!(
        buf.is_empty(),
        "a stored turn ends in the middle of a frame"
    );
    Ok(frames)
}

fn retention_of(row: &sqlx::sqlite::SqliteRow, at: usize) -> Retention {
    let n = |i: usize| row.get::<i64, _>(at + i).clamp(0, i64::from(u32::MAX)) as u32;
    Retention {
        text_days: n(0),
        text_count: n(1),
        voice_hours: n(2),
        voice_count: n(3),
    }
}

/// The first of `items` that fit one answer: at most `limit` of them, and
/// no more than [`MAX_HISTORY_BYTES`] by `size`, but always the first, so
/// a device can always get past it. Also says whether any were left out.
fn batch<T>(
    items: impl Iterator<Item = T>,
    limit: u32,
    size: impl Fn(&T) -> usize,
) -> (Vec<T>, bool) {
    let mut out = Vec::new();
    let mut bytes = 0usize;
    for item in items {
        bytes = bytes.saturating_add(size(&item));
        if out.len() >= limit as usize || (!out.is_empty() && bytes > MAX_HISTORY_BYTES) {
            return (out, true);
        }
        out.push(item);
    }
    (out, false)
}

impl Db {
    /// Stores an item under the room's next sequence number, and returns
    /// it. None if a channel moved away from the room: a message or turn
    /// still on its way as the channel moved is not kept there. Checked in
    /// the statement that numbers it, so a move cannot slip in between.
    async fn store(&self, item: NewItem<'_>) -> anyhow::Result<Option<u64>> {
        let NewItem {
            room,
            kind,
            owner,
            at,
            data,
            frames,
            epoch,
            millis,
        } = item;
        let mut tx = self.begin_write().await?;
        if super::groups::permits::blocked(&mut tx, room, epoch).await? {
            return Ok(None);
        }
        let seq: Option<i64> = sqlx::query_scalar(
            "INSERT INTO room_seq (room, next) SELECT ?1, 1
              WHERE NOT EXISTS (SELECT 1 FROM moved_rooms WHERE room = ?1)
             ON CONFLICT (room) DO UPDATE SET next = next + 1 RETURNING next",
        )
        .bind(room)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(seq) = seq else {
            return Ok(None);
        };
        let size = data.len() + frames.map_or(0, <[u8]>::len);
        sqlx::query(
            "INSERT INTO room_items (room, seq, at, kind, owner, data, frames, epoch, millis, size)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(room)
        .bind(seq)
        .bind(at)
        .bind(kind as i64)
        .bind(owner)
        .bind(data)
        .bind(frames)
        .bind(epoch as i64)
        .bind(i64::from(millis))
        .bind(size as i64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(seq as u64))
    }

    /// Keeps a sealed text message. Returns its sequence number, or None
    /// if a channel moved away from the room.
    pub async fn store_text(
        &self,
        room: &str,
        owner: Option<&[u8]>,
        at: i64,
        epoch: u64,
        data: &[u8],
    ) -> anyhow::Result<Option<u64>> {
        self.store(NewItem {
            room,
            kind: Kind::Text,
            owner,
            at,
            data,
            frames: None,
            epoch,
            millis: 0,
        })
        .await
    }

    /// Keeps a voice turn. None if a channel moved away from the room.
    pub async fn store_turn(&self, turn: NewTurn<'_>) -> anyhow::Result<Option<TurnInfo>> {
        let packed = pack(turn.frames)?;
        let size = (turn.note.len() + packed.len()) as u32;
        let Some(seq) = self
            .store(NewItem {
                room: turn.room,
                kind: Kind::Voice,
                owner: turn.owner,
                at: turn.at,
                data: turn.note,
                frames: Some(&packed),
                epoch: turn.epoch,
                millis: turn.millis,
            })
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(TurnInfo {
            seq,
            at: turn.at,
            millis: turn.millis,
            size,
            epoch: turn.epoch,
            note: turn.note.to_vec(),
        }))
    }

    /// The last sequence number the room has given out, 0 for none.
    pub async fn last_seq(&self, room: &str) -> anyhow::Result<u64> {
        let next: Option<i64> = sqlx::query_scalar("SELECT next FROM room_seq WHERE room = ?")
            .bind(room)
            .fetch_optional(&self.pool)
            .await?;
        Ok(next.unwrap_or(0) as u64)
    }

    /// The lowest sequence number of `kind` that `window` still lets
    /// through: the newest `count` of them.
    async fn floor(&self, room: &str, kind: Kind, window: Window) -> anyhow::Result<i64> {
        if window.count == 0 {
            return Ok(i64::MAX);
        }
        let floor: Option<i64> = sqlx::query_scalar(
            "SELECT seq FROM room_items WHERE room = ? AND kind = ?
             ORDER BY seq DESC LIMIT 1 OFFSET ?",
        )
        .bind(room)
        .bind(kind as i64)
        .bind(i64::from(window.count) - 1)
        .fetch_optional(&self.pool)
        .await?;
        Ok(floor.unwrap_or(0))
    }

    /// Stored text messages after `after`, oldest first, at most `limit`
    /// and at most [`MAX_HISTORY_BYTES`] of them (but always one), within
    /// `window`. Also says whether more follow.
    pub async fn history(
        &self,
        room: &str,
        after: u64,
        limit: u32,
        window: Window,
    ) -> anyhow::Result<(Vec<StoredMessage>, bool)> {
        let floor = self.floor(room, Kind::Text, window).await?;
        let rows = sqlx::query(
            "SELECT seq, at, epoch, data FROM room_items
             WHERE room = ? AND kind = 0 AND seq > ? AND seq >= ? AND at >= ?
             ORDER BY seq LIMIT ?",
        )
        .bind(room)
        .bind(after as i64)
        .bind(floor)
        .bind(window.since)
        .bind(i64::from(limit) + 1)
        .fetch_all(&self.pool)
        .await?;
        let rows = rows.into_iter().map(|r| StoredMessage {
            seq: r.get::<i64, _>(0) as u64,
            at: r.get(1),
            item: HistoryItem {
                epoch: r.get::<i64, _>(2) as u64,
                data: r.get(3),
            },
        });
        Ok(batch(rows, limit, |m| m.item.data.len()))
    }

    /// Stored voice turns after `after`, oldest first, at most `limit` and
    /// at most [`MAX_HISTORY_BYTES`] of talk notes (but always one), within
    /// `window`. Also says whether more follow.
    pub async fn missed(
        &self,
        room: &str,
        after: u64,
        limit: u32,
        window: Window,
    ) -> anyhow::Result<(Vec<TurnInfo>, bool)> {
        let floor = self.floor(room, Kind::Voice, window).await?;
        let rows = sqlx::query(
            "SELECT seq, at, millis, size, epoch, data FROM room_items
             WHERE room = ? AND kind = 1 AND seq > ? AND seq >= ? AND at >= ?
             ORDER BY seq LIMIT ?",
        )
        .bind(room)
        .bind(after as i64)
        .bind(floor)
        .bind(window.since)
        .bind(i64::from(limit) + 1)
        .fetch_all(&self.pool)
        .await?;
        let rows = rows.into_iter().map(|r| TurnInfo {
            seq: r.get::<i64, _>(0) as u64,
            at: r.get(1),
            millis: r.get::<i64, _>(2) as u32,
            size: r.get::<i64, _>(3) as u32,
            epoch: r.get::<i64, _>(4) as u64,
            note: r.get(5),
        });
        Ok(batch(rows, limit, |t| t.note.len()))
    }

    /// One stored voice turn, if `window` lets it through.
    pub async fn turn(
        &self,
        room: &str,
        seq: u64,
        window: Window,
    ) -> anyhow::Result<Option<StoredTurn>> {
        let floor = self.floor(room, Kind::Voice, window).await?;
        let row = sqlx::query(
            "SELECT at, epoch, data, frames FROM room_items
             WHERE room = ? AND kind = 1 AND seq = ? AND seq >= ? AND at >= ?",
        )
        .bind(room)
        .bind(seq as i64)
        .bind(floor)
        .bind(window.since)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let frames: Option<Vec<u8>> = row.get(3);
        Ok(Some(StoredTurn {
            seq,
            at: row.get(0),
            epoch: row.get::<i64, _>(1) as u64,
            note: row.get(2),
            frames: unpack(&frames.unwrap_or_default())?,
        }))
    }

    /// The hash of the token that deletes a stored item, if it is there.
    pub async fn owner(&self, room: &str, seq: u64) -> anyhow::Result<Option<Option<Vec<u8>>>> {
        Ok(
            sqlx::query_scalar("SELECT owner FROM room_items WHERE room = ? AND seq = ?")
                .bind(room)
                .bind(seq as i64)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// A stored item as it is kept, if it is there: a message's sealed
    /// data, or a voice message's sealed talk note.
    pub async fn item_sealed(&self, room: &str, seq: u64) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(
            sqlx::query_scalar("SELECT data FROM room_items WHERE room = ? AND seq = ?")
                .bind(room)
                .bind(seq as i64)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Deletes one stored item. False if it was not there.
    pub async fn remove_item(&self, room: &str, seq: u64) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM room_items WHERE room = ? AND seq = ?")
            .bind(room)
            .bind(seq as i64)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Deletes everything a room has stored: its history, its history
    /// settings, its welcome message and, for a room a channel moved away
    /// from, its note of where. Returns how many history items.
    pub async fn purge_room(&self, room: &str) -> anyhow::Result<u64> {
        let mut tx = self.begin_write().await?;
        let done = sqlx::query("DELETE FROM room_items WHERE room=?")
            .bind(room)
            .execute(&mut *tx)
            .await?;
        for sql in [
            "DELETE FROM room_welcome WHERE room=?",
            "DELETE FROM room_retention WHERE room=?",
        ] {
            sqlx::query(sql).bind(room).execute(&mut *tx).await?;
        }
        let moved = sqlx::query("DELETE FROM moved_rooms WHERE room=?")
            .bind(room)
            .execute(&mut *tx)
            .await?;
        if moved.rows_affected() > 0 {
            super::generations::end(&mut tx, room).await?;
        }
        tx.commit().await?;
        Ok(done.rows_affected())
    }

    /// Deletes what a room keeps beyond `retention`. While the clock
    /// cannot be trusted ([`crate::clock`]), only by count.
    pub async fn prune_room(
        &self,
        room: &str,
        retention: Retention,
        now: i64,
    ) -> anyhow::Result<()> {
        let by_time = crate::clock::may_delete_by_time();
        for (kind, mut window) in [
            (Kind::Text, Window::text(retention, now)),
            (Kind::Voice, Window::voice(retention, now)),
        ] {
            if !by_time {
                window.since = window.since.min(0);
            }
            let floor = self.floor(room, kind, window).await?;
            sqlx::query(
                "DELETE FROM room_items WHERE room = ? AND kind = ? AND (seq < ? OR at < ?)",
            )
            .bind(room)
            .bind(kind as i64)
            .bind(floor)
            .bind(window.since)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    /// Rooms that have something stored.
    pub async fn rooms_with_items(&self) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar("SELECT DISTINCT room FROM room_items")
            .fetch_all(&self.pool)
            .await?)
    }

    /// Deletes the oldest voice turns until all of them take at most
    /// `bytes`.
    pub async fn cap_voice(&self, bytes: u64) -> anyhow::Result<()> {
        self.cap(Kind::Voice, bytes).await
    }

    /// Deletes the oldest text messages until all of them take at most
    /// `bytes`.
    pub async fn cap_text(&self, bytes: u64) -> anyhow::Result<()> {
        self.cap(Kind::Text, bytes).await
    }

    /// Deletes the oldest items of `kind`, in every room, until all of
    /// them take at most `bytes`: each one that starts before the excess
    /// is used up. First the rooms that each other server hosts are held
    /// to their share of it ([`OTHER_SERVER_SHARE`]), so that what one
    /// server sends never pushes out what is kept of other
    /// conversations.
    async fn cap(&self, kind: Kind, bytes: u64) -> anyhow::Result<()> {
        let share = (bytes / OTHER_SERVER_SHARE).min(i64::MAX as u64) as i64;
        // What a room another server hosts keeps is filed under
        // `ROOM@HUB` ([`crate::db::hub_key`]); a room of this server's
        // own has no `@` in its id.
        let over: Vec<(String, i64)> = sqlx::query_as(
            "SELECT substr(room, instr(room, '@') + 1) AS hub, SUM(size) FROM room_items
              WHERE kind = ?1 AND instr(room, '@') > 0
              GROUP BY hub HAVING SUM(size) > ?2",
        )
        .bind(kind as i64)
        .bind(share)
        .fetch_all(&self.pool)
        .await?;
        for (hub, total) in over {
            sqlx::query(
                "DELETE FROM room_items WHERE kind = ?1 AND (room, seq) IN (
                   SELECT room, seq FROM (
                     SELECT room, seq, size,
                       SUM(size) OVER (ORDER BY at, room, seq ROWS UNBOUNDED PRECEDING) AS run
                     FROM room_items
                     WHERE kind = ?1 AND instr(room, '@') > 0
                       AND substr(room, instr(room, '@') + 1) = ?3)
                   WHERE run - size < ?2)",
            )
            .bind(kind as i64)
            .bind(total - share)
            .bind(&hub)
            .execute(&self.pool)
            .await?;
        }
        let total: i64 =
            sqlx::query_scalar("SELECT COALESCE(SUM(size), 0) FROM room_items WHERE kind = ?")
                .bind(kind as i64)
                .fetch_one(&self.pool)
                .await?;
        let over = total - bytes.min(i64::MAX as u64) as i64;
        if over <= 0 {
            return Ok(());
        }
        sqlx::query(
            "DELETE FROM room_items WHERE kind = ?1 AND (room, seq) IN (
               SELECT room, seq FROM (
                 SELECT room, seq, size,
                   SUM(size) OVER (ORDER BY at, room, seq ROWS UNBOUNDED PRECEDING) AS run
                 FROM room_items WHERE kind = ?1)
               WHERE run - size < ?2)",
        )
        .bind(kind as i64)
        .bind(over)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Hands pages that deletions freed back to the file system, for a
    /// database made with incremental auto-vacuum; does nothing otherwise.
    pub async fn vacuum_freed(&self) -> anyhow::Result<()> {
        sqlx::raw_sql("PRAGMA incremental_vacuum")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The lowest setting the people in a contact conversation chose, or
    /// `None` if nobody chose one.
    pub async fn room_retention(&self, room: &str) -> anyhow::Result<Option<Retention>> {
        let row = sqlx::query(
            "SELECT MIN(text_days), MIN(text_count), MIN(voice_hours), MIN(voice_count), COUNT(*)
             FROM room_retention WHERE room = ?",
        )
        .bind(room)
        .fetch_one(&self.pool)
        .await?;
        Ok((row.get::<i64, _>(4) > 0).then(|| retention_of(&row, 0)))
    }

    pub async fn set_room_retention(
        &self,
        room: &str,
        user_id: i64,
        retention: Retention,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO room_retention (room, user_id, text_days, text_count, voice_hours, voice_count)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT (room, user_id) DO UPDATE SET text_days = excluded.text_days,
               text_count = excluded.text_count, voice_hours = excluded.voice_hours,
               voice_count = excluded.voice_count",
        )
        .bind(room)
        .bind(user_id)
        .bind(i64::from(retention.text_days))
        .bind(i64::from(retention.text_count))
        .bind(i64::from(retention.voice_hours))
        .bind(i64::from(retention.voice_count))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// What an account wants its server to keep for it.
    pub async fn keep(&self, user_id: i64) -> anyhow::Result<Retention> {
        let text: Option<String> = sqlx::query_scalar("SELECT keep FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?
            .flatten();
        Ok(text
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Retention::ANY))
    }

    pub async fn set_keep(&self, user_id: i64, keep: Retention) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET keep = ? WHERE id = ?")
            .bind(serde_json::to_string(&keep)?)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Keeps an announcement until `expires`. Returns its id.
    pub async fn add_announcement(&self, at: i64, text: &str, expires: i64) -> anyhow::Result<i64> {
        Ok(sqlx::query_scalar(
            "INSERT INTO announcements (at, text, expires) VALUES (?, ?, ?) RETURNING id",
        )
        .bind(at)
        .bind(text)
        .bind(expires)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Announcements after `after` that have not expired, oldest first.
    pub async fn announcements_after(
        &self,
        after: i64,
        now: i64,
    ) -> anyhow::Result<Vec<(i64, i64, String)>> {
        Ok(sqlx::query_as(
            "SELECT id, at, text FROM announcements WHERE id > ? AND expires > ? ORDER BY id",
        )
        .bind(after)
        .bind(now)
        .fetch_all(&self.pool)
        .await?)
    }

    /// The newest announcement's id, 0 for none.
    pub async fn last_announcement_id(&self) -> anyhow::Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM announcements")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// The newest announcement an account was given.
    pub async fn seen_announcement(&self, user_id: i64) -> anyhow::Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT last_announcement FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?
                .unwrap_or(0),
        )
    }

    pub async fn set_seen_announcement(&self, user_id: i64, id: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET last_announcement = MAX(last_announcement, ?) WHERE id = ?")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Deletes announcements that have expired.
    pub async fn sweep_announcements(&self, now: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM announcements WHERE expires <= ?")
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keep(text_days: u32, text_count: u32, voice_hours: u32, voice_count: u32) -> Retention {
        Retention {
            text_days,
            text_count,
            voice_hours,
            voice_count,
        }
    }

    #[tokio::test]
    async fn history_is_numbered_filtered_and_pruned() {
        let db = Db::open_in_memory().await.unwrap();
        let now = 1_000_000;
        for i in 0..5 {
            let seq = db
                .store_text("r", None, now - 10 + i, 0, &[i as u8])
                .await
                .unwrap();
            assert_eq!(seq, Some(i as u64 + 1));
        }
        let turn = db
            .store_turn(NewTurn {
                room: "r",
                owner: None,
                at: now,
                note: b"note",
                frames: &[vec![1, 2], vec![], vec![3]],
                epoch: 7,
                millis: 1500,
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(turn.seq, 6, "one sequence for text and voice");
        assert_eq!(db.last_seq("r").await.unwrap(), 6);

        let all = Window::text(Retention::ANY, now);
        let (got, more) = db.history("r", 0, 3, all).await.unwrap();
        assert_eq!(got.iter().map(|m| m.seq).collect::<Vec<_>>(), [1, 2, 3]);
        assert!(more);
        let (got, more) = db.history("r", 3, 3, all).await.unwrap();
        assert_eq!(got.iter().map(|m| m.seq).collect::<Vec<_>>(), [4, 5]);
        assert!(!more);
        // A person who keeps only the newest two is given only those.
        let two = Window::text(keep(30, 2, 0, 0), now);
        let (got, _) = db.history("r", 0, 10, two).await.unwrap();
        assert_eq!(got.iter().map(|m| m.seq).collect::<Vec<_>>(), [4, 5]);
        // Nothing for someone who keeps none.
        let (got, _) = db
            .history("r", 0, 10, Window::text(Retention::NONE, now))
            .await
            .unwrap();
        assert!(got.is_empty());

        let voice = Window::voice(Retention::ANY, now);
        assert_eq!(
            db.missed("r", 0, 10, voice).await.unwrap(),
            (vec![turn.clone()], false)
        );
        let stored = db.turn("r", 6, voice).await.unwrap().unwrap();
        assert_eq!(stored.frames, [vec![1, 2], vec![], vec![3]]);
        assert_eq!(
            (stored.epoch, stored.note.as_slice()),
            (7, b"note".as_slice())
        );
        assert!(
            db.turn("r", 5, voice).await.unwrap().is_none(),
            "text is not a turn"
        );
        assert!(
            db.turn("r", 6, Window::voice(Retention::NONE, now))
                .await
                .unwrap()
                .is_none()
        );

        // Pruning to three texts and no voice.
        db.prune_room("r", keep(30, 3, 0, 0), now).await.unwrap();
        let (got, _) = db.history("r", 0, 10, all).await.unwrap();
        assert_eq!(got.iter().map(|m| m.seq).collect::<Vec<_>>(), [3, 4, 5]);
        assert!(db.missed("r", 0, 10, voice).await.unwrap().0.is_empty());
        // The sequence goes on after deletions.
        assert_eq!(
            db.store_text("r", Some(&[9; 32]), now, 0, b"x")
                .await
                .unwrap(),
            Some(7)
        );

        assert_eq!(db.owner("r", 7).await.unwrap(), Some(Some(vec![9; 32])));
        assert!(db.remove_item("r", 7).await.unwrap());
        assert_eq!(db.owner("r", 7).await.unwrap(), None);
        assert_eq!(db.purge_room("r").await.unwrap(), 3);
    }

    #[tokio::test]
    async fn the_lowest_setting_holds_and_voice_has_a_cap() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("kim", "password1").await.unwrap().id;
        let bo = db.create_user("bo", "password1").await.unwrap().id;
        assert_eq!(db.room_retention("r").await.unwrap(), None);
        db.set_room_retention("r", kim, keep(7, 100, 24, 50))
            .await
            .unwrap();
        db.set_room_retention("r", bo, keep(30, 10, 0, 50))
            .await
            .unwrap();
        assert_eq!(
            db.room_retention("r").await.unwrap(),
            Some(keep(7, 10, 0, 50))
        );

        assert_eq!(db.keep(kim).await.unwrap(), Retention::ANY);
        db.set_keep(kim, keep(1, 2, 3, 4)).await.unwrap();
        assert_eq!(db.keep(kim).await.unwrap(), keep(1, 2, 3, 4));

        for at in 0..4 {
            db.store_turn(NewTurn {
                room: "r",
                owner: None,
                at,
                note: b"n",
                frames: &[vec![0; 96]],
                epoch: 0,
                millis: 600,
            })
            .await
            .unwrap();
        }
        db.cap_voice(250).await.unwrap();
        let (left, _) = db
            .missed("r", 0, 10, Window::voice(Retention::ANY, 10))
            .await
            .unwrap();
        assert_eq!(
            left.iter().map(|t| t.seq).collect::<Vec<_>>(),
            [3, 4],
            "oldest go first"
        );
    }

    #[tokio::test]
    async fn announcements_wait_for_who_missed_them() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("kim", "password1").await.unwrap().id;
        let one = db.add_announcement(10, "one", 100).await.unwrap();
        let two = db.add_announcement(20, "two", 50).await.unwrap();
        assert_eq!(db.seen_announcement(kim).await.unwrap(), 0);
        let waiting = db.announcements_after(0, 40).await.unwrap();
        assert_eq!(waiting.len(), 2);
        db.set_seen_announcement(kim, one).await.unwrap();
        assert_eq!(db.announcements_after(one, 40).await.unwrap()[0].0, two);
        // Expired ones are not given, and are swept.
        assert!(db.announcements_after(one, 60).await.unwrap().is_empty());
        db.sweep_announcements(60).await.unwrap();
        assert_eq!(db.last_announcement_id().await.unwrap(), one);
        db.set_seen_announcement(kim, 0).await.unwrap();
        assert_eq!(
            db.seen_announcement(kim).await.unwrap(),
            one,
            "never goes back"
        );
    }

    #[tokio::test]
    async fn batches_end_before_they_pass_the_byte_limit() {
        let db = Db::open_in_memory().await.unwrap();
        let now = 1_000_000;
        let big = vec![7u8; hermod_proto::MAX_MESSAGE];
        let fit = MAX_HISTORY_BYTES / big.len();
        for _ in 0..fit + 5 {
            db.store_text("r", None, now, 0, &big).await.unwrap();
        }
        let all = Window::text(Retention::ANY, now);
        let (got, more) = db.history("r", 0, 200, all).await.unwrap();
        assert_eq!(got.len(), fit, "as many as fit");
        assert!(more);
        let (got, more) = db.history("r", fit as u64, 200, all).await.unwrap();
        assert_eq!(got.len(), 5);
        assert!(!more);

        // Missed voice is cut by its talk notes the same way.
        let note = vec![1u8; hermod_proto::MAX_NOTE];
        let fit = MAX_HISTORY_BYTES / note.len();
        for at in 0..fit + 2 {
            db.store_turn(NewTurn {
                room: "v",
                owner: None,
                at: now + at as i64,
                note: &note,
                frames: &[vec![0; 10]],
                epoch: 0,
                millis: 600,
            })
            .await
            .unwrap();
        }
        let voice = Window::voice(Retention::ANY, now);
        let (got, more) = db.missed("v", 0, 200, voice).await.unwrap();
        assert_eq!((got.len(), more), (fit, true));
        // One item larger than the limit still goes, alone.
        assert_eq!(
            batch([MAX_HISTORY_BYTES + 1, 1].into_iter(), 10, |n| *n),
            (vec![MAX_HISTORY_BYTES + 1], true)
        );
    }

    #[tokio::test]
    async fn each_other_server_keeps_only_its_share_of_the_history() {
        let db = Db::open_in_memory().await.unwrap();
        let room = |c: char| c.to_string().repeat(43);
        let ours = room('o');
        let (a, b) = (
            crate::db::hub_key(&room('a'), "example.net"),
            crate::db::hub_key(&room('b'), "example.net"),
        );
        let other = crate::db::hub_key(&room('c'), "example.com");
        // A conversation of this server's own, older than everything.
        db.store_text(&ours, None, 0, 0, &[0; 100]).await.unwrap();
        // Then one other server sends a lot, into two of its rooms.
        for at in 1..=6 {
            let to = if at % 2 == 0 { &a } else { &b };
            db.store_text(to, None, at, 0, &[0; 100]).await.unwrap();
        }
        db.store_text(&other, None, 7, 0, &[0; 100]).await.unwrap();
        // Room for five: a server's share is one.
        db.cap_text(500).await.unwrap();
        let all = Window::text(Retention::ANY, 10);
        let kept = |room: String| {
            let db = db.clone();
            async move {
                let (items, _) = db.history(&room, 0, 10, all).await.unwrap();
                items.iter().map(|i| i.at).collect::<Vec<_>>()
            }
        };
        assert_eq!(kept(ours.clone()).await, [0], "what is ours is kept");
        assert_eq!(kept(a).await, [6], "only the newest of example.net's");
        assert!(kept(b).await.is_empty());
        assert_eq!(kept(other).await, [7], "another server is not held back");
    }

    #[tokio::test]
    async fn text_has_a_cap_too() {
        let db = Db::open_in_memory().await.unwrap();
        for at in 0..4 {
            db.store_text(if at % 2 == 0 { "a" } else { "b" }, None, at, 0, &[0; 100])
                .await
                .unwrap();
        }
        db.cap_text(250).await.unwrap();
        let all = Window::text(Retention::ANY, 10);
        let (a, _) = db.history("a", 0, 10, all).await.unwrap();
        let (b, _) = db.history("b", 0, 10, all).await.unwrap();
        assert_eq!((a.len(), b.len()), (1, 1), "the oldest went, in any room");
        assert_eq!((a[0].at, b[0].at), (2, 3));
        db.vacuum_freed().await.unwrap();
    }

    #[tokio::test]
    async fn deleting_a_channel_deletes_its_history() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("kim", "password1").await.unwrap().id;
        db.create_channel(
            "news",
            "example.org",
            &crate::db::public::staff("news", "example.org", hermod_proto::Reach::Local),
            crate::db::public::operator(&db).await,
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let room = hermod_proto::channel_room_id("news", "example.org", hermod_proto::Reach::Local);
        db.store_text(&room, None, 1, 0, b"sealed").await.unwrap();
        db.set_room_retention(&room, kim, keep(1, 1, 1, 1))
            .await
            .unwrap();
        db.store_text("other", None, 1, 0, b"sealed").await.unwrap();
        assert!(db.delete_channel("news", "example.org").await.unwrap());
        assert_eq!(db.rooms_with_items().await.unwrap(), ["other"]);
        assert_eq!(db.room_retention(&room).await.unwrap(), None);
        assert!(!db.delete_channel("news", "example.org").await.unwrap());
    }

    #[tokio::test]
    async fn closing_a_room_without_a_group_still_deletes_its_history() {
        let db = Db::open_in_memory().await.unwrap();
        db.store_text("r", None, 1, 0, b"sealed").await.unwrap();
        assert!(
            !db.close_conversation("r", 0, None).await.unwrap(),
            "there was no room"
        );
        assert!(db.rooms_with_items().await.unwrap().is_empty());
    }
}
