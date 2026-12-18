//! Replay is scoped to one observed snapshot. Changes retain exact
//! opaque bytes. An absent or expired epoch is a gap, never an invitation
//! to skip ahead or serve the old clear start.
use super::*;
use hermod_proto::{
    objects::{Commit, Manifest, REPLAY_COMMITS, REPLAY_DAYS, REPLAY_SIDE, Transfer},
    proposed::{ReplayEvidence, RoomCommit},
    wire::Request,
};
use serde::{Deserialize, Serialize};

pub(in crate::db) fn cutoff(now: i64) -> i64 {
    now.saturating_sub((REPLAY_DAYS * 86400) as i64)
}

/// Apply both limits while publishing, even if the next scheduled
/// sweep is far away. Dependent proof pages and receipts go with the row.
pub(super) async fn prune(
    conn: &mut SqliteConnection,
    room: &str,
    epoch: i64,
    now: i64,
) -> anyhow::Result<()> {
    sqlx::query(
        "DELETE FROM retired_handshakes WHERE room=? AND
        (accepted <= ? OR last_epoch - epoch + ? >= ?)",
    )
    .bind(room)
    .bind(cutoff(now))
    .bind(epoch)
    .bind(i64::try_from(REPLAY_COMMITS)?)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM invitation_windows WHERE room=? AND (accepted<=? OR last_epoch-epoch+?>=?)",
    )
    .bind(room)
    .bind(cutoff(now))
    .bind(epoch)
    .bind(i64::try_from(REPLAY_COMMITS)?)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM group_replay WHERE room=? AND (epoch<=? OR accepted<=?)")
        .bind(room)
        .bind(epoch - i64::try_from(REPLAY_COMMITS)?)
        .bind(cutoff(now))
        .execute(conn)
        .await?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub(super) struct Saved {
    pub commit: Commit,
    pub head: Signed<Head>,
    pub evidence: ReplayEvidence,
    pub sealed_join: Option<String>,
}
impl Saved {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        ensure!(
            serde_json::to_vec(&self.evidence)?.len() <= REPLAY_SIDE,
            "Replay evidence too large"
        );
        Ok(serde_json::to_vec(self)?)
    }
}

pub(super) async fn read(
    conn: &mut SqliteConnection,
    live: &live::Live,
    snapshot: Id,
    request: &Request,
) -> anyhow::Result<Option<Event>> {
    changes(conn, &live.at, snapshot, request, false).await
}

pub(super) async fn moved(
    conn: &mut SqliteConnection,
    window: &hermod_proto::wire::MoveReplay,
    request: &Request,
) -> anyhow::Result<Option<Event>> {
    changes(conn, &window.position, window.snapshot, request, true).await
}

async fn changes(
    conn: &mut SqliteConnection,
    position: &Position,
    snapshot: Id,
    request: &Request,
    moved: bool,
) -> anyhow::Result<Option<Event>> {
    let room = &position.group.room;
    let (after, fetch) = match request {
        Request::Replay {
            position: want,
            snapshot: id,
            after,
        } if *id == snapshot && want == position => (*after, None),
        Request::Fetch { manifest, index }
            if manifest.scope.group == position.group
                && manifest.transfer == (Transfer::Fetch { snapshot })
                && manifest.valid()
                && *index < manifest.count =>
        {
            (manifest.scope.base, Some((manifest, *index)))
        }
        _ => return Ok(None),
    };
    let done = |gap| {
        if fetch.is_some() {
            None
        } else {
            Some(Event::ReplayEnd {
                snapshot,
                through: after,
                gap,
            })
        }
    };
    if after > position.epoch {
        return Ok(None);
    }
    if after == position.epoch {
        return Ok(done(false));
    }
    if position.epoch - after > REPLAY_COMMITS as u64 {
        return Ok(done(true));
    }
    let next = after + 1;
    let cutoff = cutoff(crate::history::now());
    let Some(row) = sqlx::query(if moved {
        "SELECT change,evidence FROM move_changes WHERE room=? AND epoch=? AND accepted>?"
    } else {
        "SELECT change,evidence FROM group_replay WHERE room=? AND epoch=? AND accepted>?"
    })
    .bind(room)
    .bind(i64::try_from(next)?)
    .bind(cutoff)
    .fetch_optional(conn)
    .await?
    else {
        return Ok(done(true));
    };
    let saved: Saved = serde_json::from_slice(row.try_get("evidence")?)?;
    let attempt = &saved.commit.attempt;
    ensure!(
        attempt.group == position.group && attempt.base == after && saved.commit.valid(),
        "Conflicting replay scope"
    );
    let side = serde_json::to_vec(&saved.evidence)?;
    let replay = Manifest::describe(
        attempt.clone(),
        Transfer::Fetch { snapshot },
        Object::ReplayEvidence,
        &side,
    )
    .context("Oversized replay")?;
    let record = RoomCommit {
        commit: saved.commit,
        replay,
        sequence: next,
    };
    let Some((manifest, index)) = fetch else {
        return Ok(Some(Event::Commit {
            record: Box::new(record),
            head: saved.head,
        }));
    };
    if record.fetch(manifest.object).as_ref() != Some(manifest) {
        return Ok(None);
    }
    let data: Vec<u8> = match manifest.object {
        Object::Commit => row.try_get("change")?,
        Object::ReplayEvidence => side,
        Object::SealedJoin => {
            let blob = saved.sealed_join.context("Missing join copy")?;
            hermod_proto::from_b64(&blob).context("Damaged join copy")?
        }
        _ => return Ok(None),
    };
    ensure!(manifest.matches(&data), "Damaged replay");
    Ok(data
        .chunks(hermod_proto::TREE_PART)
        .nth(usize::from(index))
        .map(|data| Event::Part {
            part: hermod_proto::objects::Part {
                manifest: manifest.clone(),
                index,
                bytes: data.to_vec(),
            },
        }))
}
