//! Page a signed announcement and the exact roster records selected
//! under the same writer as the proposals. Never page a later batch
//! under an earlier handle, even in the same epoch.
use super::{live::Live, *};
use hermod_proto::{
    TREE_PART,
    objects::{Manifest, Part, Transfer},
    proposed::{Announcement, State},
};

pub(super) async fn capture(
    conn: &mut SqliteConnection,
    selection: &State,
    state: &Signed<State>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let rosters =
        super::channels::rosters(conn, &selection.position.group.room, &selection.available)
            .await?;
    if rosters.is_empty() && serde_json::to_vec(state)?.len() <= TREE_PART {
        return Ok(None);
    }
    let data = serde_json::to_vec(&Announcement {
        state: state.clone(),
        rosters,
    })?;
    ensure!(
        data.len() <= Object::RemovalState.limit(),
        "Announcement exceeds transfer limit"
    );
    Ok(Some(data))
}

async fn read(
    conn: &mut SqliteConnection,
    live: &Live,
) -> anyhow::Result<Option<(Manifest, Vec<u8>)>> {
    let at = &live.at;
    let Some(row)=sqlx::query("SELECT p.snapshot,b.batch,b.announcement FROM public_heads p
        JOIN group_batches b ON p.room=b.room WHERE p.room=? AND b.revision=? AND b.announcement IS NOT NULL")
        .bind(&at.group.room).bind(i64::try_from(at.revision)?).fetch_optional(conn).await? else{return Ok(None)};
    let snapshot = Id(row.try_get::<&[u8], _>("snapshot")?.try_into()?);
    let attempt = Id(row.try_get::<&[u8], _>("batch")?.try_into()?);
    let scope = Attempt {
        group: at.group.clone(),
        base: at.epoch,
        revision: at.revision,
        control_revision: at.control_revision,
        operation: Operation::Remove,
        attempt,
    };
    let data: Vec<u8> = row.try_get("announcement")?;
    let manifest = Manifest::describe(
        scope,
        Transfer::Fetch { snapshot },
        Object::RemovalState,
        &data,
    )
    .context("Invalid announcement")?;
    Ok(Some((manifest, data)))
}

pub(super) async fn event(
    conn: &mut SqliteConnection,
    live: &Live,
    state: Signed<State>,
) -> anyhow::Result<Event> {
    Ok(match read(conn, live).await? {
        None => Event::State { state },
        Some((manifest, _)) => Event::Evidence { manifest },
    })
}
pub(super) async fn part(
    conn: &mut SqliteConnection,
    live: &Live,
    m: &Manifest,
    index: u8,
) -> anyhow::Result<Option<Event>> {
    if !m.valid() || index >= m.count || !live.at.matches(&m.scope) {
        return Ok(None);
    }
    let Some((manifest, data)) = read(conn, live).await? else {
        return Ok(None);
    };
    if manifest != *m {
        return Ok(None);
    }
    Ok(data
        .chunks(TREE_PART)
        .nth(usize::from(index))
        .map(|chunk| Event::Part {
            part: Part {
                manifest,
                index,
                bytes: chunk.to_vec(),
            },
        }))
}
