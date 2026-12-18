//! Materialize a signed rule or kick against the occupied tree, never
//! against capacity rows. A lifted ban withdraws only its own authority.
use super::{live::Live, *};
use hermod_proto::{
    control::{Authority, rules_hash},
    due::{ACTION_SKEW_SECONDS, SignedChannelAction},
    moderation::SignedRoster,
    proposed::{Cause, Evidence, Superseding, matches_authorities},
};

pub(super) struct Rules {
    pub(super) head: Authority,
    pub(super) state: ChannelState,
    pub(super) roster: SignedRoster,
}

impl Rules {
    pub(super) async fn load(
        conn: &mut SqliteConnection,
        live: &Live,
    ) -> anyhow::Result<Option<Self>> {
        Self::read(conn, &live.at.group.room, &live.head.channel).await
    }

    pub(super) async fn read(
        conn: &mut SqliteConnection,
        room: &str,
        channel: &Channel,
    ) -> anyhow::Result<Option<Self>> {
        let Some(row) = sqlx::query(
            "SELECT c.state,c.name IS NULL AS private,h.host,h.creation,h.origin,
            h.roster,h.policy,h.transition,x.revision FROM channels c
            JOIN authority_heads h ON h.channel=c.id JOIN channel_controls x ON x.channel=c.id
            WHERE c.room_id=? AND h.status='verified'",
        )
        .bind(room)
        .fetch_optional(&mut *conn)
        .await?
        else {
            return Ok(None);
        };
        ensure!(
            row.try_get::<&str, _>("host")? == channel.host
                && row.try_get::<&[u8], _>("creation")? == channel.creation.0
                && row.try_get::<&[u8], _>("origin")? == channel.origin_hash
                && authority::verified(conn, room).await?,
            "Channel authority changed"
        );
        let state = super::super::succession::restore(
            conn,
            room,
            serde_json::from_str(row.try_get("state")?)?,
        )
        .await?;
        let private = row.try_get("private")?;
        let head = Authority {
            channel: channel.clone(),
            private,
            revision: u64::try_from(row.try_get::<i64, _>("revision")?)?,
            roster: Digest(row.try_get::<&[u8], _>("roster")?.try_into()?),
            policy: state.policy.as_ref().map(rules_hash),
            transition: row
                .try_get::<Option<&[u8]>, _>("transition")?
                .map(|v| v.try_into().map(Digest))
                .transpose()?,
        };
        let roster = state.rosters.last().context("Missing staff list")?.clone();
        ensure!(
            state.admins_at(None, &channel.host, private).is_some()
                && head.binds(&roster, state.policy.as_ref())
                && head.policy.as_ref().map(|h| h.0.as_slice())
                    == row.try_get::<Option<&[u8]>, _>("policy")?
                && (state.policy.is_none() || state.rules_for(room, None).is_some()),
            "Invalid channel rules"
        );
        Ok(Some(Self {
            head,
            state,
            roster,
        }))
    }
}

pub(super) async fn record(
    conn: &mut SqliteConnection,
    place: &Admission,
    digest: Digest,
    id: Id,
    cause: Cause,
    roster: &SignedRoster,
) -> anyhow::Result<()> {
    let e = Evidence { id, source: cause };
    sqlx::query(
        "INSERT INTO removal_causes(room,digest,cause,source,roster) VALUES(?,?,?,?,?)
        ON CONFLICT(room,digest) DO UPDATE SET cause=excluded.cause,roster=excluded.roster",
    )
    .bind(&place.group.room)
    .bind(digest.0.as_slice())
    .bind(serde_json::to_vec(&e)?)
    .bind(serde_json::to_vec(place)?)
    .bind(serde_json::to_vec(roster)?)
    .execute(conn)
    .await?;
    Ok(())
}

pub(in crate::db) async fn changed(
    conn: &mut SqliteConnection,
    room: &str,
    permits: &permits::Permits,
) -> anyhow::Result<()> {
    let Some(mut live) = Live::load(conn, room).await? else {
        return Ok(());
    };
    let rules = Rules::load(conn, &live)
        .await?
        .context("Missing authority for signed rules")?;
    if rules.head.revision == live.at.control_revision {
        return Ok(());
    }
    ensure!(
        rules.head.revision > live.at.control_revision,
        "Stale channel authority"
    );
    apply_policy(conn, room, &rules, &live.places).await?;
    if let Some(policy) = rules.state.rules_for(room, None) {
        Db::forget_members_in(conn, room, &rules.head.channel.host, &|a| policy.allows(a)).await?;
    }
    permits.pause(room);
    live.at.control_revision = revision(conn, room).await?;
    live.bump(conn).await
}

/// The adoption transaction has just verified the pre-change tree.
/// The current staff rules apply even without a change of revision.
pub(super) async fn adopted(
    conn: &mut SqliteConnection,
    room: &str,
    channel: &Channel,
    occupied: &[Admission],
    base: i64,
) -> anyhow::Result<()> {
    let recorded = sqlx::query(
        "UPDATE group_admissions SET observed_epoch=? WHERE room=? AND observed_epoch IS NULL",
    )
    .bind(base)
    .bind(room)
    .execute(&mut *conn)
    .await?;
    ensure!(
        usize::try_from(recorded.rows_affected())? == occupied.len(),
        "Incomplete adoption observations"
    );
    if let Some(rules) = Rules::read(conn, room, channel).await? {
        apply_policy(conn, room, &rules, occupied).await?;
    }
    Ok(())
}

async fn apply_policy(
    conn: &mut SqliteConnection,
    room: &str,
    rules: &Rules,
    occupied: &[Admission],
) -> anyhow::Result<()> {
    if let Some(signed) = &rules.state.policy {
        let policy = rules
            .state
            .rules_for(room, None)
            .context("Unverified channel policy")?;
        let cause = Cause::Ban {
            rules: signed.clone(),
            authority: rules.head.clone(),
        };
        let mut shared = None;
        for place in occupied {
            let source = serde_json::to_vec(place)?;
            let digest = Digest::of("ban occupied admission", &[&source]);
            let old = sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT cause FROM removal_causes WHERE room=? AND digest=?",
            )
            .bind(room)
            .bind(digest.0.as_slice())
            .fetch_optional(&mut *conn)
            .await?
            .map(|v| serde_json::from_slice::<Evidence>(&v))
            .transpose()?;
            if !policy.allows(&place.account.address) {
                ensure!(
                    cause.authorized_action(
                        &rules.head,
                        &rules.roster,
                        room,
                        &place.account.address
                    ),
                    "Invalid removal policy"
                );
                let id = old.map_or_else(|| *shared.get_or_insert_with(Id::fresh), |e| e.id);
                record(conn, place, digest, id, cause.clone(), &rules.roster).await?;
            } else if let Some(old) = old {
                lists::withdraw(
                    conn,
                    place,
                    digest,
                    old.id,
                    Superseding::Rules {
                        rules: signed.clone(),
                        authority: rules.head.clone(),
                    },
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// A pure access change invalidates every outstanding attempt. It does
/// not change who was banned, or the signed evidence for that ban.
pub(in crate::db) async fn access_changed(
    conn: &mut SqliteConnection,
    room: &str,
    permits: &permits::Permits,
) -> anyhow::Result<()> {
    permits.pause(room);
    if let Some(mut live) = Live::load(conn, room).await? {
        let next = revision(conn, room).await?;
        ensure!(next >= live.at.control_revision, "Stale control revision");
        if next != live.at.control_revision {
            live.at.control_revision = next;
            live.bump(conn).await?;
        }
    }
    Ok(())
}

pub(super) async fn revision(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<u64> {
    Ok(u64::try_from(sqlx::query_scalar::<_,i64>("SELECT x.revision FROM channels c JOIN channel_controls x ON x.channel=c.id WHERE c.room_id=?")
        .bind(room).fetch_one(conn).await?)?)
}

async fn covered(
    conn: &mut SqliteConnection,
    place: &Admission,
    live: &Live,
    cause: &Cause,
) -> anyhow::Result<bool> {
    let observed = if place.admitted.is_none() {
        sqlx::query_scalar::<_, i64>(
            "SELECT observed_epoch FROM group_admissions
            WHERE room=? AND leaf=? AND admission=? AND observed_epoch IS NOT NULL",
        )
        .bind(&place.group.room)
        .bind(place.leaf)
        .bind(serde_json::to_vec(place)?)
        .fetch_optional(conn)
        .await?
        .map(|at| u64::try_from(at).map(|epoch| (place, epoch)))
        .transpose()?
    } else {
        None
    };
    Ok(cause.covers_kick(place, &live.at, observed))
}

impl Db {
    /// Return None for a channel without an encrypted group. A frozen
    /// group must be adopted before a kick can be checked.
    pub(crate) async fn signed_kick(
        &self,
        room: &str,
        action: &SignedChannelAction,
        now: i64,
    ) -> anyhow::Result<Option<bool>> {
        let mut tx = self.begin_write().await?;
        let Some(mut live) = Live::load(&mut tx, room).await? else {
            if super::super::generations::awaiting(&mut tx, room)
                .await?
                .is_some()
            {
                return Ok(Some(false));
            }
            return Ok(None);
        };
        let Some(rules) = Rules::load(&mut tx, &live).await? else {
            return Ok(Some(false));
        };
        let cause = Cause::Kick {
            authority: rules.head.clone(),
            action: action.clone(),
        };
        let addressed = &action.action.account;
        let effective = rules
            .state
            .admins(None)
            .context("Missing signed channel roles")?;
        let Some(actor) = effective.roster.admin(&action.by) else {
            return Ok(Some(false));
        };
        if effective
            .roster
            .level_of(addressed)
            .is_some_and(|level| level >= actor.level)
            || !cause.authorized_action(&rules.head, &rules.roster, room, addressed)
            || action.action.at.abs_diff(u64::try_from(now)?) > ACTION_SKEW_SECONDS
            || action.action.group != live.at.group.group
            || action.action.epoch > live.at.epoch
            || live.at.control_revision != rules.head.revision
        {
            return Ok(Some(false));
        }
        let mut wrote = false;
        let kick = Id::fresh();
        for place in live
            .places
            .iter()
            .filter(|a| hermod_proto::same_address(&a.account.address, addressed))
        {
            if !covered(&mut tx, place, &live, &cause).await? {
                return Ok(Some(false));
            }
            let digest = Digest::of("kick occupied admission", &[&serde_json::to_vec(place)?]);
            if !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM removal_causes WHERE room=? AND digest=?)",
            )
            .bind(room)
            .bind(digest.0.as_slice())
            .fetch_one(&mut *tx)
            .await?
            {
                record(&mut tx, place, digest, kick, cause.clone(), &rules.roster).await?;
                wrote = true;
            }
        }
        if rules.head.private {
            Db::forget_members_in(&mut tx, room, &rules.head.channel.host, &|a| {
                !hermod_proto::same_address(a, addressed)
            })
            .await?;
            live.at.control_revision = revision(&mut tx, room).await?;
        }
        if wrote || live.at.control_revision != rules.head.revision {
            self.permits.pause(room);
            live.bump(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(Some(true))
    }
}

pub(super) async fn verified(
    conn: &mut SqliteConnection,
    live: &Live,
    place: &Admission,
    cause: &Cause,
    roster: &SignedRoster,
) -> anyhow::Result<bool> {
    let Some(pinned) = cause.authority() else {
        return Ok(false);
    };
    if pinned.channel != live.head.channel
        || pinned.revision > live.at.control_revision
        || !cause.authorized_action(pinned, roster, &place.group.room, &place.account.address)
    {
        return Ok(false);
    }
    Ok(match cause {
        Cause::Kick { .. } => covered(conn, place, live, cause).await?,
        Cause::Ban { rules, .. } => Rules::load(conn, live).await?.is_some_and(|r| {
            r.head.roster == pinned.roster
                && r.head.channel == pinned.channel
                && r.state.policy.as_ref() == Some(rules)
        }),
        _ => false,
    })
}

pub(super) async fn rosters(
    conn: &mut SqliteConnection,
    room: &str,
    evidence: &[Evidence],
) -> anyhow::Result<Vec<SignedRoster>> {
    if evidence.iter().all(|e| e.source.authority().is_none()) {
        return Ok(vec![]);
    }
    let mut found = std::collections::BTreeMap::new();
    for row in
        sqlx::query("SELECT cause,roster FROM removal_causes WHERE room=? AND roster IS NOT NULL")
            .bind(room)
            .fetch_all(conn)
            .await?
    {
        let e: Evidence = serde_json::from_slice(row.try_get("cause")?)?;
        if evidence.contains(&e) {
            let roster: SignedRoster = serde_json::from_slice(row.try_get("roster")?)?;
            found.insert(roster.hash(), roster);
        }
    }
    let records: Vec<_> = found.into_values().collect();
    ensure!(
        matches_authorities(evidence, &records),
        "Missing signed staff list"
    );
    Ok(records)
}
