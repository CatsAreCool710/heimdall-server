//! A routing reference is independent of the complaint and its evidence.
//! Issue only under the verified session and the exact current admission.
use super::{live::Live, *};
use hermod_proto::control::settlement::CaseRoute;

pub(in crate::db) async fn issue(
    conn: &mut SqliteConnection,
    session: &Session,
    change: &Mutation,
    channel: &Channel,
    case: Id,
) -> anyhow::Result<Option<Event>> {
    let a = &change.attempt;
    let ch = &session.binding().challenge;
    let Some(live) = Live::load(conn, &ch.room).await? else {
        return Ok(None);
    };
    if !live.at.matches(a) || live.head.channel != *channel || live.member(session).is_none() {
        return Ok(None);
    }
    let now = crate::history::now();
    let Some(row) = sqlx::query(
        "SELECT c.id,p.guest_until
        FROM channels c JOIN authority_heads h ON h.channel=c.id
        JOIN account_places p ON p.channel=c.id
        WHERE c.room_id=? AND c.name IS NULL AND NOT c.local
        AND h.status='verified' AND h.host=? AND h.creation=? AND h.origin=?
        AND p.address=? AND p.lifetime=? AND p.identity=?",
    )
    .bind(&ch.room)
    .bind(&ch.hub)
    .bind(channel.creation.0.as_slice())
    .bind(channel.origin_hash.as_slice())
    .bind(&ch.account.address)
    .bind(ch.account.incarnation.0.as_slice())
    .bind(ch.account.identity.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let id: i64 = row.try_get("id")?;
    if !places::admitted(conn, id, &ch.account, true).await? {
        return Ok(None);
    }
    let expires = row
        .try_get::<Option<i64>, _>("guest_until")?
        .unwrap_or(i64::MAX)
        .min(now + 30 * 86400);
    let request = change.digest();
    let binding = Id::fresh();
    // A retry must have the same issuer, principal, incarnation,
    // generation and case. A full queue still allows an unbound report.
    sqlx::query("INSERT INTO case_routes(home,external_case,binding,channel,address,generation,request,expires)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE
        (SELECT count(*) FROM case_routes WHERE channel=?4 AND address=?5) < 64
        ON CONFLICT(home,external_case) DO NOTHING")
        .bind(&ch.home).bind(case.0.as_slice()).bind(binding.0.as_slice()).bind(id)
        .bind(&ch.account.address).bind(i64::try_from(a.group.generation)?)
        .bind(request.0.as_slice()).bind(expires).execute(&mut *conn).await?;
    let Some(stored) = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT binding FROM case_routes WHERE home=? AND external_case=?
        AND channel=? AND address=? AND generation=? AND request=? AND expires>?",
    )
    .bind(&ch.home)
    .bind(case.0.as_slice())
    .bind(id)
    .bind(&ch.account.address)
    .bind(i64::try_from(a.group.generation)?)
    .bind(request.0.as_slice())
    .bind(now)
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(Event::CaseRoute {
        request,
        route: CaseRoute {
            case,
            binding: Id(stored.as_slice().try_into()?),
        },
    }))
}
