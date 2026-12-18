//! Apply the home server's signed final account event to each holding
//! in the same write as erasure. Recheck the proof after restart. The
//! stored projection can never appoint an Owner.
use super::{Db, authority, groups, notices, places};
use anyhow::{Context, ensure};
use hermod_proto::{
    binding::{Account, Channel, Id},
    control::{
        AccountStanding, Assignment, Authority, Change, Consent, CurrentMember, Holding,
        OwnershipDecision, Standing,
        closure::{Before, ClosureProof, Designation, Resolution},
        settlement::MemberReason,
        succession::Joint,
    },
    moderation::{ChannelState, Level},
    record::{Digest, Signed},
};
use sqlx::{Row, SqliteConnection};

const UNVERIFIED: &str = "Account settlement is incomplete.";

#[derive(serde::Serialize, serde::Deserialize)]
struct Step {
    // Only the live closure can end a channel. The database replays
    // inherited roles only, for which this is always absent.
    #[serde(skip)]
    suspension: Option<AccountStanding>,
    proof: ClosureProof,
    previous: Option<(String, Signed<AccountStanding>)>,
    place: Option<places::Proven>,
    joint: Option<Joint>,
}

pub(super) fn nominee(
    consent: &Consent,
    owner: &Account,
) -> anyhow::Result<(Account, Authority, Authority)> {
    let offered = consent.offer.open(&owner.identity).context(UNVERIFIED)?;
    let Change::SuccessorOffer { candidate } = offered.change else {
        anyhow::bail!(UNVERIFIED)
    };
    let accepted = consent
        .reply
        .open(&candidate.identity)
        .context(UNVERIFIED)?;
    Ok((candidate, offered.authority, accepted.authority))
}

impl Step {
    async fn apply(
        &self,
        conn: &mut SqliteConnection,
        signer: &str,
        state: &mut ChannelState,
        room: &str,
        expected: &Authority,
        now: i64,
    ) -> anyhow::Result<Resolution> {
        let key = groups::signing_key(conn, signer)
            .await?
            .context(UNVERIFIED)?;
        let host = &expected.channel.host;
        let event = self.proof.event.open(&key.key).context(UNVERIFIED)?;
        let order = self.proof.decision.open(&key.key).context(UNVERIFIED)?;
        let assignment = Assignment {
            owner: event.account,
            holding: order.holding,
        };
        let previous = if let Some((id, record)) = &self.previous {
            let old = groups::signing_key(conn, id).await?.context(UNVERIFIED)?;
            let previous = record.open(&old.key).context(UNVERIFIED)?;
            ensure!(old.origin(host).issued(&previous.issuer, now), UNVERIFIED);
            Some(previous)
        } else {
            None
        };
        let facts = self
            .proof
            .consent
            .as_ref()
            .map(|grant| nominee(grant, &assignment.owner))
            .transpose()?;
        let successor = match (&facts, &self.place) {
            (Some((candidate, offered, accepted)), Some(place)) => {
                if let Some(joint) = &self.joint {
                    let invitation = place
                        .invitation(&expected.channel, candidate)?
                        .context(UNVERIFIED)?;
                    ensure!(
                        joint.matches(
                            self.proof.consent.as_ref().context(UNVERIFIED)?,
                            &assignment,
                            accepted,
                            candidate,
                            invitation
                        ),
                        UNVERIFIED
                    );
                }
                ensure!(
                    place.valid(&expected.channel, expected.private, candidate)?
                        && (state.policy.is_none()
                            || state
                                .rules_for(room, None)
                                .is_some_and(|p| p.allows(&candidate.address))),
                    UNVERIFIED
                );
                Some(Designation {
                    member: CurrentMember {
                        account: candidate,
                        channel: &expected.channel,
                    },
                    offered,
                    accepted,
                })
            }
            (None, None) if self.joint.is_none() => None,
            _ => anyhow::bail!(UNVERIFIED),
        };
        let admins = state
            .admins_at(None, host, expected.private)
            .context(UNVERIFIED)?;
        let before = Before {
            holding: Holding {
                suspension: self.suspension.as_ref(),
                assignment: &assignment,
                head: expected,
                grant: self.proof.consent.as_ref().map(Consent::digest),
            },
            effective: &admins.roster.admins,
            standing: previous.as_ref(),
            resolved: true,
            successor,
        };
        let origin = key.origin(host);
        state
            .apply_closure(room, &self.proof, before, &origin, &origin, now)
            .context(UNVERIFIED)
    }
}

/// The verified local assignments at this exact revision. The signed
/// request binds the prior decision, the leaving holding, and every
/// remaining Owner. The old signed roster supplies the keys on replay.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Departure {
    pub(super) assignment: Assignment,
    pub(super) survivors: Vec<Account>,
    pub(super) request: Signed<hermod_proto::control::OwnerChange>,
}

impl Departure {
    pub(super) fn apply(
        &self,
        state: &mut ChannelState,
        room: &str,
        head: &Authority,
    ) -> Option<Authority> {
        state.leave_with_owners(room, head, &self.assignment, &self.survivors, &self.request)
    }
}

/// The saved head, not a key supplied with a proof, identifies the
/// accepted decision. A missing link denies authority and policy edits.
pub(super) async fn restore(
    conn: &mut SqliteConnection,
    room: &str,
    mut state: ChannelState,
) -> anyhow::Result<ChannelState> {
    let Some(proof) = state.inheritance.take() else {
        return Ok(state);
    };
    let row=sqlx::query("SELECT c.id,c.name IS NULL AS private,h.creation,h.origin,h.host,h.roster,h.policy,h.transition,x.revision
        FROM channels c JOIN authority_heads h ON h.channel=c.id JOIN channel_controls x ON x.channel=c.id WHERE c.room_id=?")
        .bind(room).fetch_one(&mut *conn).await?;
    let mut head = authority_at(&row)?;
    let tip = head.transition.context(UNVERIFIED)?;
    ensure!(proof.digest() == tip, UNVERIFIED);
    let ceiling = head.revision;
    head.transition = None;
    let steps = sqlx::query(
        "SELECT revision,decision,signer,proof FROM conditional_roles
        WHERE channel=?1 AND continued_at IS NULL
        UNION ALL SELECT revision,decision,NULL,proof FROM owner_departures
        WHERE channel=?1 AND continued_at IS NULL ORDER BY revision",
    )
    .bind(row.try_get::<i64, _>("id")?)
    .fetch_all(&mut *conn)
    .await?;
    let mut floor = 0;
    let now = crate::history::now();
    for r in steps {
        head.revision = r.try_get::<i64, _>("revision")?.try_into()?;
        ensure!(
            head.revision >= floor && head.revision < ceiling,
            UNVERIFIED
        );
        let proof: &[u8] = r.try_get("proof")?;
        if let Some(signer) = r.try_get::<Option<&str>, _>("signer")? {
            let step: Step = serde_json::from_slice(proof)?;
            let Resolution::Inherit { head: next, .. } = step
                .apply(conn, signer, &mut state, room, &head, now)
                .await?
            else {
                anyhow::bail!(UNVERIFIED)
            };
            head = *next;
        } else {
            let step: Departure = serde_json::from_slice(proof)?;
            head = step.apply(&mut state, room, &head).context(UNVERIFIED)?;
        }
        ensure!(
            head.transition.context(UNVERIFIED)?.0 == r.try_get::<&[u8], _>("decision")?,
            UNVERIFIED
        );
        floor = head.revision;
    }
    ensure!(head.transition == Some(tip), UNVERIFIED);
    Ok(state)
}

/// Only an existing continuing place can read a past continuation.
/// Recheck the private records locally before projecting the two
/// separately signed statements. No DB proof object crosses the link.
pub(super) async fn continuation(
    conn: &mut SqliteConnection,
    room: &str,
    account: &Account,
    ask: &hermod_proto::control::succession::delivery::Lookup,
    ceiling: u64,
) -> anyhow::Result<Option<hermod_proto::control::succession::replay::Continuation>> {
    use hermod_proto::control::{
        succession::replay::{Continuation, Evidence, Executed, Grant, Link, Review},
        transfer::ContinueRoster,
    };
    let Ok(index) = i64::try_from(ask.pin.index) else {
        return Ok(None);
    };
    let Some(row) = sqlx::query(
        "SELECT x.channel,x.room,x.revision,x.renewal_signer,y.proof,p.revision AS placed
        FROM private_continuations x JOIN ownership_changes y USING(channel,revision)
        JOIN channels c ON c.id=x.channel JOIN account_places p ON p.channel=c.id
        WHERE c.room_id=? AND c.name IS NULL AND p.lifetime=? AND p.identity=? AND p.address=?
        AND ? BETWEEN x.first_index AND x.last_index AND x.revision<=? ORDER BY x.revision LIMIT 1",
    )
    .bind(room)
    .bind(account.incarnation.0.as_slice())
    .bind(account.identity.as_slice())
    .bind(&account.address)
    .bind(index)
    .bind(i64::try_from(ceiling)?)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let revision: i64 = row.try_get("revision")?;
    let mut keys = Vec::new();
    let (mut prior, link) = if let Some(id) = row.try_get::<Option<&str>, _>("renewal_signer")? {
        let Some(key) = groups::signing_key(conn, id).await? else {
            return Ok(None);
        };
        let (prior, event, renewal): (
            ChannelState,
            Signed<AccountStanding>,
            hermod_proto::identity::Continuation,
        ) = serde_json::from_slice(row.try_get("proof")?)?;
        keys.push(key);
        (prior, Link::Linked { event, renewal })
    } else {
        let (prior, link): (ChannelState, ContinueRoster) =
            serde_json::from_slice(row.try_get("proof")?)?;
        (prior, Link::Owner { link })
    };
    let Some(inherited) = prior.inheritance.take() else {
        return Ok(None);
    };
    if prior
        .admins_at(Some(&ask.pin), &ask.channel.host, true)
        .is_none()
    {
        return Ok(None);
    }
    let mut executed = Vec::new();
    let mut checked = Vec::new();
    let records=sqlx::query("SELECT revision,signer,proof FROM conditional_roles WHERE channel=? AND continued_at=? ORDER BY revision LIMIT ?")
        .bind(row.try_get::<i64,_>("channel")?).bind(revision)
        .bind(i64::try_from(hermod_proto::moderation::MAX_ROSTERS+1)?).fetch_all(&mut *conn).await?;
    for r in records {
        if row.try_get::<i64, _>("placed")? > r.try_get::<i64, _>("revision")? {
            return Ok(None);
        }
        let step: Step = serde_json::from_slice(r.try_get("proof")?)?;
        let (Some(joint), Some(consent), Some(place)) =
            (step.joint, step.proof.consent, step.place)
        else {
            return Ok(None);
        };
        let Some(key) = groups::signing_key(conn, r.try_get("signer")?).await? else {
            return Ok(None);
        };
        let Some(end) = step.proof.event.open(&key.key) else {
            return Ok(None);
        };
        let Some(order) = step.proof.decision.open(&key.key) else {
            return Ok(None);
        };
        let (candidate, offered, accepted) = nominee(&consent, &end.account)?;
        let assignment = Assignment {
            owner: end.account,
            holding: order.holding,
        };
        let Some(digest) = place.invitation(&ask.channel, &candidate)? else {
            return Ok(None);
        };
        if step.suspension.is_some()
            || !joint.matches(&consent, &assignment, &accepted, &candidate, digest)
            || order.authority.revision != u64::try_from(r.try_get::<i64, _>("revision")?)?
        {
            return Ok(None);
        }
        keys.push(key);
        let previous = if let Some((signer, previous)) = step.previous {
            let Some(k) = groups::signing_key(conn, &signer).await? else {
                return Ok(None);
            };
            keys.push(k);
            Some(previous)
        } else {
            None
        };
        let continued =
            if let (Some(transition), None) = (offered.transition, order.authority.transition) {
                let Some(raw) = sqlx::query_scalar::<_, Vec<u8>>(
                    "SELECT y.proof FROM conditional_roles r
                JOIN private_continuations x ON x.channel=r.channel AND x.revision=r.continued_at
                JOIN ownership_changes y ON y.channel=x.channel AND y.revision=x.revision
                WHERE r.channel=? AND r.decision=? AND x.revision<? AND x.renewal_signer IS NULL",
                )
                .bind(row.try_get::<i64, _>("channel")?)
                .bind(transition.0.as_slice())
                .bind(revision)
                .fetch_optional(&mut *conn)
                .await?
                else {
                    return Ok(None);
                };
                let (_, link): (ChannelState, ContinueRoster) = serde_json::from_slice(&raw)?;
                Some(link.authority)
            } else {
                None
            };
        // The private closure transaction checked continuous eligibility
        // against the exact offer. Project no private fields into the reply.
        checked.push(Evidence {
            channel: ask.channel.clone(),
            owner: assignment.owner,
            member: candidate,
            since: offered.revision,
            place: digest,
            standing: previous.as_ref().map(Signed::digest),
            grant: Grant::Accepted(consent.digest()),
        });
        executed.push(Executed {
            continued,
            joint,
            previous,
            event: step.proof.event,
            decision: step.proof.decision,
        });
    }
    if executed.last().map(|s| s.decision.digest()) != Some(inherited.digest()) {
        return Ok(None);
    }
    let page = Continuation {
        room: row.try_get("room")?,
        prior,
        executed,
        link,
    };
    let review = Review {
        channel: &ask.channel,
        pin: &ask.pin,
        keys: &keys,
        now: crate::history::now(),
    };
    // The grant and place captured in the serialized closure transaction
    // were independently rechecked above. Limit replay to this exact link.
    let mut checked = checked.into_iter();
    if page
        .verify(&review, |c| {
            if c.decision.authority.revision >= revision as u64 {
                return None;
            }
            checked.next()
        })
        .is_none()
    {
        return Ok(None);
    }
    Ok(Some(page))
}

fn authority_at(row: &sqlx::sqlite::SqliteRow) -> anyhow::Result<Authority> {
    Ok(Authority {
        channel: Channel {
            host: row.try_get("host")?,
            creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
            origin_hash: row.try_get::<&[u8], _>("origin")?.try_into()?,
        },
        private: row.try_get("private")?,
        revision: row.try_get::<i64, _>("revision")?.try_into()?,
        roster: Digest(row.try_get::<&[u8], _>("roster")?.try_into()?),
        policy: row
            .try_get::<Option<&[u8]>, _>("policy")?
            .map(|v| v.try_into().map(Digest))
            .transpose()?,
        transition: row
            .try_get::<Option<&[u8]>, _>("transition")?
            .map(|v| v.try_into().map(Digest))
            .transpose()?,
    })
}

/// Final closure and all its effects are either visible together or
/// rolled back. An unresolved holding is never interpreted as absence.
impl Db {
    pub async fn operator_closure(&self, id: i64, config: &crate::Config) -> anyhow::Result<()> {
        let host = &config.domain;
        self.index_stored(host, false).await?;
        let now = crate::history::now();
        let (key, signer) =
            crate::federation::keys::signing_key(self, &config.federation, now).await?;
        let mut tx = self.begin_write().await?;
        let ending = EndAccount {
            id,
            host,
            key: &key,
            signer: &signer,
            admin: crate::reports::OPERATOR,
            operation: None,
        };
        self.close_account_in(&mut tx, ending).await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn staff_closure(
        &self,
        state: &crate::AppState,
        actor: &super::Account,
        login: Id,
        request: &hermod_proto::AdminRequest,
    ) -> anyhow::Result<Option<crate::admin::Answer>> {
        use crate::admin::Answer;
        use hermod_proto::{AdminRequest, ServerMessage, ServerRole};
        let (name, op, confirmed) = match request {
            AdminRequest::ReviewClosure { name, operation } => (name, operation, None),
            AdminRequest::FinalClosure {
                name,
                operation,
                confirmed: true,
                subject,
            } => (name, operation, Some(subject)),
            _ => return Ok(None),
        };
        let config = &state.config;
        let host = &config.domain;
        let signing = if confirmed.is_some() {
            Some(
                crate::federation::keys::signing_key(
                    self,
                    &config.federation,
                    crate::history::now(),
                )
                .await?,
            )
        } else {
            None
        };
        let mut tx = self.begin_write().await?;
        let now = crate::history::now();
        let columns = super::ACCOUNT_COLUMNS;
        let Some(row) = sqlx::query(&format!(
            "SELECT {columns} FROM users WHERE id=? AND NOT pending"
        ))
        .bind(actor.id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        let current = super::account_from(&row);
        if current.role < Some(ServerRole::Admin)
            || current.disabled
            || current.suspension(now).is_some()
            || current.auth_generation != actor.auth_generation
            || current.username != actor.username
        {
            return Ok(None);
        }
        let by = format!("{}@{host}", current.username);
        let operation = format!("closure.{}", hermod_proto::to_b64(&op.0));
        let digest = Digest::of(
            "staff final closure",
            &[
                &login.0,
                &current.id.to_be_bytes(),
                &current.auth_generation.to_be_bytes(),
                &serde_json::to_vec(request)?,
            ],
        );
        if let Some(old) =
            sqlx::query("SELECT admin,request_digest FROM admin_actions WHERE operation=?")
                .bind(&operation)
                .fetch_optional(&mut *tx)
                .await?
        {
            return Ok((confirmed.is_some()
                && old.try_get::<&str, _>("admin")? == by
                && old.try_get::<&[u8], _>("request_digest")? == digest.0)
                .then(|| Answer::Done("This account closure was already completed.".into())));
        }
        let Some(row)=sqlx::query(&format!("SELECT {columns},identity,(SELECT incarnation FROM account_lifetimes WHERE account=users.id) AS lifetime
            FROM users WHERE name_key=? AND NOT pending"))
            .bind(hermod_proto::user_key(name)).fetch_optional(&mut *tx).await?
        else{return Ok(None)};
        let target = super::account_from(&row);
        if actor.id == target.id
            || target.is_owner()
            || crate::actions::below(&current, &target).is_err()
        {
            return Ok(None);
        }
        let subject = Digest::of(
            "staff closure review",
            &[
                host.as_bytes(),
                &op.0,
                &login.0,
                &current.id.to_be_bytes(),
                &current.auth_generation.to_be_bytes(),
                target.username.as_bytes(),
                row.try_get("lifetime")?,
                row.try_get::<Option<&str>, _>("identity")?
                    .unwrap_or_default()
                    .as_bytes(),
            ],
        );
        let Some(confirmation) = confirmed else {
            return Ok(Some(Answer::Review(Box::new(
                ServerMessage::ClosureReview {
                    name: target.username,
                    operation: *op,
                    subject,
                },
            ))));
        };
        if confirmation != &subject || name != &target.username {
            return Ok(None);
        }
        let before =
            sqlx::query_scalar::<_, i64>("SELECT COALESCE(MAX(sequence),0) FROM member_notices")
                .fetch_one(&mut *tx)
                .await?;
        let (key, signer) = signing.context(UNVERIFIED)?;
        let ending = EndAccount {
            id: target.id,
            host,
            key: &key,
            signer: &signer,
            admin: &by,
            operation: Some((&operation, digest)),
        };
        let (ended, contacts) = self.close_account_in(&mut tx, ending).await?;
        let messages = notices::ready(&mut tx, before).await?;
        tx.commit().await?;
        {
            let mut hub = state.hub.lock();
            for conn in hub.conns_of_id(target.id) {
                hub.kick_conn(conn, "An Admin closed your account.");
            }
        }
        for room in ended {
            state.rooms.lock().closed(&room)
        }
        for room in contacts {
            state.rooms.lock().detach(&room);
        }
        state.rooms.lock().stop_paused();
        notices::deliver(state, messages);
        Ok(Some(Answer::Done(format!("Closed the account {name}."))))
    }

    async fn close_account_in(
        &self,
        tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
        ending: EndAccount<'_>,
    ) -> anyhow::Result<(Vec<String>, Vec<String>)> {
        let EndAccount {
            id,
            host,
            key,
            signer,
            admin,
            operation,
        } = ending;
        let now = crate::history::now();
        let account = sqlx::query(
            "UPDATE account_lifetimes SET fenced=1 WHERE account=?
            AND EXISTS (SELECT 1 FROM users u WHERE u.id=account AND NOT u.pending)
            RETURNING incarnation",
        )
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
        let lifetime = Id(account.try_get::<&[u8], _>("incarnation")?.try_into()?);
        let username: String = sqlx::query_scalar("SELECT name_key FROM users WHERE id=?")
            .bind(id)
            .fetch_one(&mut **tx)
            .await?;
        let contacts = groups::terminal::close(tx, id, host, key, signer, &self.permits).await?;
        let ended = self
            .settle_holdings(tx, lifetime, key, signer, None)
            .await?;
        self.erase(tx, id).await?;
        sqlx::query("INSERT INTO admin_actions(at,admin,action,about,detail,operation,request_digest) VALUES(?,?,?,?, '',?,?)")
            .bind(now)
            .bind(admin)
            .bind("closed the account")
            .bind(format!("{username}@{host}"))
            .bind(operation.map(|(op,_)|op))
            .bind(operation.map(|(_,d)|d.0.to_vec()))
            .execute(&mut **tx)
            .await?;
        Ok((ended, contacts))
    }
    pub(super) async fn settle_holdings(
        &self,
        tx: &mut SqliteConnection,
        lifetime: Id,
        key: &str,
        signer: &ed25519_dalek::SigningKey,
        retirement: Option<&Signed<AccountStanding>>,
    ) -> anyhow::Result<Vec<String>> {
        let mut ended = Vec::new();
        let held = sqlx::query(
            "SELECT o.holding,o.active,o.address,o.identity,c.room_id FROM channel_owners o
            JOIN channels c ON c.id=o.channel WHERE o.incarnation=? ORDER BY o.channel",
        )
        .bind(lifetime.0.as_slice())
        .fetch_all(&mut *tx)
        .await?;
        if held.is_empty() {
            return Ok(ended);
        }
        let event = if let Some(event) = retirement {
            event.clone()
        } else {
            let row =
                sqlx::query("SELECT signed FROM closed_lifetimes WHERE lifetime=? AND signer=?")
                    .bind(lifetime.0.as_slice())
                    .bind(key)
                    .fetch_one(&mut *tx)
                    .await?;
            serde_json::from_slice(row.try_get("signed")?)?
        };
        let status = event
            .open(signer.verifying_key().as_bytes())
            .context(UNVERIFIED)?;
        ensure!(
            status.account.incarnation == lifetime
                && status.settles_holdings()
                && (status.standing == Standing::Closed) == retirement.is_none(),
            UNVERIFIED
        );
        let previous = if status.sequence > 1 {
            let r = sqlx::query(
                "SELECT signer,signed FROM signed_standing WHERE lifetime=? AND sequence=?",
            )
            .bind(lifetime.0.as_slice())
            .bind(i64::try_from(status.sequence - 1)?)
            .fetch_one(&mut *tx)
            .await?;
            Some((
                r.try_get::<String, _>("signer")?,
                serde_json::from_slice::<Signed<AccountStanding>>(r.try_get("signed")?)?,
            ))
        } else {
            None
        };
        for row in held {
            let room: &str = row.try_get("room_id")?;
            ensure!(
                row.try_get::<bool, _>("active")?
                    && row.try_get::<&[u8], _>("identity")? == status.account.identity
                    && row.try_get::<&str, _>("address")? == status.account.address,
                UNVERIFIED
            );
            let holding = Id(row.try_get::<&[u8], _>("holding")?.try_into()?);
            let closure = Closing {
                event: &event,
                previous: previous.clone(),
                signer,
                operation: Id::fresh(),
            };
            ended.extend(self.dispose(tx, room, holding, &status, closure).await?);
        }
        Ok(ended)
    }
    async fn dispose(
        &self,
        conn: &mut SqliteConnection,
        room: &str,
        holding: Id,
        status: &AccountStanding,
        closing: Closing<'_>,
    ) -> anyhow::Result<Vec<String>> {
        let domain = &status.issuer.domain;
        ensure!(authority::verified(conn, room).await?, UNVERIFIED);
        let row=sqlx::query("SELECT c.id,c.state,c.name IS NULL AS private,h.creation,h.origin,h.host,h.roster,h.policy,h.transition,x.revision
            FROM channels c JOIN authority_heads h ON h.channel=c.id JOIN channel_controls x ON x.channel=c.id WHERE c.room_id=?")
            .bind(room).fetch_one(&mut *conn).await?;
        let id: i64 = row.try_get("id")?;
        let head = authority_at(&row)?;
        ensure!(head.channel.host == *domain, UNVERIFIED);
        let mut state = restore(conn, room, serde_json::from_str(row.try_get("state")?)?).await?;
        let admins = state
            .admins_at(None, domain, head.private)
            .context(UNVERIFIED)?;
        let mut owners = 0;
        for owner in admins
            .roster
            .admins
            .iter()
            .filter(|a| a.level == Level::Owner)
        {
            let person = authority::principal(conn, &owner.address, domain)
                .await?
                .context(UNVERIFIED)?;
            let active = sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT holding FROM channel_owners WHERE channel=?
                AND incarnation=? AND identity=? AND address=? AND active",
            )
            .bind(id)
            .bind(person.incarnation.0.as_slice())
            .bind(person.identity.as_slice())
            .bind(&person.address)
            .fetch_one(&mut *conn)
            .await?;
            ensure!(
                person.identity.as_slice() == owner.key
                    && (person == status.account) == (active == holding.0),
                UNVERIFIED
            );
            owners += 1;
        }
        let suspension = if head.private {
            super::standing::suspension_at_closure(conn, status).await?
        } else {
            None
        };
        let (consent, place) = if owners == 1 && suspension.is_none() {
            designation(conn, &head, id, holding, &status.account).await?
        } else {
            (None, None)
        };
        let joint = if head.private && consent.is_some() {
            let row=sqlx::query("SELECT conditional_transfer,countersignature FROM channel_designations WHERE channel=? AND holding=? AND acceptance IS NOT NULL")
                .bind(id).bind(holding.0.as_slice()).fetch_one(&mut *conn).await?;
            match (
                row.try_get::<Option<&[u8]>, _>("conditional_transfer")?,
                row.try_get::<Option<&[u8]>, _>("countersignature")?,
            ) {
                (Some(signed), Some(counter)) => Some(Joint {
                    transfer: serde_json::from_slice(signed)?,
                    acceptance: serde_json::from_slice(counter)?,
                }),
                // A pre-existing designation can still settle locally.
                // It cannot supply evidence to a reviewer with an older pin.
                (None, None) => None,
                _ => anyhow::bail!(UNVERIFIED),
            }
        } else {
            None
        };
        let order = OwnershipDecision {
            suspension: suspension.as_ref().map(|s| s.event),
            authority: head.clone(),
            holding,
            issuer: status.issuer.clone(),
            event: closing.event.digest(),
            grant: consent.as_ref().map(Consent::digest),
            operation: closing.operation,
        };
        let proof = ClosureProof {
            event: closing.event.clone(),
            decision: Signed::sign(&order, closing.signer).context(UNVERIFIED)?,
            consent,
        };
        let step = Step {
            suspension,
            joint,
            proof,
            previous: closing.previous,
            place,
        };
        let signer = &status.issuer.key;
        let applied = step
            .apply(conn, signer, &mut state, room, &head, crate::history::now())
            .await?;
        self.permits.pause(room);
        match applied {
            Resolution::End => {
                return Self::close_in(conn, room).await?.context(UNVERIFIED);
            }
            Resolution::Inherit { head: next, .. } => {
                let decision = next.transition.context(UNVERIFIED)?;
                sqlx::query("INSERT INTO conditional_roles(channel,revision,decision,signer,proof) VALUES(?,?,?,?,?)")
                    .bind(id).bind(i64::try_from(head.revision)?).bind(decision.0.as_slice())
                    .bind(signer).bind(serde_json::to_vec(&step)?).execute(&mut *conn).await?;
                sqlx::query("UPDATE channels SET state=? WHERE id=?")
                    .bind(serde_json::to_string(&state)?)
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("UPDATE authority_heads SET transition=? WHERE channel=?")
                    .bind(decision.0.as_slice())
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                authority::index(conn, room, domain).await?;
                ensure!(authority::verified(conn, room).await?, UNVERIFIED);
                groups::channels::access_changed(conn, room, &self.permits).await?;
                notices::record(conn, room, Some(MemberReason::Ownership)).await?;
            }
        }
        Ok(Vec::new())
    }
}

struct EndAccount<'a> {
    id: i64,
    host: &'a str,
    key: &'a str,
    signer: &'a ed25519_dalek::SigningKey,
    admin: &'a str,
    operation: Option<(&'a str, Digest)>,
}

struct Closing<'a> {
    event: &'a Signed<AccountStanding>,
    previous: Option<(String, Signed<AccountStanding>)>,
    signer: &'a ed25519_dalek::SigningKey,
    operation: Id,
}

pub(super) async fn designation(
    conn: &mut SqliteConnection,
    head: &Authority,
    id: i64,
    holding: Id,
    owner: &Account,
) -> anyhow::Result<(Option<Consent>, Option<places::Proven>)> {
    let Some(row) = sqlx::query(
        "SELECT candidate,offer,grant_record,acceptance FROM channel_designations
        WHERE channel=? AND holding=? AND acceptance IS NOT NULL",
    )
    .bind(id)
    .bind(holding.0.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok((None, None));
    };
    let grant = Consent {
        offer: serde_json::from_slice(row.try_get("grant_record")?)?,
        reply: serde_json::from_slice(row.try_get("acceptance")?)?,
    };
    let (candidate, offered, _) = nominee(&grant, owner)?;
    ensure!(
        grant.offer.digest().0 == row.try_get::<&[u8], _>("offer")?
            && candidate.incarnation.0 == row.try_get::<&[u8], _>("candidate")?
            && authority::principal(conn, &candidate.address, &head.channel.host)
                .await?
                .as_ref()
                == Some(&candidate),
        UNVERIFIED
    );
    let place = places::succession(conn, id, &candidate).await?;
    if head.private {
        let since:i64=sqlx::query_scalar("SELECT revision FROM account_places WHERE channel=? AND address=? AND lifetime=? AND identity=?")
            .bind(id).bind(&candidate.address).bind(candidate.incarnation.0.as_slice())
            .bind(candidate.identity.as_slice()).fetch_one(&mut *conn).await?;
        ensure!(u64::try_from(since)? <= offered.revision, UNVERIFIED);
    }
    Ok((Some(grant), Some(place)))
}
