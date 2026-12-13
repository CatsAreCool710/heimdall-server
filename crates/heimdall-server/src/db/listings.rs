//! The server's public list of channels: its public channels, and the
//! invite-only channels their owners put there. And the requests to
//! join a listed channel, which wait here for the channel's admins.

use heimdall_proto::{
    ASK_AGAIN_SECONDS, AskResult, JOIN_REQUEST_DAYS, JoinRequest, Listing, MOST_JOIN_REQUESTS,
    MOST_JOIN_REQUESTS_OF_SERVER,
};
use sqlx::Row;

use super::Db;
use heimdall_proto::Reach;
use heimdall_proto::moderation::ChannelState;

/// A channel on the public list, with what the server holds of its
/// rules.
pub struct Listed {
    pub room: String,
    pub name: String,
    pub description: Option<String>,
    pub invite_only: bool,
    /// It lives on this server only.
    pub local: bool,
    pub state: Option<ChannelState>,
}

/// Said when the name is on the public list or a public channel's.
pub(crate) const NAME_LISTED: &str =
    "A channel with that name is on this server's public list already.";

/// The address `address` as addresses are compared.
fn asker_key(address: &str) -> String {
    let (name, domain) = heimdall_proto::split_address(address);
    heimdall_proto::address_key(name, domain.unwrap_or(""))
}

/// How long a request waits, in seconds.
const WAITS: i64 = (JOIN_REQUEST_DAYS * 86_400) as i64;

impl Db {
    /// How the invite-only channel in `room` stands on the public list.
    pub async fn listing(&self, room: &str) -> anyhow::Result<Option<Listing>> {
        let row = sqlx::query("SELECT name, description FROM channel_listings WHERE room = ?")
            .bind(room)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| Listing {
            name: row.get("name"),
            description: row.get("description"),
        }))
    }

    /// The listed invite-only channel called `name`, however it is
    /// written: its room and its name as listed.
    pub async fn listed_room(
        &self,
        name: &str,
        domain: &str,
    ) -> anyhow::Result<Option<(String, String)>> {
        Ok(
            sqlx::query_as("SELECT room, name FROM channel_listings WHERE name_room = ?")
                .bind(heimdall_proto::channel_room_id(name, domain, Reach::Local))
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Puts the invite-only channel in `room` on the public list as
    /// `name`, or changes how it stands there. `Err` says why not: the
    /// name is no channel name, is blocked, or is a public or listed
    /// channel's.
    pub async fn list_channel(
        &self,
        room: &str,
        name: &str,
        domain: &str,
        description: Option<&str>,
        by: &str,
    ) -> anyhow::Result<Result<Listing, String>> {
        let name = match heimdall_proto::validate_channel_name(name) {
            Ok(name) => name,
            Err(e) => return Ok(Err(format!("Invalid channel name: {e}."))),
        };
        // A name on the list is kept by the room it gives a channel
        // that lives on this server only, whatever the reach of the
        // channel that is listed.
        let [name_room, open_room] = super::name_rooms(&name, domain);
        let mut tx = self.begin_write().await?;
        let invite_only: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channels WHERE room_id = ? AND name IS NULL)",
        )
        .bind(room)
        .fetch_one(&mut *tx)
        .await?;
        if !invite_only {
            return Ok(Err("That is not an invite-only channel.".into()));
        }
        let blocked: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM blocked_names WHERE name_key = ?)")
                .bind(heimdall_proto::channel_key(&name))
                .fetch_one(&mut *tx)
                .await?;
        if blocked {
            return Ok(Err(super::BLOCKED_NAME.into()));
        }
        // A public channel of the name, or another channel listed by it.
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channels WHERE room_id IN (?1, ?3))
                 OR EXISTS (SELECT 1 FROM channel_listings WHERE name_room = ?1 AND room != ?2)",
        )
        .bind(&name_room)
        .bind(room)
        .bind(&open_room)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            return Ok(Err(NAME_LISTED.into()));
        }
        // Or one whose name looks like it.
        if let Some(other) = super::looks_like(&mut tx, &name, room).await? {
            return Ok(Err(super::looks_too_much_like(&other)));
        }
        // A name another channel left lately is held for it. The
        // channel's own, from when it was public, is its to list.
        let held: Option<bool> =
            sqlx::query_scalar("SELECT holds_name FROM moved_rooms WHERE room = ?")
                .bind(&name_room)
                .fetch_optional(&mut *tx)
                .await?;
        if held == Some(true) && !super::moved_from(&mut tx, room).await?.contains(&name_room) {
            return Ok(Err(format!(
                "A channel with that name was made invite-only recently. The name is free again {} days after that.",
                heimdall_proto::MOVED_ROOM_DAYS
            )));
        }
        sqlx::query(
            "INSERT INTO channel_listings
                 (room, name, name_room, description, listed_by, listed_at, skeleton)
             VALUES (?1, ?2, ?3, ?4, ?5, unixepoch(), ?6)
             ON CONFLICT (room) DO UPDATE SET name = excluded.name,
                 name_room = excluded.name_room, description = excluded.description,
                 listed_by = excluded.listed_by, listed_at = excluded.listed_at,
                 skeleton = excluded.skeleton",
        )
        .bind(room)
        .bind(&name)
        .bind(&name_room)
        .bind(description)
        .bind(by)
        .bind(heimdall_proto::channel_skeleton(&name))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Ok(Listing {
            name,
            description: description.map(str::to_string),
        }))
    }

    /// Takes the channel in `room` off the public list, with the
    /// requests to join it. False if it was not on it.
    pub async fn unlist_channel(&self, room: &str) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        let done = sqlx::query("DELETE FROM channel_listings WHERE room = ?")
            .bind(room)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM join_requests WHERE room = ?")
            .bind(room)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(done.rows_affected() > 0)
    }

    /// The public list: every public channel and every listed
    /// invite-only channel that is not suspended, by name. A page of
    /// it: at most `most` channels, after the first `after`.
    pub async fn public_list(&self, after: u32, most: u32) -> anyhow::Result<Vec<Listed>> {
        let rows = sqlx::query(
            "SELECT room_id AS room, name, NULL AS description, 0 AS invite_only, state, local
               FROM channels WHERE name IS NOT NULL AND suspended_at = 0
             UNION ALL
             SELECT l.room, l.name, l.description, 1, c.state, c.local
               FROM channel_listings l JOIN channels c ON c.room_id = l.room
              WHERE c.suspended_at = 0
             ORDER BY 2 COLLATE NOCASE, 2, 1
             LIMIT ?2 OFFSET ?1",
        )
        .bind(after)
        .bind(most)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| Listed {
                room: row.get("room"),
                name: row.get("name"),
                description: row.get("description"),
                invite_only: row.get::<i64, _>("invite_only") != 0,
                local: row.get::<i64, _>("local") != 0,
                // One kept in a form this version does not read counts
                // as having no rules, as when the channel is opened.
                state: row
                    .get::<Option<String>, _>("state")
                    .and_then(|s| serde_json::from_str(&s).ok()),
            })
            .collect())
    }

    /// The servers each channel takes people from by the operator's
    /// list, for the channels that have one: room and domain.
    pub async fn channel_server_lists(&self) -> anyhow::Result<Vec<(String, String)>> {
        Ok(sqlx::query_as("SELECT room, domain FROM channel_servers")
            .fetch_all(&self.pool)
            .await?)
    }

    /// Whether the account at `address`, of another server, opened the
    /// channel in `room` as far back as members are kept.
    pub async fn is_remote_member(&self, room: &str, address: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channel_members m
                JOIN remote_members r ON r.id = -m.user_id
               WHERE m.room = ? AND r.address = ?)",
        )
        .bind(room)
        .bind(asker_key(address))
        .fetch_one(&self.pool)
        .await?)
    }

    /// Keeps the request of the account at `address` to join the listed
    /// channel in `room`. `Sent` if it is new, `Waiting` if it waits
    /// already, `TooMany` if as many wait as may or the account's last
    /// one was dealt with less than a day ago.
    ///
    /// `shown` says whether the channel's admins are shown a request
    /// from an address: one the channel bans is kept like any other,
    /// so that the asker is answered as anyone is, and holds none of
    /// the channel's [`MOST_JOIN_REQUESTS`] places. The accounts of one
    /// other server than `own`, this one, hold at most
    /// [`MOST_JOIN_REQUESTS_OF_SERVER`] at a time, shown or not, so no
    /// one server fills a channel's list.
    pub async fn ask_to_join(
        &self,
        room: &str,
        address: &str,
        now: i64,
        own: &str,
        token: Option<&heimdall_proto::RequestToken>,
        shown: &(dyn Fn(&str) -> bool + Sync),
    ) -> anyhow::Result<AskResult> {
        let asker = asker_key(address);
        let token = token.map(heimdall_proto::RequestToken::to_text);
        let mut tx = self.begin_write().await?;
        let before: Option<(i64, Option<i64>)> =
            sqlx::query_as("SELECT at, handled_at FROM join_requests WHERE room = ? AND asker = ?")
                .bind(room)
                .bind(&asker)
                .fetch_optional(&mut *tx)
                .await?;
        match before {
            Some((at, None)) if at > now - WAITS => {
                // The device that asks now may not be the one that
                // asked first: the newest token is the one kept, so
                // the answer reaches a device that waits for it.
                if token.is_some() {
                    sqlx::query("UPDATE join_requests SET token = ? WHERE room = ? AND asker = ?")
                        .bind(&token)
                        .bind(room)
                        .bind(&asker)
                        .execute(&mut *tx)
                        .await?;
                    tx.commit().await?;
                }
                return Ok(AskResult::Waiting);
            }
            Some((_, Some(handled))) if handled > now - ASK_AGAIN_SECONDS as i64 => {
                return Ok(AskResult::TooMany);
            }
            _ => {}
        }
        let others: Vec<(String, String)> = sqlx::query_as(
            "SELECT asker, address FROM join_requests
              WHERE room = ? AND handled_at IS NULL AND at > ? AND asker != ?",
        )
        .bind(room)
        .bind(now - WAITS)
        .bind(&asker)
        .fetch_all(&mut *tx)
        .await?;
        let server_of = |key: &str| {
            heimdall_proto::split_address(key)
                .1
                .map(str::to_ascii_lowercase)
        };
        let server = server_of(&asker);
        let elsewhere = !heimdall_proto::is_own_domain(server.as_deref(), own);
        let of_server = others
            .iter()
            .filter(|(key, _)| server_of(key) == server)
            .count();
        let waiting = others.iter().filter(|(_, address)| shown(address)).count();
        if waiting >= MOST_JOIN_REQUESTS as usize
            || (elsewhere && of_server >= MOST_JOIN_REQUESTS_OF_SERVER as usize)
        {
            return Ok(AskResult::TooMany);
        }
        sqlx::query(
            "INSERT INTO join_requests (room, asker, address, at, token)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (room, asker) DO UPDATE SET address = excluded.address,
                 at = excluded.at, handled_at = NULL, token = excluded.token",
        )
        .bind(room)
        .bind(&asker)
        .bind(address)
        .bind(now)
        .bind(&token)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(AskResult::Sent)
    }

    /// The token of the request of the account at `address` to join
    /// `room`, if it has one.
    pub async fn request_token(
        &self,
        room: &str,
        address: &str,
    ) -> anyhow::Result<Option<heimdall_proto::RequestToken>> {
        let token: Option<String> =
            sqlx::query_scalar("SELECT token FROM join_requests WHERE room = ? AND asker = ?")
                .bind(room)
                .bind(asker_key(address))
                .fetch_optional(&self.pool)
                .await?
                .flatten();
        Ok(token.and_then(|t| heimdall_proto::RequestToken::from_text(&t)))
    }

    /// The requests to join `room` that wait, oldest first.
    pub async fn join_requests(&self, room: &str, now: i64) -> anyhow::Result<Vec<JoinRequest>> {
        let rows: Vec<(String, i64, Option<String>)> = sqlx::query_as(
            "SELECT address, at, token FROM join_requests
              WHERE room = ? AND handled_at IS NULL AND at > ? ORDER BY at, asker",
        )
        .bind(room)
        .bind(now - WAITS)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(from, at, token)| JoinRequest {
                from,
                at: u64::try_from(at).unwrap_or(0),
                token: token.and_then(|t| heimdall_proto::RequestToken::from_text(&t)),
            })
            .collect())
    }

    /// Notes that the request of the account at `who` to join `room` was
    /// dealt with. False if none waited.
    pub async fn answer_join_request(
        &self,
        room: &str,
        who: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE join_requests SET handled_at = ?
              WHERE room = ? AND asker = ? AND handled_at IS NULL",
        )
        .bind(now)
        .bind(room)
        .bind(asker_key(who))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Forgets the requests that waited their time out, and those dealt
    /// with more than a day ago.
    pub(crate) async fn sweep_join_requests(&self) -> anyhow::Result<()> {
        sqlx::query(
            "DELETE FROM join_requests
              WHERE (handled_at IS NULL AND at <= unixepoch() - ?1)
                 OR (handled_at IS NOT NULL AND handled_at <= unixepoch() - ?2)",
        )
        .bind(WAITS)
        .bind(ASK_AGAIN_SECONDS as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: &str = "example.org";

    async fn with_private(room: &str) -> Db {
        let db = Db::open_in_memory().await.unwrap();
        sqlx::query("INSERT INTO channels (name, room_id) VALUES (NULL, ?)")
            .bind(room)
            .execute(&db.pool)
            .await
            .unwrap();
        db
    }

    #[tokio::test]
    async fn a_listed_name_is_one_name_however_it_is_written() {
        let db = with_private("den").await;
        db.create_channel("Lobby", ORG, None, None, heimdall_proto::Reach::Local)
            .await
            .unwrap()
            .unwrap();
        let listed = db
            .list_channel("den", "General", ORG, Some("Plans"), "kim@example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(listed.name, "General");
        assert_eq!(db.listing("den").await.unwrap(), Some(listed));
        assert_eq!(
            db.listed_room("GENERAL", ORG).await.unwrap(),
            Some(("den".into(), "General".into()))
        );
        // A public channel's name is taken, in any letter case; so is
        // the listed name for a new public channel and another listing.
        assert_eq!(
            db.list_channel("den", "lobby", ORG, None, "kim@example.org")
                .await
                .unwrap(),
            Err(NAME_LISTED.into())
        );
        assert_eq!(
            db.create_channel("general", ORG, None, None, heimdall_proto::Reach::Local)
                .await
                .unwrap(),
            Ok(None)
        );
        sqlx::query("INSERT INTO channels (name, room_id) VALUES (NULL, 'cave')")
            .execute(&db.pool)
            .await
            .unwrap();
        assert_eq!(
            db.list_channel("cave", "GENERAL", ORG, None, "sam@example.org")
                .await
                .unwrap(),
            Err(NAME_LISTED.into())
        );
        // Its own listing changes: a new description, another name.
        let again = db
            .list_channel("den", "General chat", ORG, None, "kim@example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.description, None);
        assert_eq!(db.listed_room("General", ORG).await.unwrap(), None);
        // Only an invite-only channel is listed this way, and no name
        // the operator blocked.
        let lobby = heimdall_proto::channel_room_id("Lobby", ORG, heimdall_proto::Reach::Local);
        assert!(
            db.list_channel(&lobby, "Other", ORG, None, "kim@example.org")
                .await
                .unwrap()
                .is_err()
        );
        db.block_name("Staff").await.unwrap().unwrap();
        assert_eq!(
            db.list_channel("den", "staff", ORG, None, "kim@example.org")
                .await
                .unwrap(),
            Err(crate::db::BLOCKED_NAME.into())
        );

        let list = db.public_list(0, 1000).await.unwrap();
        let names: Vec<(&str, bool)> = list
            .iter()
            .map(|l| (l.name.as_str(), l.invite_only))
            .collect();
        assert_eq!(names, [("General chat", true), ("Lobby", false)]);
        // The list is read a page at a time, in the same order.
        let page = |after| {
            let db = db.clone();
            async move {
                let page = db.public_list(after, 1).await.unwrap();
                page.into_iter().map(|l| l.name).collect::<Vec<_>>()
            }
        };
        assert_eq!(page(0).await, ["General chat"]);
        assert_eq!(page(1).await, ["Lobby"]);
        assert!(page(2).await.is_empty());
        assert!(db.unlist_channel("den").await.unwrap());
        assert!(!db.unlist_channel("den").await.unwrap());
        assert_eq!(db.public_list(0, 1000).await.unwrap().len(), 1);
    }

    /// Asks to join `den` as `address`, on a server whose own domain
    /// is example.org, for a channel that bans nobody.
    async fn ask(db: &Db, address: &str, now: i64) -> AskResult {
        db.ask_to_join("den", address, now, ORG, None, &|_| true)
            .await
            .unwrap()
    }

    /// The accounts of one other server hold at most a quarter of the
    /// places a channel has for requests, and this server's own are
    /// not held to that. A request from an account the channel bans is
    /// kept and answered like any other, and takes none of the hundred
    /// places.
    #[tokio::test]
    async fn one_server_does_not_fill_a_channels_requests() {
        let db = with_private("den").await;
        let now = 1_000_000;
        for n in 0..MOST_JOIN_REQUESTS_OF_SERVER {
            assert_eq!(
                ask(&db, &format!("p{n}@example.net"), now).await,
                AskResult::Sent
            );
        }
        assert_eq!(ask(&db, "more@Example.NET", now).await, AskResult::TooMany);
        // One of them who asks again is told the request waits.
        assert_eq!(ask(&db, "P0@example.net", now).await, AskResult::Waiting);
        // Another server's accounts ask, and this server's own, of
        // which more than a quarter may wait.
        assert_eq!(ask(&db, "ana@example.com", now).await, AskResult::Sent);
        for n in 0..MOST_JOIN_REQUESTS_OF_SERVER + 5 {
            assert_eq!(
                ask(&db, &format!("own{n}@example.org"), now).await,
                AskResult::Sent
            );
        }
        // When one of that server's is dealt with, another may ask.
        assert!(
            db.answer_join_request("den", "p1@example.net", now)
                .await
                .unwrap()
        );
        assert_eq!(ask(&db, "more@example.net", now).await, AskResult::Sent);

        // The channel bans a whole server. Its accounts are answered as
        // anyone is, first and when they ask again, and the same share
        // holds for them.
        let banned = |from: &str| !from.ends_with("@banned.example");
        let ask_as = |address: String| {
            let db = db.clone();
            async move {
                db.ask_to_join("den", &address, now, ORG, None, &banned)
                    .await
                    .unwrap()
            }
        };
        for n in 0..MOST_JOIN_REQUESTS_OF_SERVER {
            assert_eq!(
                ask_as(format!("b{n}@banned.example")).await,
                AskResult::Sent
            );
        }
        assert_eq!(ask_as("b0@banned.example".into()).await, AskResult::Waiting);
        assert_eq!(
            ask_as("more@banned.example".into()).await,
            AskResult::TooMany
        );
        // They hold none of the channel's hundred places: 56 wait that
        // its admins are shown (25 of example.net, 30 of this server
        // and 1 of example.com), and 44 more are taken.
        let shown = 2 * MOST_JOIN_REQUESTS_OF_SERVER + 5 + 1;
        for n in 0..MOST_JOIN_REQUESTS - shown {
            assert_eq!(
                ask_as(format!("q{n}@s{}.example", n % 4)).await,
                AskResult::Sent,
                "{n}"
            );
        }
        assert_eq!(
            ask_as("late@other.example".into()).await,
            AskResult::TooMany
        );
        // A banned account is told the same when the list is full.
        assert_eq!(
            ask_as("late@banned2.example".into()).await,
            AskResult::TooMany
        );
    }

    #[tokio::test]
    async fn requests_to_join_wait_once_each_and_not_too_many() {
        let db = with_private("den").await;
        let now = 1_000_000;
        assert_eq!(ask(&db, "Kim@Example.NET", now).await, AskResult::Sent);
        assert_eq!(
            ask(&db, "kim@example.net", now + 5).await,
            AskResult::Waiting
        );
        let waiting = db.join_requests("den", now + 5).await.unwrap();
        assert_eq!(
            waiting,
            [JoinRequest {
                from: "Kim@Example.NET".into(),
                at: 1_000_000,
                token: None,
            }]
        );
        // Dealt with, it waits no more, and the same account asks again
        // only a day later.
        assert!(
            db.answer_join_request("den", "kim@example.net", now + 10)
                .await
                .unwrap()
        );
        assert!(
            !db.answer_join_request("den", "kim@example.net", now + 11)
                .await
                .unwrap()
        );
        assert!(db.join_requests("den", now + 11).await.unwrap().is_empty());
        assert_eq!(
            ask(&db, "kim@example.net", now + 3600).await,
            AskResult::TooMany
        );
        assert_eq!(
            ask(&db, "kim@example.net", now + 10 + 86_400).await,
            AskResult::Sent
        );
        // A request waits 30 days, then the account can ask anew.
        let later = now + 10 + 86_400 + WAITS;
        assert!(db.join_requests("den", later).await.unwrap().is_empty());
        assert_eq!(ask(&db, "kim@example.net", later).await, AskResult::Sent);
        // A channel has at most 100 waiting.
        for n in 0..MOST_JOIN_REQUESTS - 1 {
            assert_eq!(
                ask(&db, &format!("p{n}@s{}.example", n % 5), later).await,
                AskResult::Sent
            );
        }
        assert_eq!(
            ask(&db, "one-more@example.net", later).await,
            AskResult::TooMany
        );
        // Off the list, its requests go.
        db.list_channel("den", "General", ORG, None, "kim@example.org")
            .await
            .unwrap()
            .unwrap();
        db.unlist_channel("den").await.unwrap();
        assert!(db.join_requests("den", later).await.unwrap().is_empty());
    }
}
