//! Signed public directory fixtures shared by the database, CLI and
//! server tests. Keep the operator distinct from the members under test.
use super::Db;
use hermod_e2ee::AccountSecret;
use hermod_proto::{
    Reach, channel_room_id,
    moderation::{Admin, ChannelState, Level, NextRoster},
};

fn secret() -> AccountSecret {
    AccountSecret::from_bytes([67; 32])
}

pub(crate) async fn operator(db: &Db) -> i64 {
    if let Some(user) = db.find_user("Robin").await.unwrap() {
        assert_eq!(
            db.identity(user.id).await.unwrap(),
            Some(secret().identity_info())
        );
        return user.id;
    }
    let id = db
        .create_user("Robin", "operator password")
        .await
        .unwrap()
        .id;
    assert!(db.set_admin("Robin", true).await.unwrap());
    assert!(
        db.publish_identity(id, &secret().identity_info(), None, None, 0, &[])
            .await
            .unwrap()
    );
    id
}

pub(crate) fn staff(name: &str, domain: &str, reach: Reach) -> ChannelState {
    let room = channel_room_id(name, domain, reach);
    let owner = secret();
    let roster = NextRoster::first(&room).roster(vec![Admin {
        address: format!("robin@{domain}"),
        key: owner.identity_key(),
        level: Level::Owner,
    }]);
    ChannelState::start(&room, owner.sign_roster(&roster)).unwrap()
}
