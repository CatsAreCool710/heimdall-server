//! A real local Owner connection, including device binding. Use a
//! second device so the original member can observe the closure too.
//! OpenMLS SQLx storage uses block_in_place. Run these tests on a
//! multithreaded runtime.
use futures_util::{SinkExt, StreamExt};
use hermod_e2ee::{AccountSecret, Device, RoomKey};
use hermod_proto::{
    ClientMessage, PROTOCOL_VERSION, RoomEvent, RoomRequest, ServerMessage,
    binding::Id,
    control::{Change, OwnerChange},
    keys::DeviceEntry,
    wire::{Event, Request},
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};
type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn send(ws: &mut Ws, request: ClientMessage) {
    ws.send(Message::Text(request.to_json().into()))
        .await
        .unwrap();
}

async fn receive(ws: &mut Ws) -> ServerMessage {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while let Some(Ok(frame)) = ws.next().await {
            if let Message::Text(text) = frame {
                let m = ServerMessage::from_json(text.as_str()).unwrap();
                if matches!(
                    m,
                    ServerMessage::LoginChallenge { .. }
                        | ServerMessage::Welcome { .. }
                        | ServerMessage::Error { .. }
                        | ServerMessage::Room {
                            event: RoomEvent::Group { .. } | RoomEvent::Error { .. }
                        }
                ) {
                    return m;
                }
            }
        }
        panic!("Owner connection closed")
    })
    .await
    .expect("no Owner answer")
}

async fn group(ws: &mut Ws, session: Option<Id>, action: Request) -> Event {
    send(
        ws,
        ClientMessage::Room {
            request: RoomRequest::Group {
                hub: None,
                session,
                action: Box::new(action),
            },
        },
    )
    .await;
    let m = receive(ws).await;
    let ServerMessage::Room {
        event: RoomEvent::Group { hub: None, answer },
    } = m
    else {
        panic!("Owner request was refused {m:?}")
    };
    *answer
}

pub struct Owner {
    ws: Ws,
    room: String,
    view: Box<hermod_proto::wire::OwnershipView>,
}
impl Owner {
    pub async fn bind(
        url: &str,
        db: &hermod_server::db::Db,
        host: &str,
        secret: &AccountSecret,
        key: &RoomKey,
    ) -> Self {
        let mut device = Device::open(None).await.unwrap();
        let address = format!("kim@{host}");
        device.bind(&address).await.unwrap();
        device.set_secret(secret.clone()).await.unwrap();
        let kim = db.find_user("Kim").await.unwrap().unwrap().id;
        let (version, mut devices) = match db.device_list(kim).await.unwrap() {
            Some(list) => {
                let current = list.open(&secret.identity_key()).unwrap();
                assert_eq!(current.address, address);
                (current.version + 1, current.devices)
            }
            None => (1, Vec::new()),
        };
        devices.push(DeviceEntry {
            device: device.id().into(),
            key: device.device_key(),
        });
        let list = secret.sign_device_list(&address, version, devices);
        assert!(
            db.set_device_list(kim, version, &list, 0, &[])
                .await
                .unwrap()
        );
        let (mut ws, _) = connect_async(url).await.unwrap();
        let (login, request) = hermod_opaque::login_start(super::PASSWORD).unwrap();
        send(
            &mut ws,
            ClientMessage::LoginStart {
                username: "Kim".into(),
                request,
                protocol: PROTOCOL_VERSION,
                device: None,
                key_device: Some(device.id().into()),
            },
        )
        .await;
        let ServerMessage::LoginChallenge { response } = receive(&mut ws).await else {
            panic!()
        };
        send(
            &mut ws,
            ClientMessage::LoginFinish {
                finalization: login.finish(super::PASSWORD, &response).unwrap(),
            },
        )
        .await;
        assert!(matches!(
            receive(&mut ws).await,
            ServerMessage::Welcome { .. }
        ));
        let room = key.id();
        let Event::Challenge { challenge } =
            group(&mut ws, None, Request::Challenge { room: room.clone() }).await
        else {
            panic!()
        };
        let slot = device
            .enroll(&challenge.account, &device.fresh_group(key, 1).unwrap())
            .unwrap();
        let proof = slot.proof(&device, host, &challenge, &list).unwrap();
        assert!(matches!(
            group(
                &mut ws,
                None,
                Request::Bind {
                    proof: Box::new(proof)
                }
            )
            .await,
            Event::Bound { .. }
        ));
        let Event::Ownership { view } = group(
            &mut ws,
            Some(challenge.session),
            Request::Ownership {
                candidate: None,
                offer: None,
            },
        )
        .await
        else {
            panic!()
        };
        Self { ws, room, view }
    }
    pub fn request(&self, actor: &AccountSecret, confirmed: bool) -> RoomRequest {
        let mut account = self.view.assignment.owner.clone();
        account.identity = actor.identity_key().try_into().unwrap();
        let request = actor
            .sign_owner_change(&OwnerChange {
                authority: self.view.head.clone(),
                assignment: self.view.assignment.clone(),
                actor: account,
                operation: Id::fresh(),
                change: Change::DeleteChannel {
                    confirmed,
                    scope: hermod_proto::control::leave::Deletion::Everyone,
                },
            })
            .unwrap();
        RoomRequest::CloseChannel {
            room: self.room.clone(),
            request,
        }
    }
    pub async fn submit(&mut self, request: RoomRequest) -> ServerMessage {
        send(&mut self.ws, ClientMessage::Room { request }).await;
        receive(&mut self.ws).await
    }
}
