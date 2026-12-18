//! The durable control stream shares the authenticated link and its
//! byte limits. One ordered transfer per direction, lost on disconnect.
use super::Federation;
use crate::{
    AppState,
    hub::{OutTx, Outbound},
};
use anyhow::{Context, ensure};
use hermod_proto::{
    MAX_FRAME, TREE_PART,
    control::settlement::Delivery,
    federation::{LinkFrame, ServerKey},
    record::Signed,
    wire::ControlPart,
};

impl Federation {
    pub(crate) async fn verified_history(&self, peer: &str) -> anyhow::Result<Vec<ServerKey>> {
        let doc = self
            .peers
            .get(peer)
            .await
            .map_err(|_| anyhow::anyhow!("Unavailable peer keys"))?;
        self.db.control_keys(peer, &doc.info).await
    }
}

pub(super) async fn send(state: &AppState, hub: &str, seq: i64, tx: &OutTx) -> anyhow::Result<()> {
    let Some((header, body)) = state.db.read_control(seq, hub).await? else {
        return Ok(());
    };
    ensure!(
        !body.is_empty() && body.len() <= MAX_FRAME,
        "Invalid control length"
    );
    for (index, chunk) in body.chunks(TREE_PART).enumerate() {
        let part = ControlPart {
            header: header.clone(),
            length: body.len().try_into()?,
            index: index.try_into()?,
            bytes: chunk.to_vec(),
        };
        let text = serde_json::to_string(&LinkFrame::ControlPart { part })?;
        ensure!(
            text.len() <= MAX_FRAME && tx.send(Outbound::Text(text)).is_ok(),
            "Control queue full"
        );
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Incoming(Option<(Signed<Delivery>, u32, Vec<u8>)>);

impl Incoming {
    fn take(&mut self, part: ControlPart) -> anyhow::Result<Option<(Signed<Delivery>, Vec<u8>)>> {
        let prior = self.0.take();
        ensure!(part.valid(), "Invalid control part");
        let mut body = if part.index == 0 {
            Vec::new()
        } else {
            let (header, total, bytes) = prior.context("Missing part")?;
            ensure!(
                header == part.header
                    && total == part.length
                    && bytes.len() == usize::from(part.index) * TREE_PART,
                "Unrelated control part"
            );
            bytes
        };
        body.extend_from_slice(&part.bytes);
        if body.len() == part.length as usize {
            return Ok(Some((part.header, body)));
        }
        self.0 = Some((part.header, part.length, body));
        Ok(None)
    }

    pub(super) async fn receive(
        &mut self,
        state: &AppState,
        federation: &Federation,
        origin: &str,
        part: ControlPart,
        tx: &OutTx,
    ) -> anyhow::Result<()> {
        let Some((header, body)) = self.take(part)? else {
            return Ok(());
        };
        let keys = federation.verified_history(origin).await?;
        let stored = state
            .db
            .store_control(&state.config, origin, &keys, &header, &body)
            .await?;
        {
            let mut rooms = state.rooms.lock();
            rooms.stop_paused();
            for room in stored.ended {
                rooms.detach(&room);
            }
        }
        crate::db::deliver_notices(state, stored.messages);
        let frame = LinkFrame::ControlReceipt {
            receipt: stored.receipt,
        };
        let _ = tx.send(Outbound::Text(serde_json::to_string(&frame)?));
        // The periodic sweep recovers a missed publication. A live
        // committer should hear about the hold at acceptance.
        for room in stored.affected {
            if state.rooms.lock().has_anyone(&room) {
                let _guard = state.room_locks.lock(&room).await;
                if crate::rooms::nomination::publish(state, &room, crate::history::now(), false)
                    .await
                    .is_err()
                {
                    tracing::warn!("Could not announce a remote membership change.");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_proto::{
        binding::Id,
        control::{Issuance, settlement::Purpose},
    };
    #[test]
    fn a_link_never_combines_parts_from_two_control_deliveries() {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
        let bytes = vec![1; TREE_PART + 1];
        let header = Signed::sign(
            &Delivery {
                issuer: Issuance {
                    domain: "example.org".into(),
                    generation: 1,
                    key: "test".into(),
                    at: 1,
                },
                destination: "hermod.test".into(),
                purpose: Purpose::Devices,
                id: Id::fresh(),
                body: Delivery::body(&bytes),
            },
            &signer,
        )
        .unwrap();
        let first = ControlPart {
            header: header.clone(),
            length: bytes.len() as u32,
            index: 0,
            bytes: bytes[..TREE_PART].to_vec(),
        };
        let last = ControlPart {
            header,
            length: first.length,
            index: 1,
            bytes: vec![1],
        };
        let mut stream = Incoming::default();
        assert!(stream.take(last.clone()).is_err());
        assert!(stream.take(first.clone()).unwrap().is_none());
        let mut wrong = last.header.open(signer.verifying_key().as_bytes()).unwrap();
        wrong.id = Id::fresh();
        let mixed = ControlPart {
            header: Signed::sign(&wrong, &signer).unwrap(),
            ..last.clone()
        };
        assert!(stream.take(mixed).is_err());
        assert!(stream.take(last.clone()).is_err());
        assert!(stream.take(first.clone()).unwrap().is_none());
        let over = ControlPart {
            length: MAX_FRAME as u32 + 1,
            ..first.clone()
        };
        assert!(stream.take(over).is_err());
        assert!(stream.take(first).unwrap().is_none());
        assert_eq!(stream.take(last).unwrap().unwrap().1, bytes);
    }
}
