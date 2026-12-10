//! Deterministic, public dev-chain fixture for the multi-process smoke test.
use workstream_core::{types::*, Hash};
use workstream_stf::{encode_payload, ActorRegisterPayload, ActorRole};
use workstream_tx::TxBuilder;

fn main() -> workstream_core::Result<()> {
    let argument = std::env::args().nth(1);
    // `account=<tag>`: distinct deterministic account per benchmark tx so
    // every submission is a fresh ActorRegister at nonce 0 (#143 load).
    let (key, nonce) = match argument.as_deref() {
        Some(value) if value.starts_with("account=") => {
            let tag: u16 = value[8..]
                .parse()
                .map_err(|_| workstream_core::Error::Validation("invalid account tag".into()))?;
            let mut seed = [11u8; 32];
            seed[0] = (tag & 0xff) as u8;
            seed[1] = (tag >> 8) as u8;
            (ed25519_dalek::SigningKey::from_bytes(&seed), 0)
        }
        Some("future-nonce") => (ed25519_dalek::SigningKey::from_bytes(&[11; 32]), 99),
        Some(value) if value.starts_with("nonce=") => (
            ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
            value[6..]
                .parse()
                .map_err(|_| workstream_core::Error::Validation("invalid fixture nonce".into()))?,
        ),
        _ => (ed25519_dalek::SigningKey::from_bytes(&[11; 32]), 0),
    };
    let mut tx = TxBuilder::new()
        .chain_id(1)
        .account(Hash::sha256(key.verifying_key().as_bytes()))
        .nonce(0, nonce)
        .add_action(
            ActionType::ActorRegister,
            encode_payload(&ActorRegisterPayload {
                role: ActorRole::Sponsor,
            })?,
        )
        .fee(FeeSpec {
            payer: FeePayer::Self_,
            asset_id: 0,
            max_fee: 1000,
        })
        .build()?;
    workstream_crypto::signature::sign_tx_ed25519(&mut tx, &key)?;
    println!("{}", serde_json::json!(tx));
    Ok(())
}
