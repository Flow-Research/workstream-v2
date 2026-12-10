//! Emit the deterministic signing vector consumed by cross-language tests
//! (issue #131). Run with:
//! `cargo run -p workstream-wallet --example dump_signing_vector > testdata/signing-vector.json`
use workstream_core::types::{ActionType, FeePayer, FeeSpec};
use workstream_crypto::signature::tx_message_hash;
use workstream_stf::{encode_payload, ActorRegisterPayload, ActorRole};
use workstream_tx::tx_hash;
use workstream_wallet::{RecoveryKey, Wallet};

fn main() {
    let chain_id: u64 = 42;
    // Fixed test seed (32 bytes of 0x11) — vectors only, never real funds.
    let wallet = Wallet::from_seed(chain_id, [0x11u8; 32]).unwrap();
    let payload = encode_payload(&ActorRegisterPayload {
        role: ActorRole::Sponsor,
    })
    .unwrap();
    let unsigned = wallet
        .unsigned_draft(
            0,
            FeeSpec {
                payer: FeePayer::Self_,
                asset_id: 0,
                max_fee: 1_000,
            },
            [(ActionType::ActorRegister, payload)],
        )
        .unwrap();
    let approval_digest = tx_message_hash(&unsigned).unwrap();
    let signed = wallet
        .sign_reviewed(unsigned.clone(), approval_digest)
        .unwrap();

    // Backup/restore: fresh-environment restore yields the same account;
    // a wrong-chain restore is rejected.
    let recovery = RecoveryKey::generate();
    let backup = wallet.backup(&recovery.to_public()).unwrap();
    let restored = Wallet::restore(chain_id, &backup, &recovery).unwrap();
    assert_eq!(restored.account(), wallet.account());
    let resent = restored
        .sign_reviewed(unsigned.clone(), approval_digest)
        .unwrap();
    assert_eq!(tx_hash(&resent).unwrap(), tx_hash(&signed).unwrap());
    // Chain binding is checked at signing time, not restore time: the
    // restored wallet on another chain derives the same account but its
    // sign_reviewed rejects this chain's draft.
    let wrong_chain = Wallet::restore(7, &backup, &recovery).unwrap();
    assert_eq!(wrong_chain.account(), wallet.account());
    assert!(wrong_chain
        .sign_reviewed(unsigned.clone(), approval_digest)
        .is_err());

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "chain_id": chain_id,
            "seed_hex": "11".repeat(32),
            "account": wallet.account().to_string(),
            "unsigned_tx": serde_json::to_value(&unsigned).unwrap(),
            "approval_digest": approval_digest.to_string(),
            "signed_tx": serde_json::to_value(&signed).unwrap(),
            "signed_tx_hash": tx_hash(&signed).unwrap().to_string(),
            "backup_restores_same_account": true,
            "backup_resign_matches": true,
        }))
        .unwrap()
    );
}
