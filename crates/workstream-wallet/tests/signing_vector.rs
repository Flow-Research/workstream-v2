//! Cross-language signing vector (issue #131): the checked-in
//! `testdata/signing-vector.json` pins the exact bytes any conforming
//! signer (Rust wallet, browser extension vault) must produce for the
//! fixed seed — account derivation, unsigned draft, approval digest,
//! signed transaction and its hash. Regenerate with
//! `cargo run -p workstream-wallet --example dump_signing_vector`.
use workstream_core::types::{ActionType, FeePayer, FeeSpec, Transaction};
use workstream_crypto::signature::tx_message_hash;
use workstream_stf::{encode_payload, ActorRegisterPayload, ActorRole};
use workstream_tx::tx_hash;
use workstream_wallet::Wallet;

fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!("../testdata/signing-vector.json")).unwrap()
}

#[test]
fn rust_wallet_matches_checked_in_signing_vector() {
    let v = vector();
    let chain_id = v["chain_id"].as_u64().unwrap();
    let wallet = Wallet::from_seed(chain_id, [0x11u8; 32]).unwrap();
    assert_eq!(wallet.account().to_string(), v["account"].as_str().unwrap());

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
    let expected_unsigned: Transaction = serde_json::from_value(v["unsigned_tx"].clone()).unwrap();
    assert_eq!(
        serde_json::to_vec(&unsigned).unwrap(),
        serde_json::to_vec(&expected_unsigned).unwrap(),
        "unsigned draft bytes must match the vector"
    );

    let approval_digest = tx_message_hash(&unsigned).unwrap().to_string();
    assert_eq!(approval_digest, v["approval_digest"].as_str().unwrap());

    let signed = wallet
        .sign_reviewed(unsigned, tx_message_hash(&expected_unsigned).unwrap())
        .unwrap();
    let expected_signed: Transaction = serde_json::from_value(v["signed_tx"].clone()).unwrap();
    assert_eq!(
        serde_json::to_vec(&signed).unwrap(),
        serde_json::to_vec(&expected_signed).unwrap(),
        "signed transaction bytes must match the vector"
    );
    assert_eq!(
        tx_hash(&signed).unwrap().to_string(),
        v["signed_tx_hash"].as_str().unwrap()
    );

    // A changed draft must not sign under the approved digest.
    let mut tampered = expected_unsigned.clone();
    tampered.fee.max_fee = 9_999;
    assert!(wallet
        .sign_reviewed(tampered, tx_message_hash(&expected_unsigned).unwrap())
        .is_err());
}
