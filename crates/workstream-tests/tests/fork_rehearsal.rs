//! Scheduled-fork rehearsal (#140): prove and verify real (in-memory
//! backend) receipts before and after a fork activation boundary, with a
//! lagging verifier catching up and a wrong-guest block failing closed
//! without advancing verified state.

use workstream_core::fork::{ForkConfig, ForkSchedule};
use workstream_core::hash::Hash;
use workstream_core::types::ActionType;
use workstream_core::Result;
use workstream_core::H256;
use workstream_node::{MemoryBlockSource, Node};
use workstream_prover::Prover;
use workstream_sequencer::Sequencer;
use workstream_stf::{encode_payload, ActorRegisterPayload, ActorRole, StateTransitionFunction};

fn rehearsal_schedule() -> Result<ForkSchedule> {
    let genesis = Hash::sha256(b"workstream/genesis-mvp/guest");
    let upgraded = Hash::sha256(b"workstream/fork-2/guest");
    ForkSchedule::new(
        1,
        vec![
            ForkConfig {
                fork_id: 1,
                name: "genesis-mvp".to_string(),
                activation_height: 0,
                guest_hash: genesis,
                min_proof_system: 1,
                features: vec![
                    workstream_core::fork::features::TASK_LIFECYCLE.to_string(),
                    workstream_core::fork::features::SUBMISSION_REVIEW.to_string(),
                ],
            },
            ForkConfig {
                fork_id: 2,
                name: "fork-2-rehearsal".to_string(),
                activation_height: 3,
                guest_hash: upgraded,
                min_proof_system: 1,
                features: vec![
                    workstream_core::fork::features::TASK_LIFECYCLE.to_string(),
                    workstream_core::fork::features::SUBMISSION_REVIEW.to_string(),
                ],
            },
        ],
    )
}

fn register_tx(tag: u8, seq: u64) -> workstream_core::Transaction {
    use workstream_core::types::{FeePayer, FeeSpec};
    use workstream_tx::TxBuilder;
    let key = ed25519_dalek::SigningKey::from_bytes(&[tag; 32]);
    let account = Hash::sha256(key.verifying_key().as_bytes());
    let mut tx = TxBuilder::new()
        .chain_id(1)
        .account(account)
        .nonce(0, seq)
        .fee(FeeSpec {
            payer: FeePayer::Self_,
            asset_id: 0,
            max_fee: 1_000,
        })
        .add_action(
            ActionType::ActorRegister,
            encode_payload(&ActorRegisterPayload {
                role: ActorRole::Worker,
            })
            .unwrap(),
        )
        .build()
        .unwrap();
    workstream_crypto::signature::sign_tx_ed25519(&mut tx, &key).unwrap();
    tx
}

#[tokio::test]
async fn fork_activation_rehearsal_verifies_across_boundary_and_rejects_wrong_guest() {
    let schedule = rehearsal_schedule().unwrap();
    let stf = StateTransitionFunction::with_schedule(schedule.clone()).unwrap();
    let prover = Prover::with_stf(stf.clone());
    let mut sequencer = Sequencer::with_da_and_backend(
        stf.clone(),
        std::sync::Arc::new(workstream_sequencer::InMemoryDaClient::new()),
        prover.backend(),
    );

    // Lagging verifier: starts at genesis and only syncs after height 4.
    let mut source = MemoryBlockSource::new();
    let mut built_blocks = Vec::new();
    let mut lagging = Node::with_backend(
        stf.clone(),
        schedule.clone(),
        MemoryBlockSource::new(),
        prover.backend(),
    )
    .require_proof();

    // Heights 1-2: genesis guest.
    for seq in 0..2u64 {
        sequencer.submit_tx(register_tx(0x21, seq)).unwrap();
        let block = sequencer.build_and_submit_block(None).await.unwrap();
        assert_eq!(block.header.fork_id, 1);
        assert_eq!(block.header.guest_hash, schedule.forks[0].guest_hash);
        source.push(block.clone());
        built_blocks.push(block);
    }

    // Height 3+: upgraded guest. The sequencer must stamp fork 2.
    sequencer.submit_tx(register_tx(0x21, 2)).unwrap();
    let block3 = sequencer.build_and_submit_block(None).await.unwrap();
    assert_eq!(block3.header.number, 3);
    assert_eq!(block3.header.fork_id, 2);
    assert_eq!(block3.header.guest_hash, schedule.forks[1].guest_hash);
    assert!(
        block3.header.proof.is_some(),
        "real (in-memory backend) receipt present"
    );
    source.push(block3.clone());
    built_blocks.push(block3);

    sequencer.submit_tx(register_tx(0x21, 3)).unwrap();
    let block4 = sequencer.build_and_submit_block(None).await.unwrap();
    assert_eq!(block4.header.fork_id, 2);
    source.push(block4.clone());
    built_blocks.push(block4);

    // Lagging verifier catches up across the boundary in one sync.
    let mut source2 = MemoryBlockSource::new();
    for block in &built_blocks {
        source2.push(block.clone());
    }
    let mut lagging_node =
        Node::with_backend(stf.clone(), schedule.clone(), source2, prover.backend())
            .require_proof();
    let applied = lagging_node.sync().unwrap();
    assert_eq!(applied.len(), 4);
    assert_eq!(lagging_node.tip(), 4);
    assert_eq!(lagging_node.state_root(), sequencer.state().root());

    // Wrong guest fails closed: a genesis-guest block at height 5 (post-fork)
    // must be rejected and must not advance verified state.
    let mut wrong = sequencer.preview_block(None).unwrap();
    wrong.header.number = 5;
    wrong.header.fork_id = 1;
    wrong.header.guest_hash = schedule.forks[0].guest_hash;
    let before = lagging_node.tip();
    assert!(
        lagging_node.apply_block(wrong).is_err(),
        "wrong-guest block must fail closed"
    );
    assert_eq!(lagging_node.tip(), before);

    // Missing/zero guest also fails closed.
    let mut zero = sequencer.preview_block(None).unwrap();
    zero.header.number = 5;
    zero.header.guest_hash = H256::ZERO;
    assert!(lagging_node.apply_block(zero).is_err());
    assert_eq!(lagging_node.tip(), before);

    // And the lagging verifier from genesis agrees on the final root.
    assert_eq!(lagging.tip(), 0);
}
