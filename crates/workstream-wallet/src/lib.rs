//! Single-key Ed25519 wallet. Store the age-encrypted backup and the age
//! recovery identity separately. Sequence numbers are supplied by the caller:
//! mempool admission is not confirmation that a nonce was consumed.

pub use age::x25519::{Identity as RecoveryKey, Recipient as RecoveryRecipient};
use ed25519_dalek::SigningKey;
use workstream_core::traits::sequencer::{SequencerApi, SubmitTxRequest, TxStatus};
use workstream_core::{AccountId, Action, Error, FeeSpec, Hash, Result, Transaction, H256};
use workstream_crypto::signature::{sign_tx_ed25519, tx_message_hash};
use workstream_tx::{tx_hash, TxBuilder, TxValidator};
use zeroize::Zeroizing;

pub struct Wallet {
    key: SigningKey,
    chain_id: u64,
}

impl Wallet {
    pub fn generate(chain_id: u64) -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *seed).map_err(|e| Error::Crypto(e.to_string()))?;
        Self::from_seed(chain_id, *seed)
    }

    /// Reconstruct a wallet from a 32-byte seed (e.g. a decrypted backup).
    /// Deterministic: the same seed always yields the same account, which
    /// is what the cross-language signing vectors pin down (#131).
    pub fn from_seed(chain_id: u64, seed: [u8; 32]) -> Result<Self> {
        Ok(Self {
            key: SigningKey::from_bytes(&seed),
            chain_id,
        })
    }

    /// Encrypt a backup for storage by the caller. No plaintext export API.
    pub fn backup(&self, recipient: &RecoveryRecipient) -> Result<Vec<u8>> {
        age::encrypt(recipient, self.key.as_bytes())
            .map_err(|_| Error::Crypto("wallet backup failed".into()))
    }

    /// Restore a trusted, locally stored backup for the selected chain.
    pub fn restore(chain_id: u64, backup: &[u8], recovery: &RecoveryKey) -> Result<Self> {
        if backup.len() > 4096 {
            return Err(Error::Validation("oversized wallet backup".into()));
        }
        let seed = Zeroizing::new(
            age::decrypt(recovery, backup)
                .map_err(|_| Error::Crypto("cannot decrypt wallet backup".into()))?,
        );
        let key = SigningKey::from_bytes(
            seed.as_slice()
                .try_into()
                .map_err(|_| Error::Crypto("invalid wallet seed".into()))?,
        );
        Ok(Self { key, chain_id })
    }

    pub fn account(&self) -> AccountId {
        Hash::sha256(self.key.verifying_key().as_bytes())
    }

    /// Sign exactly the unsigned draft reviewed by the operator. Never rewrite
    /// its network, account, fee, nonce lane, auth bytes or action list.
    pub fn sign_reviewed(&self, mut draft: Transaction, approved: H256) -> Result<Transaction> {
        if draft.signature.is_some() || draft.public_key.is_some() {
            return Err(Error::Validation("expected unsigned draft".into()));
        }
        if draft.chain_id != self.chain_id || draft.account != self.account() {
            return Err(Error::Unauthorized(
                "draft network or account mismatch".into(),
            ));
        }
        if tx_message_hash(&draft)? != approved {
            return Err(Error::Validation(
                "draft differs from approved preview".into(),
            ));
        }
        sign_tx_ed25519(&mut draft, &self.key)?;
        TxValidator::new().validate(&draft)?;
        Ok(draft)
    }

    /// Build the unsigned draft for review (network, account, nonce lane,
    /// fee and actions are fixed here and cannot be rewritten at signing).
    pub fn unsigned_draft(
        &self,
        seq: u64,
        fee: FeeSpec,
        actions: impl IntoIterator<Item = (workstream_core::ActionType, Vec<u8>)>,
    ) -> Result<Transaction> {
        let mut builder = TxBuilder::new()
            .chain_id(self.chain_id)
            .account(self.account())
            .nonce(0, seq)
            .fee(fee);
        for (action_type, payload) in actions {
            builder = builder.add_action(action_type, payload);
        }
        builder.build()
    }

    /// Build and sign one or more actions for this wallet's default nonce lane.
    pub fn sign(
        &self,
        seq: u64,
        fee: FeeSpec,
        actions: impl IntoIterator<Item = Action>,
    ) -> Result<Transaction> {
        let pairs = actions
            .into_iter()
            .map(|a| (a.action_type, a.payload))
            .collect::<Vec<_>>();
        let mut tx = self.unsigned_draft(seq, fee, pairs)?;
        sign_tx_ed25519(&mut tx, &self.key)?;
        TxValidator::new().validate(&tx)?;
        Ok(tx)
    }

    /// Submit a previously signed transaction without changing it on retry.
    /// Returns the canonical hash only for a matching admission acknowledgement.
    pub async fn submit(&self, api: &dyn SequencerApi, tx: &Transaction) -> Result<H256> {
        if tx.chain_id != self.chain_id
            || tx.account != self.account()
            || tx.public_key.as_deref() != Some(self.key.verifying_key().as_bytes().as_slice())
        {
            return Err(Error::Validation(
                "transaction does not belong to this wallet and chain".into(),
            ));
        }
        TxValidator::new().validate(tx)?;
        let expected = tx_hash(tx)?;
        let response = api
            .submit_tx(SubmitTxRequest {
                version: 1,
                api_version: 1,
                tx_bytes: serde_json::to_vec(tx)
                    .map_err(|e| Error::Serialization(e.to_string()))?,
            })
            .await?;
        if response.version != 1 || response.api_version != 1 {
            return Err(Error::VersionMismatch(
                "unsupported submission response".into(),
            ));
        }
        if let TxStatus::Rejected(reason) = response.status {
            return Err(Error::Transaction(reason));
        }
        if response.tx_hash != *expected.as_bytes() {
            return Err(Error::Validation(
                "sequencer acknowledged a different transaction".into(),
            ));
        }
        Ok(expected)
    }
}
