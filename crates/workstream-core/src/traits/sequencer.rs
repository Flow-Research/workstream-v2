//! Sequencer API trait

use crate::{Error, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[async_trait]
pub trait SequencerApi: Send + Sync {
    /// Get the API version
    fn api_version(&self) -> u32 {
        1
    }

    /// Get minimum supported API version
    fn min_api_version(&self) -> u32 {
        1
    }

    /// Submit a transaction to the mempool
    async fn submit_tx(&self, req: SubmitTxRequest) -> Result<SubmitTxResponse>;

    /// Get mempool status
    async fn get_mempool_status(&self) -> Result<MempoolStatus>;

    /// Preview a candidate without draining transactions, publishing, or advancing the tip.
    ///
    /// Implementations must leave the tip, state, mempool contents and seen
    /// set exactly as they were, so repeated previews of identical inputs
    /// produce identical drafts. Production block building is privileged and
    /// is not part of this trait.
    async fn preview_block(&self, req: BuildBlockRequest) -> Result<BlockHeaderDraft>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitTxRequest {
    pub version: u32,
    pub api_version: u32,
    pub tx_bytes: Vec<u8>,
}

impl SubmitTxRequest {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(Error::Validation(format!(
                "unsupported dto version: {}",
                self.version
            )));
        }
        if self.api_version != 1 {
            return Err(Error::Validation(format!(
                "unsupported api version: {}",
                self.api_version
            )));
        }
        if self.tx_bytes.is_empty() {
            return Err(Error::Validation("tx_bytes cannot be empty".to_string()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitTxResponse {
    pub version: u32,
    pub api_version: u32,
    pub tx_hash: [u8; 32],
    pub status: TxStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TxStatus {
    Pending,
    Rejected(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MempoolStatus {
    pub version: u32,
    pub api_version: u32,
    pub pending_count: u64,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BuildBlockRequest {
    pub version: u32,
    pub api_version: u32,
    pub max_txs: Option<u32>,
}

impl BuildBlockRequest {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(Error::Validation(format!(
                "unsupported dto version: {}",
                self.version
            )));
        }
        if self.api_version != 1 {
            return Err(Error::Validation(format!(
                "unsupported api version: {}",
                self.api_version
            )));
        }
        Ok(())
    }
}

/// A preview of a candidate block. A draft is never published: producing one
/// leaves the tip, state, mempool and seen set unchanged, and `preview` is
/// always `true` so callers cannot mistake a draft for a produced block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockHeaderDraft {
    pub version: u32,
    pub api_version: u32,
    pub block_hash: [u8; 32],
    pub tx_count: u32,
    pub state_root: [u8; 32],
    pub preview: bool,
}
