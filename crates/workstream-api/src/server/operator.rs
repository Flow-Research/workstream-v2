//! Operator console (#141): read-only classification of chain health.
//!
//! Everything here is derived from backend read signals (heights, proof
//! mode, projection pages). The console performs no actions and holds no
//! credentials; privileged changes go through the writer/prover services
//! and are recorded in their own audit paths.
use super::explorer::text;
use super::*;
use crate::contract::ProofMode;
use axum::response::Html;

fn classify(verified: u64, indexed: u64, proof_mode: ProofMode) -> String {
    let lag = verified.saturating_sub(indexed);
    if lag > 2 {
        return format!("INDEX LAG: {lag} block(s) behind — check indexer/projection owner");
    }
    if verified == 0 {
        return "NO VERIFIED BLOCKS YET: waiting for first publication".into();
    }
    match proof_mode {
        ProofMode::Simulated => {
            format!("CHAIN HEALTHY (simulated proofs): verified {verified}, lag {lag}")
        }
        ProofMode::Real => format!("CHAIN HEALTHY: verified {verified}, lag {lag}"),
    }
}

async fn console<B: Backend>(State(s): State<Arc<ApiState<B>>>) -> Html<String> {
    let (verified, indexed) = s.backend.heights().await;
    let proof_mode = s.backend.proof_mode();
    let lag = verified.saturating_sub(indexed);
    let freshness = if verified == indexed {
        "Current"
    } else {
        "Stale"
    };
    let proof_badge = if proof_mode.real_receipts() {
        "Real zkVM proofs"
    } else {
        "Simulated proof (dev)"
    };
    let verdict = classify(verified, indexed, proof_mode);
    // Oldest queued receipts give the operator a job-age proxy without
    // exposing payloads (hashes + heights only).
    let queue_note = match s.backend.page("receipts", "", 1).await {
        Ok(page) => format!("{} receipt(s) visible in projection", page.items.len()),
        Err(_) => "projection unavailable".to_string(),
    };
    Html(format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Operator console · WorkStream</title><link rel="stylesheet" href="/explorer.css"><main><header>WORKSTREAM / OPERATOR CONSOLE</header><h1>Operator console</h1><aside>Verified height <b>{verified}</b> · Indexed height <b>{indexed}</b> · Lag <b>{lag}</b> · {freshness} · {proof_badge}</aside><section><h2>Classification</h2><p><strong>{verdict}</strong></p><p>{queue_note}</p></section><section><h2>Runbooks</h2><ul><li>Stalled writer: check <code>workstream_ready_blocked{{reason="publication_stalled"}}</code> and DA reachability (docs/observability.md).</li><li>Index lag: compare getStatus heights; rebuild with <code>workstream-reindex</code> (docs/projections.md).</li><li>Proof delay: proof queue age metric + worker health (docs/observability.md).</li><li>Fork issues: docs/fork-rehearsal.md (rollback vs forward recovery).</li></ul></section><footer><a href="/explorer">Explorer</a> · Read-only ops view — no actions are taken here</footer></main></html>"#,
        verdict = text(&verdict),
        queue_note = text(&queue_note),
    ))
}

pub(super) fn routes<B: Backend>() -> Router<Arc<ApiState<B>>> {
    Router::new().route("/operator", get(console::<B>))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use tower::ServiceExt;

    #[derive(Clone)]
    struct OpsBackend {
        verified: u64,
        indexed: u64,
    }
    #[async_trait::async_trait]
    impl Backend for OpsBackend {
        fn network(&self) -> String {
            "1".into()
        }
        fn proof_mode(&self) -> ProofMode {
            ProofMode::Simulated
        }
        async fn heights(&self) -> (u64, u64) {
            (self.verified, self.indexed)
        }
        async fn submit(
            &self,
            _request: crate::SubmitRequest,
        ) -> std::result::Result<crate::SubmitData, crate::ApiErrorBody> {
            Ok(crate::SubmitData {
                tx_hash: "0xabc".into(),
                status: "Pending".into(),
                height: None,
            })
        }
        async fn receipt(
            &self,
            tx_hash: &str,
        ) -> std::result::Result<crate::ReceiptData, crate::ApiErrorBody> {
            Ok(crate::ReceiptData {
                tx_hash: tx_hash.into(),
                status: "Pending".into(),
                height: Some(1),
                proof_mode: ProofMode::Simulated,
            })
        }
        async fn chain(&self) -> std::result::Result<crate::ChainData, crate::ApiErrorBody> {
            Ok(crate::ChainData {
                height: self.verified,
                state_root: "0x0".into(),
                da_ref: None,
                indexed_height: self.indexed,
                lag: self.verified.saturating_sub(self.indexed),
                stale: self.verified != self.indexed,
                proof_mode: ProofMode::Simulated,
            })
        }
        async fn page(
            &self,
            kind: &str,
            _cursor: &str,
            _limit: u64,
        ) -> std::result::Result<crate::PageData, crate::ApiErrorBody> {
            Ok(crate::PageData {
                kind: kind.into(),
                items: vec![],
                next_cursor: None,
                stale: self.verified != self.indexed,
            })
        }
        async fn lookup(
            &self,
            _kind: &str,
            _key: &str,
        ) -> std::result::Result<Vec<(String, String)>, crate::ApiErrorBody> {
            Ok(vec![])
        }
    }

    fn ops_app(verified: u64, indexed: u64) -> Router {
        let config = crate::server::ApiConfig {
            evidence: None,
            explorer: true,
            workspace_login: None,
            allowed_origins: vec!["https://app.example".into()],
            session_ttl: std::time::Duration::from_secs(300),
            max_body_bytes: 256 * 1024,
        };
        crate::server::router(crate::server::ApiState::new(
            OpsBackend { verified, indexed },
            config,
        ))
    }

    #[tokio::test]
    async fn operator_console_classifies_health_without_actions() {
        for (verified, indexed, needle) in [
            (5u64, 5u64, "CHAIN HEALTHY (simulated proofs)"),
            (5u64, 3u64, "INDEX LAG: 2"),
            (5u64, 1u64, "INDEX LAG: 4"),
            (0u64, 0u64, "NO VERIFIED BLOCKS YET"),
        ] {
            let expected = if verified == 5 && indexed == 3 {
                // lag == bound (2) is still healthy
                "CHAIN HEALTHY (simulated proofs): verified 5, lag 2"
            } else {
                needle
            };
            let app = ops_app(verified, indexed);
            let response = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/operator")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let html = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(html.contains(expected), "missing {expected}: {html}");
            assert!(html.contains("Verified height <b>"), "{html}");
            assert!(html.contains("Runbooks"), "{html}");
            // Read-only: no form/actions that could mutate state.
            assert!(!html.contains("<form"), "{html}");
        }
    }
}
