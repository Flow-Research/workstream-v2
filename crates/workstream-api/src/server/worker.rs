//! Worker desk: public read hints and unsigned drafts only.
use super::*;
use axum::{extract::Path as Param, response::Html, Form, Json};
use workstream_core::{ActionType, FeePayer, FeeSpec, H256};
use workstream_crypto::signature::tx_message_hash;
use workstream_stf::{encode_payload, BundleAdmitPayload, SubmissionCreatePayload, TaskIdPayload};
use workstream_tx::TxBuilder;

pub(super) fn id(s: &str) -> Result<H256, StatusCode> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() != 64 {
        return Err(StatusCode::BAD_REQUEST);
    }
    H256::from_hex(s).map_err(|_| StatusCode::BAD_REQUEST)
}
#[derive(Deserialize)]
struct Draft {
    account: String,
    task: String,
    nonce: u64,
    action: String,
    content: String,
}
async fn preview<B: Backend>(
    State(s): State<Arc<ApiState<B>>>,
    Form(d): Form<Draft>,
) -> Result<impl IntoResponse, StatusCode> {
    let account = id(&d.account)?;
    let task = id(&d.task)?;
    let (kind, payload) = match d.action.as_str() {
        "claim" => (
            ActionType::TaskClaim,
            encode_payload(&TaskIdPayload { task }),
        ),
        "start" => (
            ActionType::TaskStart,
            encode_payload(&TaskIdPayload { task }),
        ),
        "bundle" => (
            ActionType::BundleAdmit,
            encode_payload(&BundleAdmitPayload {
                task,
                content_hash: id(&d.content)?,
            }),
        ),
        "submit" => (
            ActionType::SubmissionCreate,
            encode_payload(&SubmissionCreatePayload {
                task,
                content_hash: id(&d.content)?,
            }),
        ),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    unsigned(
        &s,
        account,
        d.nonce,
        kind,
        payload.map_err(|_| StatusCode::BAD_REQUEST)?,
    )
}

pub(super) fn unsigned<B: Backend>(
    s: &ApiState<B>,
    account: H256,
    nonce: u64,
    kind: ActionType,
    payload: Vec<u8>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let chain = s
        .backend
        .network()
        .parse()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let tx = TxBuilder::new()
        .chain_id(chain)
        .account(account)
        .nonce(0, nonce)
        .fee(FeeSpec {
            payer: FeePayer::Self_,
            asset_id: 0,
            max_fee: 1000,
        })
        .add_action(kind, payload)
        .build()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let digest = tx_message_hash(&tx).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(Json(
        serde_json::json!({"digest":digest.to_string(),"draft":serde_json::to_string(&tx).map_err(|_|StatusCode::BAD_REQUEST)?}),
    ))
}
async fn tasks<B: Backend>(
    State(s): State<Arc<ApiState<B>>>,
    Param(account): Param<String>,
) -> Result<impl IntoResponse, StatusCode> {
    id(&account)?;
    let rows = s
        .backend
        .lookup("worker", &account)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let (verified, indexed) = s.backend.heights().await;
    Ok(Json(
        serde_json::json!({"verified":verified,"indexed":indexed,"rows":rows}),
    ))
}
pub(super) fn routes<B: Backend>() -> Router<Arc<ApiState<B>>> {
    Router::new()
        .route("/worker", get(home::<B>))
        .route("/worker/tasks/{account}", get(tasks::<B>))
        .route("/worker/preview", post(preview::<B>))
        .route(
            "/worker.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    include_str!("worker.js"),
                )
            }),
        )
}
async fn home<B: Backend>(State(s): State<Arc<ApiState<B>>>) -> Html<String> {
    Html(include_str!("worker.html").replace("@NETWORK@", &explorer::text(&s.backend.network())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use tower::ServiceExt;
    use workstream_core::Transaction;

    #[derive(Clone)]
    struct WorkerBackend;
    #[async_trait::async_trait]
    impl Backend for WorkerBackend {
        fn network(&self) -> String {
            "1".into()
        }
        async fn heights(&self) -> (u64, u64) {
            (7, 6)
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
                proof_mode: crate::ProofMode::Simulated,
            })
        }
        async fn chain(&self) -> std::result::Result<crate::ChainData, crate::ApiErrorBody> {
            Ok(crate::ChainData {
                height: 7,
                state_root: "0x0".into(),
                da_ref: None,
                indexed_height: 6,
                lag: 1,
                stale: true,
                proof_mode: crate::ProofMode::Simulated,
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
                stale: true,
            })
        }
        async fn lookup(
            &self,
            kind: &str,
            key: &str,
        ) -> std::result::Result<Vec<(String, String)>, crate::ApiErrorBody> {
            assert_eq!(kind, "worker");
            Ok(vec![(key.to_string(), "task.claimed".into())])
        }
    }

    fn app() -> Router {
        let config = crate::server::ApiConfig {
            evidence: None,
            explorer: true,
            workspace_login: None,
            allowed_origins: vec!["https://app.example".into()],
            session_ttl: std::time::Duration::from_secs(300),
            max_body_bytes: 256 * 1024,
        };
        crate::server::router(crate::server::ApiState::new(WorkerBackend, config))
    }

    #[tokio::test]
    async fn worker_previews_cover_claim_start_bundle_and_submit() {
        let app = app();
        let account = "11".repeat(32);
        let task = "22".repeat(32);
        let content = "33".repeat(32);
        for (action, expected) in [
            ("claim", ActionType::TaskClaim),
            ("start", ActionType::TaskStart),
            ("bundle", ActionType::BundleAdmit),
            ("submit", ActionType::SubmissionCreate),
        ] {
            let form =
                format!("account={account}&task={task}&nonce=3&action={action}&content={content}");
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/worker/preview")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK, "{action}");
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let draft: Transaction =
                serde_json::from_str(value["draft"].as_str().unwrap()).unwrap();
            assert_eq!(draft.chain_id, 1);
            assert_eq!(draft.nonce.seq, 3);
            assert_eq!(draft.actions.len(), 1);
            assert_eq!(draft.actions[0].action_type, expected);
            assert_eq!(
                value["digest"].as_str().unwrap(),
                tx_message_hash(&draft).unwrap().to_string()
            );
            assert!(draft.signature.is_none() && draft.public_key.is_none());
        }
        // Unknown actions and malformed hashes fail closed.
        for form in [
            format!("account={account}&task={task}&nonce=3&action=drain&content={content}"),
            format!("account=zz&task={task}&nonce=3&action=claim&content={content}"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/worker/preview")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn worker_task_lookup_reports_verified_and_indexed_heights() {
        let app = app();
        let account = "11".repeat(32);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/worker/tasks/{account}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["verified"], 7);
        assert_eq!(value["indexed"], 6);
        assert_eq!(value["rows"][0][0], account);
        assert_eq!(value["rows"][0][1], "task.claimed");
    }
}
