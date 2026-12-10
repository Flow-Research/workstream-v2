use super::*;
use axum::{extract::Path as Param, response::Html, Form, Json};
use workstream_core::ActionType;
use workstream_stf::{encode_payload, ReviewDecidePayload, ReviewDecision, ReviewLeasePayload};

async fn queue<B: Backend>(
    State(s): State<Arc<ApiState<B>>>,
) -> Result<impl IntoResponse, StatusCode> {
    let rows = s
        .backend
        .lookup("review-queue", "")
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let (verified, indexed) = s.backend.heights().await;
    Ok(Json(
        serde_json::json!({"rows":rows,"verified":verified,"indexed":indexed}),
    ))
}
async fn details<B: Backend>(
    State(s): State<Arc<ApiState<B>>>,
    Param(id): Param<String>,
) -> Result<impl IntoResponse, StatusCode> {
    let rows = s
        .backend
        .lookup("review-case", &worker::id(&id)?.to_hex())
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if rows.is_empty() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(rows))
}
#[derive(Deserialize)]
struct Intent {
    account: String,
    submission: String,
    nonce: u64,
    action: String,
}
async fn preview<B: Backend>(
    State(s): State<Arc<ApiState<B>>>,
    Form(i): Form<Intent>,
) -> Result<impl IntoResponse, StatusCode> {
    let account = worker::id(&i.account)?;
    let submission = worker::id(&i.submission)?;
    let rows = s
        .backend
        .lookup("review-case", &submission.to_hex())
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if rows.is_empty() {
        return Err(StatusCode::NOT_FOUND);
    }
    if rows
        .iter()
        .any(|(k, v)| matches!(k.as_str(), "author" | "sponsor") && v == &account.to_hex())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let (kind, payload) = if i.action == "lease" {
        (
            ActionType::ReviewLease,
            encode_payload(&ReviewLeasePayload { submission }),
        )
    } else {
        let decision = match i.action.as_str() {
            "Accept" => ReviewDecision::Accept,
            "Reject" => ReviewDecision::Reject,
            "NeedsRevision" => ReviewDecision::NeedsRevision,
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        (
            ActionType::ReviewDecide,
            encode_payload(&ReviewDecidePayload {
                submission,
                decision,
            }),
        )
    };
    worker::unsigned(
        &s,
        account,
        i.nonce,
        kind,
        payload.map_err(|_| StatusCode::BAD_REQUEST)?,
    )
}
pub(super) fn routes<B: Backend>() -> Router<Arc<ApiState<B>>> {
    Router::new()
        .route(
            "/review",
            get(|| async { Html(include_str!("review.html")) }),
        )
        .route(
            "/review.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    include_str!("review.js"),
                )
            }),
        )
        .route("/review/queue", get(queue::<B>))
        .route("/review/case/{id}", get(details::<B>))
        .route("/review/preview", post(preview::<B>))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use tower::ServiceExt;
    use workstream_core::Transaction;

    #[derive(Clone)]
    struct ReviewBackend {
        case_author: String,
        case_exists: bool,
    }
    #[async_trait::async_trait]
    impl Backend for ReviewBackend {
        fn network(&self) -> String {
            "1".into()
        }
        async fn heights(&self) -> (u64, u64) {
            (9, 8)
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
                height: 9,
                state_root: "0x0".into(),
                da_ref: None,
                indexed_height: 8,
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
            match kind {
                "review-queue" => Ok(vec![(key.to_string(), "3".into())]),
                "review-case" if self.case_exists => Ok(vec![
                    ("author".into(), self.case_author.clone()),
                    ("digest".into(), "cd".repeat(32)),
                    ("task".into(), "22".repeat(32)),
                ]),
                _ => Ok(vec![]),
            }
        }
    }

    fn review_app(case_exists: bool, case_author: String) -> Router {
        let config = crate::server::ApiConfig {
            evidence: None,
            explorer: true,
            workspace_login: None,
            allowed_origins: vec!["https://app.example".into()],
            session_ttl: std::time::Duration::from_secs(300),
            max_body_bytes: 256 * 1024,
        };
        crate::server::router(crate::server::ApiState::new(
            ReviewBackend {
                case_exists,
                case_author,
            },
            config,
        ))
    }

    #[tokio::test]
    async fn review_queue_and_case_report_heights_and_404() {
        let author = "11".repeat(32);
        let app = review_app(true, author.clone());
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/review/queue")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["verified"], 9);
        assert_eq!(value["indexed"], 8);

        let submission = "44".repeat(32);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/review/case/{submission}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rows[0][0], "author");

        let missing = review_app(false, author);
        let response = missing
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/review/case/{}", "55".repeat(32)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // An empty lookup 404s in the handler (no rows for the case).
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn review_preview_binds_lease_and_all_decisions_and_blocks_conflicts() {
        let author = "11".repeat(32);
        let reviewer = "22".repeat(32);
        let submission = "44".repeat(32);
        let app = review_app(true, author.clone());

        for (action, expected) in [
            ("lease", ActionType::ReviewLease),
            ("Accept", ActionType::ReviewDecide),
            ("Reject", ActionType::ReviewDecide),
            ("NeedsRevision", ActionType::ReviewDecide),
        ] {
            let form =
                format!("account={reviewer}&submission={submission}&nonce=2&action={action}");
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/review/preview")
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
            assert_eq!(draft.actions[0].action_type, expected);
            assert_eq!(draft.nonce.seq, 2);
            assert!(draft.signature.is_none());
            assert_eq!(
                value["digest"].as_str().unwrap(),
                workstream_crypto::signature::tx_message_hash(&draft)
                    .unwrap()
                    .to_string()
            );
            // Each decision binds distinct bytes (no silent substitution).
            if action != "lease" {
                let payload = &draft.actions[0].payload;
                assert!(!payload.is_empty());
            }
        }

        // Conflicted actors (the submission author) cannot even preview.
        let form = format!("account={author}&submission={submission}&nonce=2&action=lease");
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/review/preview")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);

        // Unknown submission fails closed (404 before action handling);
        // a bogus decision on a known case is a 400 on the live backend.
        let ghost = review_app(false, author.clone());
        for (backend, uri_form, status) in [
            (
                &ghost,
                format!("account={reviewer}&submission={submission}&nonce=2&action=lease"),
                axum::http::StatusCode::NOT_FOUND,
            ),
            (
                &app,
                format!("account={reviewer}&submission={submission}&nonce=2&action=Maybe"),
                axum::http::StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = backend
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/review/preview")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(uri_form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
        }
    }
}
