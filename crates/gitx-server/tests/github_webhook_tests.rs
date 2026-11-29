use gitx_crypto::Principal;
use gitx_git_bridge::sign_github_webhook_payload;
use gitx_server::{
    AppState, GitHubWebhookAck, GitHubWebhookEventsResponse, ServerConfig, serve_with_state,
};
use reqwest::{Client, StatusCode};
use serde_json::json;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

#[tokio::test]
async fn server_verifies_github_webhook_hmac_signatures_and_records_events() {
    let tmp = TempDir::new().unwrap();
    let secret = b"super-secret-webhook-key";
    let config = ServerConfig::new(tmp.path())
        .with_token("admin-tok", Principal::user("admin").with_roles(["admin"]))
        .with_github_webhook_secret(secret.to_vec());

    let state = Arc::new(AppState::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    tokio::spawn(async move {
        let _ = serve_with_state(listener, state).await;
    });

    let client = Client::new();
    let payload = serde_json::to_vec(&json!({
        "action": "opened",
        "repository": { "full_name": "acme/gitx" },
        "pull_request": {
            "number": 42,
            "head": {
                "ref": "gitx/feat-1",
                "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
        }
    }))
    .unwrap();

    // 1. Missing signature MUST be rejected with 401.
    let resp_missing = client
        .post(format!("{base}/v1/webhooks/github"))
        .header("X-GitHub-Event", "pull_request")
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp_missing.status(), StatusCode::UNAUTHORIZED);

    // 2. Invalid signature MUST be rejected with 401.
    let resp_bad = client
        .post(format!("{base}/v1/webhooks/github"))
        .header("X-GitHub-Event", "pull_request")
        .header(
            "X-Hub-Signature-256",
            "sha256=0000000000000000000000000000000000000000000000000000000000000000",
        )
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid HMAC-SHA256 signature succeeds and records event.
    let sig = sign_github_webhook_payload(secret, &payload);
    let resp_ok = client
        .post(format!("{base}/v1/webhooks/github"))
        .header("X-GitHub-Event", "pull_request")
        .header("X-GitHub-Delivery", "delivery-123")
        .header("X-Hub-Signature-256", sig)
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let ack: GitHubWebhookAck = resp_ok.json().await.unwrap();
    assert!(ack.ok);
    assert!(ack.signature_verified);
    assert_eq!(ack.event, "pull_request");
    assert_eq!(ack.repository.as_deref(), Some("acme/gitx"));

    // 4. Anonymous caller cannot inspect recorded events.
    let resp_anon = client
        .get(format!("{base}/v1/webhooks/github/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_anon.status(), StatusCode::UNAUTHORIZED);

    // 5. Authenticated caller sees the verified event.
    let resp_list = client
        .get(format!("{base}/v1/webhooks/github/events"))
        .header("Authorization", "Bearer admin-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_list.status(), StatusCode::OK);
    let list: GitHubWebhookEventsResponse = resp_list.json().await.unwrap();
    assert_eq!(list.events.len(), 1);
    assert_eq!(list.events[0].delivery_id.as_deref(), Some("delivery-123"));
    assert_eq!(list.events[0].pull_request_number, Some(42));
    assert_eq!(list.events[0].git_ref.as_deref(), Some("gitx/feat-1"));
    assert!(list.events[0].signature_verified);
}
