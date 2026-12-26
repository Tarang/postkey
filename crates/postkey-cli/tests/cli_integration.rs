use clap::Parser;
use postkey_cli::{run_cli, Cli, AGENT_HELP_TEXT};
use postkey_types::CliExitCode;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockReply {
    status: u16,
    body: String,
}

/// Spawn a minimal local HTTP/1.1 mock Worker server that records incoming requests
/// and responds with queued `MockReply` responses.
async fn spawn_mock_worker(
    replies: Vec<MockReply>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let rec_clone = recorded.clone();
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let rec = rec_clone.clone();
            let q = queue.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                rec.lock().unwrap().push(req_str);
                let reply = q.lock().unwrap().pop_front().unwrap_or(MockReply {
                    status: 500,
                    body: r#"{"error":{"code":"NO_MOCK","message":"unexpected call"}}"#.into(),
                });
                let resp = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reply.body.len(),
                    reply.body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

#[tokio::test]
async fn agent_help_is_concise_and_exits_0() {
    let cli = Cli::try_parse_from(["postkey", "--agent-help"]).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(cli, &mut out, &mut err).await;
    assert_eq!(code, CliExitCode::Ok);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text, AGENT_HELP_TEXT);
    assert!(text.lines().count() <= 24, "agent-help should be ~20 lines");
    assert!(text.contains("16=SUBMISSION_UNKNOWN"));
    assert!(err.is_empty());
}

#[test]
fn cli_usage_error_exits_2_and_zero_signer_dep() {
    let err = Cli::try_parse_from(["postkey", "--unknown-flag"]).unwrap_err();
    assert_eq!(err.exit_code(), 2);

    // Enforce privilege separation: postkey-cli Cargo.toml MUST NOT depend on postkey-signer!
    let cargo_toml = include_str!("../Cargo.toml");
    assert!(
        !cargo_toml.contains("postkey-signer"),
        "SECURITY VIOLATION: postkey-cli MUST have ZERO dependency on postkey-signer!"
    );

    // Reject plaintext HTTP prefix bypasses, embedded creds, query strings, and fragments!
    assert!(postkey_cli::WorkerClient::new("http://localhost.evil.com".into(), "tok".into()).is_err());
    assert!(postkey_cli::WorkerClient::new("http://127.0.0.1.attacker.io".into(), "tok".into()).is_err());
    assert!(postkey_cli::WorkerClient::new("http://user:pass@localhost:8787".into(), "tok".into()).is_err());
    assert!(postkey_cli::WorkerClient::new("https://postkey.example.workers.dev?foo=bar".into(), "tok".into()).is_err());
    assert!(postkey_cli::WorkerClient::new("https://postkey.example.workers.dev#frag".into(), "tok".into()).is_err());
    assert!(postkey_cli::WorkerClient::new("http://127.0.0.1:8787".into(), "tok".into()).is_ok());
    assert!(postkey_cli::WorkerClient::new("https://postkey.example.workers.dev".into(), "tok".into()).is_ok());
}

#[tokio::test]
async fn cli_rejects_url_path_traversal_in_approval_id_and_inspect_target() {
    let client = postkey_cli::WorkerClient::new("http://127.0.0.1:1".into(), "tok".into()).unwrap();
    assert!(client.get_approval("../device/freeze").await.is_err());
    assert!(client.cancel_approval("a_1?x=1", "k1").await.is_err());
    assert!(client.inspect("base", "../../etc/passwd").await.is_err());
}

#[tokio::test]
async fn cli_sends_idempotency_key_strict_json_stdout_and_maps_all_exit_codes() {
    std::env::set_var("POSTKEY_TOKEN", "pk_scoped_test_token");

    // 1. Test `send --wait --json` returning SUBMISSION_UNKNOWN -> MUST exit 16!
    let quote_body = serde_json::json!({
        "quote_id": "q_01K",
        "action": "transfer",
        "chain": "base-sepolia",
        "chain_id": 84532,
        "pocket_address": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
        "intent": {
            "kind": "native_transfer",
            "chain_id": 84532,
            "recipient": "0x1111111111111111111111111111111111111111",
            "amount_atomic": "1000000000000000",
            "max_total_fee_native_atomic": "5000000000000"
        },
        "amount_in": "0.001",
        "amount_in_atomic": "1000000000000000",
        "estimated_fee_native": "0.000005",
        "estimated_fee_native_atomic": "5000000000000",
        "estimated_fee_usd": "0.02",
        "max_total_fee_native_atomic": "5000000000000",
        "expires_at": 1800000000,
        "expires_in": 60,
        "warnings": [],
        "execution_payload_hash": "0xabc"
    })
    .to_string();

    let pending_body = serde_json::json!({
        "approval_id": "a_01K",
        "quote_id": "q_01K",
        "request_code": "74-FOX-BLUE",
        "state": "PENDING_APPROVAL",
        "chain": "base-sepolia",
        "chain_id": 84532,
        "action": "transfer",
        "poll_after_ms": 200,
        "expires_at": 1800000000
    })
    .to_string();

    let unknown_body = serde_json::json!({
        "approval_id": "a_01K",
        "quote_id": "q_01K",
        "request_code": "74-FOX-BLUE",
        "state": "SUBMISSION_UNKNOWN",
        "chain": "base-sepolia",
        "chain_id": 84532,
        "action": "transfer",
        "poll_after_ms": 200,
        "expires_at": 1800000000
    })
    .to_string();

    let (url, recorded) = spawn_mock_worker(vec![
        MockReply { status: 200, body: quote_body },
        MockReply { status: 200, body: pending_body },
        MockReply { status: 200, body: unknown_body },
    ])
    .await;

    let cli = Cli::try_parse_from([
        "postkey",
        "--json",
        "--worker-url",
        &url,
        "send",
        "0.001",
        "ETH",
        "0x1111111111111111111111111111111111111111",
        "--chain",
        "base-sepolia",
        "--wait",
        "--idempotency-key",
        "idem-fixed-123",
    ])
    .unwrap();

    let mut out = Vec::new();
    let mut err = Vec::new();
    let exit = run_cli(cli, &mut out, &mut err).await;
    assert_eq!(exit.code(), 16, "SUBMISSION_UNKNOWN MUST return exit code 16!");

    // Verify stdout is STRICTLY valid JSON (diagnostics went to stderr!)
    let stdout_str = String::from_utf8(out).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&stdout_str).expect("stdout must be strict JSON");
    assert_eq!(parsed["state"], "SUBMISSION_UNKNOWN");
    assert!(!err.is_empty(), "status progress diagnostics should go to stderr");

    // Verify mandatory Idempotency-Key & Bearer auth headers were sent on POST /v1/quotes & POST /v1/approvals
    let reqs = recorded.lock().unwrap().clone();
    assert_eq!(reqs.len(), 3);
    assert!(reqs[0].to_ascii_lowercase().contains("idempotency-key: idem-fixed-123:quote"));
    assert!(reqs[0].to_ascii_lowercase().contains("authorization: bearer pk_scoped_test_token"));
    assert!(reqs[1].to_ascii_lowercase().contains("idempotency-key: idem-fixed-123:approval"));

    // 2. Test EVERY error & approval state exit code (10, 11, 12, 13, 14, 15, 17, 18)
    let state_cases = [
        ("REJECTED", 10),
        ("EXPIRED_UNSIGNED", 11),
        ("PENDING_APPROVAL", 14),
        ("REVERTED", 15),
        ("CONFIRMED", 0),
    ];
    for (state, expected_code) in state_cases {
        let body = serde_json::json!({
            "approval_id": "a_case",
            "quote_id": "q_case",
            "request_code": "11-CAT-RED",
            "state": state,
            "chain": "base",
            "chain_id": 8453,
            "action": "transfer",
            "poll_after_ms": 500,
            "expires_at": 1800000000
        })
        .to_string();
        let (u, _) = spawn_mock_worker(vec![MockReply { status: 200, body }]).await;
        let c = Cli::try_parse_from(["postkey", "--json", "--worker-url", &u, "status", "a_case"]).unwrap();
        let mut o = Vec::new();
        let mut e = Vec::new();
        let res = run_cli(c, &mut o, &mut e).await;
        assert_eq!(res.code(), expected_code, "state {state} expected exit {expected_code}");
    }

    let worker_err_cases = [
        (403, "POLICY_BLOCKED", 12),
        (423, "WALLET_FROZEN", 13),
        (401, "AUTH_REQUIRED", 17),
        (400, "UNSUPPORTED_OPERATION", 18),
        (500, "INTERNAL_ERROR", 1),
    ];
    for (http_status, err_code, expected_exit) in worker_err_cases {
        let body = serde_json::json!({
            "error": { "code": err_code, "message": "test error" }
        })
        .to_string();
        let (u, _) = spawn_mock_worker(vec![MockReply { status: http_status, body }]).await;
        let c = Cli::try_parse_from(["postkey", "--json", "--worker-url", &u, "balance"]).unwrap();
        let mut o = Vec::new();
        let mut e = Vec::new();
        let res = run_cli(c, &mut o, &mut e).await;
        assert_eq!(res.code(), expected_exit, "error {err_code} expected exit {expected_exit}");
        let parsed_err: serde_json::Value = serde_json::from_str(&String::from_utf8(o).unwrap()).unwrap();
        assert_eq!(parsed_err["error"]["exit_code"], expected_exit);
    }
}

#[tokio::test]
async fn cli_parses_live_worker_inspect_enum_and_unpaired_portfolio_usd_estimate() {
    std::env::set_var("POSTKEY_TOKEN", "pk_scoped_test_token");

    // 1. Live Worker `GET /v1/inspect/:chain/:target` emits string enum `contract_verified` + `recipient_status`
    let inspect_str_body = serde_json::json!({
        "chain": "base-sepolia",
        "chain_id": 84532,
        "target": "0x1111111111111111111111111111111111111111",
        "recipient_type": "unknown",
        "recipient_status": "NEW_RECIPIENT",
        "in_address_book": false,
        "is_external_vault": false,
        "is_self_pocket": false,
        "contract_verified": "unknown",
        "warnings": ["INSPECT_PROVIDER_UNAVAILABLE", "NEW_RECIPIENT"]
    })
    .to_string();
    // Backwards-compatible bool `contract_verified` also parses cleanly
    let inspect_bool_body = serde_json::json!({
        "chain": "base",
        "chain_id": 8453,
        "target": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "recipient_type": "contract",
        "in_address_book": false,
        "is_external_vault": false,
        "contract_verified": true,
        "warnings": []
    })
    .to_string();

    // 2. Live Worker `GET /v1/portfolio` returns null pocket fields when unpaired + `usd_estimate` on tokens
    let unpaired_portfolio_body = serde_json::json!({
        "pocket_id": null,
        "pocket_address": null,
        "pocket_mode": null,
        "frozen": false,
        "chains": [{
            "chain": "base-sepolia",
            "chain_id": 84532,
            "native": {
                "asset_id": "eip155:84532/slip44:60",
                "symbol": "ETH",
                "decimals": 18,
                "balance": "0",
                "balance_atomic": "0"
            },
            "tokens": [{
                "asset_id": "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                "symbol": "USDC",
                "decimals": 6,
                "balance": "12.50",
                "balance_atomic": "12500000",
                "usd_estimate": "12.50"
            }],
            "dust_token_count": 0,
            "unknown_token_count": 0,
            "warnings": ["INSPECT_PROVIDER_UNAVAILABLE"]
        }]
    })
    .to_string();

    let (u, _) = spawn_mock_worker(vec![
        MockReply { status: 200, body: inspect_str_body },
        MockReply { status: 200, body: inspect_bool_body },
        MockReply { status: 200, body: unpaired_portfolio_body.clone() },
        MockReply { status: 200, body: unpaired_portfolio_body },
    ])
    .await;

    // Inspect string enum
    let cli1 = Cli::try_parse_from([
        "postkey", "--json", "--worker-url", &u,
        "inspect", "base-sepolia", "0x1111111111111111111111111111111111111111",
    ]).unwrap();
    let (mut o1, mut e1) = (Vec::new(), Vec::new());
    assert_eq!(run_cli(cli1, &mut o1, &mut e1).await, CliExitCode::Ok);
    let v1: serde_json::Value = serde_json::from_slice(&o1).unwrap();
    assert_eq!(v1["contract_verified"], "unknown");
    assert_eq!(v1["recipient_status"], "NEW_RECIPIENT");

    // Inspect boolean compat
    let cli2 = Cli::try_parse_from([
        "postkey", "--json", "--worker-url", &u,
        "inspect", "base", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    ]).unwrap();
    let (mut o2, mut e2) = (Vec::new(), Vec::new());
    assert_eq!(run_cli(cli2, &mut o2, &mut e2).await, CliExitCode::Ok);
    let v2: serde_json::Value = serde_json::from_slice(&o2).unwrap();
    assert_eq!(v2["contract_verified"], "verified");

    // Unpaired portfolio JSON mode (usd_estimate -> usd_value)
    let cli3 = Cli::try_parse_from(["postkey", "--json", "--worker-url", &u, "balance"]).unwrap();
    let (mut o3, mut e3) = (Vec::new(), Vec::new());
    assert_eq!(run_cli(cli3, &mut o3, &mut e3).await, CliExitCode::Ok);
    let v3: serde_json::Value = serde_json::from_slice(&o3).unwrap();
    assert!(v3["pocket_address"].is_null());
    assert_eq!(v3["chains"][0]["tokens"][0]["usd_value"], "12.50");

    // Unpaired portfolio human-readable mode displays "unpaired" cleanly
    let cli4 = Cli::try_parse_from(["postkey", "--worker-url", &u, "balance"]).unwrap();
    let (mut o4, mut e4) = (Vec::new(), Vec::new());
    assert_eq!(run_cli(cli4, &mut o4, &mut e4).await, CliExitCode::Ok);
    let text4 = String::from_utf8(o4).unwrap();
    assert!(text4.contains("Pocket unpaired (unpaired) frozen=false"));
    assert!(text4.contains("~$12.50"));
}

#[tokio::test]
async fn cli_wait_retries_transient_503_and_rejects_redirects_and_auth_immediately() {
    std::env::set_var("POSTKEY_TOKEN", "pk_scoped_test_token");

    // 1. `--wait` recovers from a transient 503 and succeeds on the next poll (stdout remains pure JSON!)
    let confirmed_body = serde_json::json!({
        "approval_id": "a_retry",
        "quote_id": "q_retry",
        "request_code": "22-OWL-GOLD",
        "state": "CONFIRMED",
        "chain": "base-sepolia",
        "chain_id": 84532,
        "action": "transfer",
        "poll_after_ms": 200,
        "expires_at": 1800000000
    })
    .to_string();
    let (u, _) = spawn_mock_worker(vec![
        MockReply {
            status: 503,
            body: r#"{"error":{"code":"INTERNAL_ERROR","message":"temporary edge blip","retryable":true}}"#.into(),
        },
        MockReply {
            status: 200,
            body: confirmed_body,
        },
    ])
    .await;
    let cli = Cli::try_parse_from([
        "postkey", "--json", "--worker-url", &u, "status", "a_retry", "--wait", "--timeout-secs", "10",
    ])
    .unwrap();
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = run_cli(cli, &mut o, &mut e).await;
    assert_eq!(code, CliExitCode::Ok);
    let parsed: serde_json::Value = serde_json::from_slice(&o).unwrap();
    assert_eq!(parsed["state"], "CONFIRMED");
    assert!(String::from_utf8(e).unwrap().contains("retrying"));

    // 2. `--wait` fails IMMEDIATELY on 401 TOKEN_EXPIRED (exit 17, zero retry delay!)
    let (u2, _) = spawn_mock_worker(vec![MockReply {
        status: 401,
        body: r#"{"error":{"code":"TOKEN_EXPIRED","message":"expired"}}"#.into(),
    }])
    .await;
    let cli2 = Cli::try_parse_from([
        "postkey", "--json", "--worker-url", &u2, "status", "a_retry", "--wait", "--timeout-secs", "10",
    ])
    .unwrap();
    let (mut o2, mut e2) = (Vec::new(), Vec::new());
    assert_eq!(run_cli(cli2, &mut o2, &mut e2).await.code(), 17);

    // 3. HTTP 302 redirect returns REDIRECT_REJECTED cleanly
    let (u3, _) = spawn_mock_worker(vec![MockReply {
        status: 302,
        body: String::new(),
    }])
    .await;
    let cli3 = Cli::try_parse_from(["postkey", "--json", "--worker-url", &u3, "balance"]).unwrap();
    let (mut o3, mut e3) = (Vec::new(), Vec::new());
    assert_eq!(run_cli(cli3, &mut o3, &mut e3).await.code(), 1);
    let v3: serde_json::Value = serde_json::from_slice(&o3).unwrap();
    assert_eq!(v3["error"]["code"], "REDIRECT_REJECTED");
}
