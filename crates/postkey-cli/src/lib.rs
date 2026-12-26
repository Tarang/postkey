//! `postkey` CLI library (ZERO private key handling; ZERO dependency on `postkey-signer`).
//!
//! Communicates exclusively with the non-custodial Postkey Coordinator Worker
//! via scoped Bearer tokens stored in the OS keychain.

use clap::{Parser, Subcommand};
use postkey_types::{
    ApprovalCreateRequest, ApprovalResponse, ApprovalState, ChainId, CliExitCode, InspectResponse,
    PortfolioResponse, QuoteRequest, QuoteResponse, WorkerErrorEnvelope,
};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use thiserror::Error;

pub const KEYRING_SERVICE: &str = "postkey-cli";
pub const KEYRING_ACCOUNT: &str = "bearer-token";

/// Concise ~20-line agent cheat sheet (~150 tokens) printed by `postkey --agent-help`.
pub const AGENT_HELP_TEXT: &str = "\
postkey — Phone-authorized crypto wallet CLI (no local spending keys; phone approves & signs)
Commands (add --json for machine JSON on stdout; diagnostics always go to stderr):
  postkey balance [--chain base|arbitrum|base-sepolia|arbitrum-sepolia] [--json]
  postkey inspect <chain> <0xAddress> [--json]
  postkey quote send <amount> <symbol> --chain <chain> --to <0xAddress> [--json]
  postkey quote swap <amount> <token_in> <token_out> --chain <chain> [--slippage-bps 50] [--json]
  postkey request <quote_id> [--reason \"...\"] [--idempotency-key <key>] [--json]
  postkey status <approval_id> [--wait] [--timeout-secs 120] [--json]
  postkey cancel <approval_id> [--json]
  postkey send <amount> <symbol> <0xAddress> --chain <chain> [--reason \"...\"] [--wait] [--json]
  postkey swap <amount> <in> <out> --chain <chain> [--slippage-bps 50] [--wait] [--json]
Rules:
  - Supported intents ONLY: transfer & swap (no arbitrary contract calls).
  - Mutating requests always send Idempotency-Key; pass --idempotency-key on retries.
  - Auth: run `postkey login` (OS keychain) or set POSTKEY_TOKEN & POSTKEY_WORKER_URL.
Exit codes:
  0=ok/confirmed  1=transport/err  2=cli-usage  10=rejected   11=expired_unsigned
  12=policy_blocked  13=frozen  14=pending/timeout  15=reverted
  16=SUBMISSION_UNKNOWN (DO NOT AUTO-RETRY! Poll `postkey status <id>` instead)
  17=auth_required   18=unsupported_operation
";

#[derive(Debug, Parser)]
#[command(
    name = "postkey",
    version,
    about = "Postkey phone-authorized crypto wallet CLI (non-custodial, zero private keys)",
    subcommand_negates_reqs = false
)]
pub struct Cli {
    /// Print concise ~20-line AI agent cheat sheet and exit 0
    #[arg(long = "agent-help", global = true)]
    pub agent_help: bool,

    /// Emit machine-readable JSON strictly to stdout (diagnostics go to stderr)
    #[arg(long, global = true)]
    pub json: bool,

    /// Coordinator Worker base URL (overrides saved config; env POSTKEY_WORKER_URL)
    #[arg(long, env = "POSTKEY_WORKER_URL", global = true)]
    pub worker_url: Option<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Save Worker URL and store scoped Bearer token in OS keychain (reads token from stdin/prompt — never CLI flags)
    Login {
        /// Coordinator Worker URL (e.g. https://postkey.example.workers.dev)
        #[arg(long)]
        url: Option<String>,
    },
    /// Show pocket balances across supported chains
    Balance {
        /// Optional chain filter (e.g. base, arbitrum, base-sepolia, arbitrum-sepolia)
        #[arg(long)]
        chain: Option<String>,
    },
    /// Inspect a target address or contract with sanitized bounded risk flags
    Inspect {
        chain: String,
        target: String,
    },
    /// Build a bounded transfer or swap quote without requesting approval yet
    Quote {
        #[command(subcommand)]
        action: QuoteAction,
    },
    /// Submit an existing quote_id for phone approval
    Request {
        quote_id: String,
        /// Short human-readable reason (shown collapsed as untrusted agent context on phone)
        #[arg(long)]
        reason: Option<String>,
        /// Explicit Idempotency-Key (auto-generated if omitted)
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Check approval status (non-blocking by default; pass --wait to poll until terminal)
    Status {
        approval_id: String,
        /// Poll until terminal state or timeout
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait when --wait is enabled
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
    },
    /// Cancel a pending approval request
    Cancel {
        approval_id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Quote + request a transfer (and optionally --wait for phone approval & confirmation)
    Send {
        amount: String,
        token: String,
        recipient: String,
        #[arg(long)]
        chain: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Quote + request an exact-input swap (and optionally --wait for phone approval & confirmation)
    Swap {
        amount: String,
        token_in: String,
        token_out: String,
        #[arg(long)]
        chain: String,
        #[arg(long, default_value_t = 50)]
        slippage_bps: u32,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum QuoteAction {
    /// Quote a native or ERC-20 transfer
    Send {
        amount: String,
        token: String,
        #[arg(long)]
        chain: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Quote an exact-input DEX swap
    Swap {
        amount: String,
        token_in: String,
        token_out: String,
        #[arg(long)]
        chain: String,
        #[arg(long, default_value_t = 50)]
        slippage_bps: u32,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Error)]
pub enum CliError {
    #[error("{message}")]
    Exit {
        exit_code: CliExitCode,
        code: String,
        message: String,
        retryable: bool,
    },
}

impl CliError {
    pub fn exit_code(&self) -> CliExitCode {
        match self {
            CliError::Exit { exit_code, .. } => *exit_code,
        }
    }

    pub fn is_transient_retryable(&self) -> bool {
        match self {
            CliError::Exit { retryable, .. } => *retryable,
        }
    }

    pub fn transport(msg: impl Into<String>) -> Self {
        Self::Exit {
            exit_code: CliExitCode::TransportOrInternalError,
            code: "TRANSPORT_ERROR".to_string(),
            message: msg.into(),
            retryable: true,
        }
    }

    pub fn invalid_response(msg: impl Into<String>) -> Self {
        Self::Exit {
            exit_code: CliExitCode::TransportOrInternalError,
            code: "INVALID_RESPONSE".to_string(),
            message: msg.into(),
            retryable: false,
        }
    }

    pub fn auth_required(msg: impl Into<String>) -> Self {
        Self::Exit {
            exit_code: CliExitCode::AuthRequired,
            code: "AUTH_REQUIRED".to_string(),
            message: msg.into(),
            retryable: false,
        }
    }

    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::Exit {
            exit_code: CliExitCode::UnsupportedOperation,
            code: "UNSUPPORTED_OPERATION".to_string(),
            message: msg.into(),
            retryable: false,
        }
    }

    pub fn from_worker(status: StatusCode, body: &str) -> Self {
        if status.is_redirection() {
            return Self::Exit {
                exit_code: CliExitCode::TransportOrInternalError,
                code: "REDIRECT_REJECTED".to_string(),
                message: format!(
                    "Worker returned HTTP {} redirect (redirects are refused to protect Bearer credentials)",
                    status.as_u16()
                ),
                retryable: false,
            };
        }
        if let Ok(env) = serde_json::from_str::<WorkerErrorEnvelope>(body) {
            let exit_code = CliExitCode::from_worker_error_code(&env.error.code);
            let retryable = env.error.retryable.unwrap_or(status.is_server_error())
                && exit_code == CliExitCode::TransportOrInternalError;
            return Self::Exit {
                exit_code,
                code: env.error.code,
                message: env.error.message,
                retryable,
            };
        }
        let (exit_code, code, retryable) = match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                (CliExitCode::AuthRequired, "AUTH_REQUIRED", false)
            }
            StatusCode::GONE => (CliExitCode::ExpiredUnsigned, "EXPIRED_UNSIGNED", false),
            StatusCode::LOCKED => (CliExitCode::WalletFrozen, "WALLET_FROZEN", false),
            StatusCode::TOO_MANY_REQUESTS => (CliExitCode::PolicyBlocked, "AGENT_COOLDOWN", false),
            StatusCode::NOT_IMPLEMENTED => {
                (CliExitCode::UnsupportedOperation, "UNSUPPORTED_OPERATION", false)
            }
            s if s.is_server_error() => {
                (CliExitCode::TransportOrInternalError, "HTTP_SERVER_ERROR", true)
            }
            _ => (CliExitCode::TransportOrInternalError, "HTTP_ERROR", false),
        };
        Self::Exit {
            exit_code,
            code: code.to_string(),
            message: format!("Worker returned HTTP {}: {}", status.as_u16(), body.trim()),
            retryable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStorageBackend {
    OsKeychain,
    OwnerOnlyFile,
}

impl TokenStorageBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsKeychain => "os_keychain",
            Self::OwnerOnlyFile => "file_0600",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SavedCliConfig {
    pub worker_url: String,
}

fn config_dir_path() -> Result<PathBuf, CliError> {
    std::env::var_os("POSTKEY_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("postkey"))
        })
        .ok_or_else(|| CliError::invalid_response("could not determine config directory"))
}

fn config_file_path() -> Result<PathBuf, CliError> {
    Ok(config_dir_path()?.join("config.json"))
}

fn credentials_file_path() -> Result<PathBuf, CliError> {
    Ok(config_dir_path()?.join("credentials"))
}

fn write_owner_only_file(path: &std::path::Path, contents: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| CliError::invalid_response(format!("failed to create config dir: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| CliError::invalid_response(format!("failed to open {}: {e}", path.display())))?;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        f.write_all(contents)
            .map_err(|e| CliError::invalid_response(format!("failed to write {}: {e}", path.display())))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)
            .map_err(|e| CliError::invalid_response(format!("failed to write {}: {e}", path.display())))?;
    }
    Ok(())
}

pub fn save_config(cfg: &SavedCliConfig) -> Result<(), CliError> {
    let path = config_file_path()?;
    let data = serde_json::to_string_pretty(cfg)
        .map_err(|e| CliError::invalid_response(format!("config serialize failed: {e}")))?;
    write_owner_only_file(&path, data.as_bytes())
}

pub fn load_config() -> Option<SavedCliConfig> {
    let path = config_file_path().ok()?;
    let data = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&data).ok()
}

/// Store bearer token in the OS keychain (`macOS Keychain` / `Secret Service` / `Credential Manager`).
/// Falls back cleanly to an owner-only `0600` file (`~/.config/postkey/credentials`) on headless
/// Linux / SSH environments where no OS keyring daemon is running.
pub fn store_bearer_token(token: &str) -> Result<TokenStorageBackend, CliError> {
    let keychain_res = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
        .and_then(|entry| entry.set_password(token));
    if keychain_res.is_ok() {
        // Remove any stale fallback file if OS keychain succeeded
        if let Ok(cred_path) = credentials_file_path() {
            let _ = std::fs::remove_file(cred_path);
        }
        return Ok(TokenStorageBackend::OsKeychain);
    }
    let cred_path = credentials_file_path()?;
    write_owner_only_file(&cred_path, token.as_bytes())?;
    Ok(TokenStorageBackend::OwnerOnlyFile)
}

/// Load bearer token from `POSTKEY_TOKEN` env var (for headless bots/CI), OS keychain,
/// or owner-only `0600` credentials fallback file.
pub fn load_bearer_token() -> Result<String, CliError> {
    if let Ok(tok) = std::env::var("POSTKEY_TOKEN") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        if let Ok(tok) = entry.get_password() {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    if let Ok(cred_path) = credentials_file_path() {
        if let Ok(tok) = std::fs::read_to_string(cred_path) {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    Err(CliError::auth_required(
        "Not authenticated. Run `postkey login` or set POSTKEY_TOKEN.",
    ))
}

/// Generate a cryptographically random UUIDv4-formatted `Idempotency-Key`.
pub fn generate_idempotency_key() -> Result<String, CliError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)
        .map_err(|e| CliError::transport(format!("CSPRNG failed for Idempotency-Key: {e}")))?;
    // RFC 4122 version 4 & variant 1
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]),
        hex::encode(&b[4..6]),
        hex::encode(&b[6..8]),
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16]),
    ))
}

/// Non-custodial HTTP client for the Postkey Coordinator Worker.
pub struct WorkerClient {
    base_url: String,
    bearer_token: String,
    http: reqwest::Client,
}

impl WorkerClient {
    pub fn new(base_url: String, bearer_token: String) -> Result<Self, CliError> {
        let parsed = reqwest::Url::parse(base_url.trim())
            .map_err(|e| CliError::transport(format!("invalid Worker URL: {e}")))?;
        let is_safe_scheme = match parsed.scheme() {
            "https" => parsed.host_str().is_some(),
            "http" => matches!(
                parsed.host_str(),
                Some("localhost") | Some("127.0.0.1") | Some("[::1]")
            ),
            _ => false,
        };
        if !is_safe_scheme
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(CliError::invalid_response(
                "Worker URL must use https:// (or http://localhost / http://127.0.0.1 / http://[::1] for local dev) without embedded credentials, query strings, or fragments",
            ));
        }
        let clean_base = base_url.trim().trim_end_matches('/').to_string();
        // Strictly disable HTTP redirects so Authorization: Bearer tokens never leak to a 30x target!
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| CliError::transport(format!("HTTP client build error: {e}")))?;
        Ok(Self {
            base_url: clean_base,
            bearer_token,
            http,
        })
    }

    fn auth_headers(&self, idempotency_key: Option<&str>) -> Result<HeaderMap, CliError> {
        let mut headers = HeaderMap::new();
        let auth_val = HeaderValue::from_str(&format!("Bearer {}", self.bearer_token))
            .map_err(|_| CliError::auth_required("Bearer token contains invalid HTTP header bytes"))?;
        headers.insert(AUTHORIZATION, auth_val);
        if let Some(key) = idempotency_key {
            let val = HeaderValue::from_str(key)
                .map_err(|_| CliError::transport("invalid Idempotency-Key header value"))?;
            headers.insert("Idempotency-Key", val);
        }
        Ok(headers)
    }

    pub async fn get_portfolio(&self, chain: Option<&str>) -> Result<PortfolioResponse, CliError> {
        let mut url = format!("{}/v1/portfolio", self.base_url);
        if let Some(ch) = chain {
            let parsed = ChainId::from_slug_or_id(ch)
                .map_err(|e| CliError::unsupported(e.to_string()))?;
            let slug = parsed.slug().unwrap_or(ch);
            url.push_str(&format!("?chain={slug}"));
        }
        let resp = self
            .http
            .get(&url)
            .headers(self.auth_headers(None)?)
            .send()
            .await
            .map_err(|e| CliError::transport(format!("GET /v1/portfolio failed: {e}")))?;
        parse_json_response(resp).await
    }

    pub async fn inspect(&self, chain: &str, target: &str) -> Result<InspectResponse, CliError> {
        let parsed = ChainId::from_slug_or_id(chain)
            .map_err(|e| CliError::unsupported(e.to_string()))?;
        validate_path_segment("target", target)?;
        let slug = parsed.slug().unwrap_or(chain);
        let url = format!("{}/v1/inspect/{slug}/{target}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .headers(self.auth_headers(None)?)
            .send()
            .await
            .map_err(|e| CliError::transport(format!("GET /v1/inspect failed: {e}")))?;
        parse_json_response(resp).await
    }

    pub async fn create_quote(
        &self,
        req: &QuoteRequest,
        idempotency_key: &str,
    ) -> Result<QuoteResponse, CliError> {
        let url = format!("{}/v1/quotes", self.base_url);
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers(Some(idempotency_key))?)
            .json(req)
            .send()
            .await
            .map_err(|e| CliError::transport(format!("POST /v1/quotes failed: {e}")))?;
        parse_json_response(resp).await
    }

    pub async fn request_approval(
        &self,
        req: &ApprovalCreateRequest,
        idempotency_key: &str,
    ) -> Result<ApprovalResponse, CliError> {
        let url = format!("{}/v1/approvals", self.base_url);
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers(Some(idempotency_key))?)
            .json(req)
            .send()
            .await
            .map_err(|e| CliError::transport(format!("POST /v1/approvals failed: {e}")))?;
        parse_json_response(resp).await
    }

    pub async fn get_approval(&self, approval_id: &str) -> Result<ApprovalResponse, CliError> {
        validate_approval_id(approval_id)?;
        let url = format!("{}/v1/approvals/{approval_id}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .headers(self.auth_headers(None)?)
            .send()
            .await
            .map_err(|e| CliError::transport(format!("GET /v1/approvals/{approval_id} failed: {e}")))?;
        parse_json_response(resp).await
    }

    pub async fn cancel_approval(
        &self,
        approval_id: &str,
        idempotency_key: &str,
    ) -> Result<ApprovalResponse, CliError> {
        validate_approval_id(approval_id)?;
        let url = format!("{}/v1/approvals/{approval_id}/cancel", self.base_url);
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers(Some(idempotency_key))?)
            .send()
            .await
            .map_err(|e| CliError::transport(format!("POST /v1/approvals/{approval_id}/cancel failed: {e}")))?;
        parse_json_response(resp).await
    }

    /// Poll `GET /v1/approvals/:id` until terminal/confirmed state, `SUBMISSION_UNKNOWN`,
    /// or timeout. Automatically retries transient network / HTTP 5xx errors with capped
    /// backoff until `timeout_secs` elapses. Diagnostics go strictly to `stderr` so `stdout`
    /// remains pure `--json`.
    pub async fn wait_for_approval(
        &self,
        approval_id: &str,
        timeout_secs: u64,
        stderr: &mut dyn Write,
    ) -> Result<ApprovalResponse, CliError> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut last_state: Option<ApprovalState> = None;
        let mut transient_attempts: u32 = 0;

        loop {
            let status = match self.get_approval(approval_id).await {
                Ok(s) => {
                    transient_attempts = 0;
                    s
                }
                Err(err) if err.is_transient_retryable() => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(err);
                    }
                    let shift = transient_attempts.min(3);
                    let backoff_ms = (1_000u64 << shift).min(5_000);
                    transient_attempts = transient_attempts.saturating_add(1);
                    let _ = writeln!(
                        stderr,
                        "[postkey] transient poll error ({err}); retrying in {}ms...",
                        backoff_ms
                    );
                    let remaining = deadline.saturating_duration_since(now);
                    tokio::time::sleep(Duration::from_millis(backoff_ms).min(remaining)).await;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if last_state != Some(status.state) {
                let _ = writeln!(
                    stderr,
                    "[postkey] approval {} state={:?} code={}",
                    status.approval_id, status.state, status.request_code
                );
                last_state = Some(status.state);
            }

            match status.state {
                ApprovalState::Confirmed
                | ApprovalState::Finalized
                | ApprovalState::Rejected
                | ApprovalState::Cancelled
                | ApprovalState::ExpiredUnsigned
                | ApprovalState::Reverted
                | ApprovalState::SubmissionUnknown => {
                    return Ok(status);
                }
                _ => {}
            }

            let now = Instant::now();
            if now >= deadline {
                return Ok(status);
            }
            let wait_ms = status.poll_after_ms.clamp(200, 5_000);
            let remaining = deadline.saturating_duration_since(now);
            tokio::time::sleep(Duration::from_millis(wait_ms).min(remaining)).await;
        }
    }
}

fn validate_path_segment(name: &str, value: &str) -> Result<(), CliError> {
    if value.is_empty()
        || value.len() > 128
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value.contains("..")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(CliError::unsupported(format!(
            "invalid {name} path segment: {value:?}"
        )));
    }
    Ok(())
}

fn validate_approval_id(id: &str) -> Result<(), CliError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(CliError::unsupported(format!(
            "invalid approval_id: {id:?}"
        )));
    }
    Ok(())
}

async fn parse_json_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, CliError> {
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| CliError::transport(format!("failed reading response body: {e}")))?;
    if !status.is_success() {
        return Err(CliError::from_worker(status, &body));
    }
    serde_json::from_str(&body)
        .map_err(|e| CliError::invalid_response(format!("invalid JSON from Worker: {e}")))
}

fn resolve_worker_url(cli_override: Option<String>) -> Result<String, CliError> {
    cli_override
        .or_else(|| load_config().map(|c| c.worker_url))
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(|| {
            CliError::auth_required(
                "No Worker URL configured. Run `postkey login --url https://...` or set POSTKEY_WORKER_URL.",
            )
        })
}

/// Execute a parsed `Cli` invocation, writing pure output to `stdout` and diagnostics to `stderr`,
/// returning the exact non-colliding `CliExitCode`.
pub async fn run_cli(
    cli: Cli,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> CliExitCode {
    if cli.agent_help {
        let _ = write!(stdout, "{AGENT_HELP_TEXT}");
        return CliExitCode::Ok;
    }

    let Some(command) = cli.command else {
        let _ = writeln!(
            stderr,
            "No command provided. Run `postkey --help` or `postkey --agent-help`."
        );
        return CliExitCode::CliUsageError;
    };

    match execute_command(command, cli.worker_url, cli.json, stdout, stderr).await {
        Ok(code) => code,
        Err(err) => {
            let exit_code = err.exit_code();
            if cli.json {
                let CliError::Exit { code, message, .. } = &err;
                let payload = serde_json::json!({
                    "error": {
                        "code": code,
                        "message": message,
                        "exit_code": exit_code.code(),
                    }
                });
                let _ = writeln!(stdout, "{payload}");
            } else {
                let _ = writeln!(stderr, "error: {err}");
            }
            exit_code
        }
    }
}

async fn execute_command(
    command: Commands,
    worker_url_opt: Option<String>,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<CliExitCode, CliError> {
    let command = match command {
        Commands::Login { url } => {
            let worker_url = url
                .or(worker_url_opt)
                .or_else(|| load_config().map(|c| c.worker_url))
                .ok_or_else(|| {
                    CliError::invalid_response(
                        "Provide --url https://your-worker.workers.dev for `postkey login`",
                    )
                })?;
            // Validate URL scheme & absence of embedded creds/query/fragment
            let _ = WorkerClient::new(worker_url.clone(), "validate".to_string())?;
            let token = match std::env::var("POSTKEY_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                Some(env_tok) => env_tok,
                None => {
                    let _ = write!(
                        stderr,
                        "Paste Postkey scoped Bearer token (will be stored in OS keychain): "
                    );
                    let _ = stderr.flush();
                    let mut line = String::new();
                    io::stdin()
                        .lock()
                        .read_line(&mut line)
                        .map_err(|e| CliError::invalid_response(format!("stdin read failed: {e}")))?;
                    line.trim().to_string()
                }
            };
            if token.is_empty() {
                return Err(CliError::auth_required(
                    "Bearer token cannot be empty (pipe token on stdin or set POSTKEY_TOKEN)",
                ));
            }
            save_config(&SavedCliConfig {
                worker_url: worker_url.clone(),
            })?;
            let backend = store_bearer_token(&token)?;
            if backend == TokenStorageBackend::OwnerOnlyFile {
                let _ = writeln!(
                    stderr,
                    "[postkey] OS keychain unavailable; stored Bearer token in owner-only (0600) credentials file."
                );
            }
            if json {
                let out = serde_json::json!({
                    "status": "authenticated",
                    "worker_url": worker_url,
                    "storage": backend.as_str()
                });
                let _ = writeln!(stdout, "{out}");
            } else {
                let _ = writeln!(
                    stdout,
                    "Authenticated to {worker_url} (token saved via {}).",
                    backend.as_str()
                );
            }
            return Ok(CliExitCode::Ok);
        }
        other => other,
    };

    let worker_url = resolve_worker_url(worker_url_opt)?;
    let token = load_bearer_token()?;
    let client = WorkerClient::new(worker_url, token)?;

    match command {
        Commands::Login { .. } => Ok(CliExitCode::Ok),
        Commands::Balance { chain } => {
            let res = client.get_portfolio(chain.as_deref()).await?;
            emit_result(&res, json, stdout, |p, w| {
                let pocket_addr = p.pocket_address.as_deref().unwrap_or("unpaired");
                let pocket_mode = p
                    .pocket_mode
                    .map(|m| format!("{m:?}"))
                    .unwrap_or_else(|| "unpaired".to_string());
                writeln!(
                    w,
                    "Pocket {} ({}) frozen={}",
                    pocket_addr, pocket_mode, p.frozen
                )?;
                for c in &p.chains {
                    writeln!(
                        w,
                        "  {} ({}): {} {}",
                        c.chain, c.chain_id, c.native.balance, c.native.symbol
                    )?;
                    for t in &c.tokens {
                        if let Some(usd) = &t.usd_value {
                            writeln!(
                                w,
                                "    - {} {} (~${}) ({})",
                                t.balance, t.symbol, usd, t.asset_id
                            )?;
                        } else {
                            writeln!(w, "    - {} {} ({})", t.balance, t.symbol, t.asset_id)?;
                        }
                    }
                    if c.dust_token_count > 0 || c.unknown_token_count > 0 {
                        writeln!(
                            w,
                            "    (omitted {} dust, {} unknown tokens)",
                            c.dust_token_count, c.unknown_token_count
                        )?;
                    }
                }
                Ok(())
            })?;
            Ok(CliExitCode::Ok)
        }
        Commands::Inspect { chain, target } => {
            let res = client.inspect(&chain, &target).await?;
            emit_result(&res, json, stdout, |r, w| {
                writeln!(
                    w,
                    "{} on {} ({}): type={} status={} in_address_book={} external_vault={} verified={} warnings={:?}",
                    r.target,
                    r.chain,
                    r.chain_id,
                    r.recipient_type,
                    r.recipient_status.as_deref().unwrap_or("unknown"),
                    r.in_address_book,
                    r.is_external_vault,
                    r.contract_verified.as_deref().unwrap_or("unknown"),
                    r.warnings
                )
            })?;
            Ok(CliExitCode::Ok)
        }
        Commands::Quote { action } => {
            let (req, idem) = match action {
                QuoteAction::Send {
                    amount,
                    token,
                    chain,
                    to,
                    idempotency_key,
                } => (
                    QuoteRequest {
                        action: "transfer".to_string(),
                        chain,
                        asset_in: token,
                        asset_out: None,
                        amount_in: amount,
                        recipient: Some(to),
                        slippage_bps: None,
                    },
                    idempotency_key,
                ),
                QuoteAction::Swap {
                    amount,
                    token_in,
                    token_out,
                    chain,
                    slippage_bps,
                    idempotency_key,
                } => (
                    QuoteRequest {
                        action: "swap".to_string(),
                        chain,
                        asset_in: token_in,
                        asset_out: Some(token_out),
                        amount_in: amount,
                        recipient: None,
                        slippage_bps: Some(slippage_bps),
                    },
                    idempotency_key,
                ),
            };
            let key = match idem {
                Some(k) => k,
                None => generate_idempotency_key()?,
            };
            let res = client.create_quote(&req, &key).await?;
            emit_result(&res, json, stdout, |q, w| {
                writeln!(
                    w,
                    "Quote {} ({} on {}): spend={} fee={} (${}) expires_in={}s",
                    q.quote_id,
                    q.action,
                    q.chain,
                    q.amount_in,
                    q.estimated_fee_native,
                    q.estimated_fee_usd,
                    q.expires_in
                )
            })?;
            Ok(CliExitCode::Ok)
        }
        Commands::Request {
            quote_id,
            reason,
            idempotency_key,
        } => {
            let key = match idempotency_key {
                Some(k) => k,
                None => generate_idempotency_key()?,
            };
            let res = client
                .request_approval(&ApprovalCreateRequest { quote_id, reason }, &key)
                .await?;
            emit_approval(&res, json, stdout)?;
            Ok(approval_non_wait_exit_code(&res))
        }
        Commands::Status {
            approval_id,
            wait,
            timeout_secs,
        } => {
            let res = if wait {
                client
                    .wait_for_approval(&approval_id, timeout_secs, stderr)
                    .await?
            } else {
                client.get_approval(&approval_id).await?
            };
            emit_approval(&res, json, stdout)?;
            Ok(res.state.cli_exit_code())
        }
        Commands::Cancel {
            approval_id,
            idempotency_key,
        } => {
            let key = match idempotency_key {
                Some(k) => k,
                None => generate_idempotency_key()?,
            };
            let res = client.cancel_approval(&approval_id, &key).await?;
            emit_approval(&res, json, stdout)?;
            Ok(CliExitCode::Ok)
        }
        Commands::Send {
            amount,
            token,
            recipient,
            chain,
            reason,
            wait,
            timeout_secs,
            idempotency_key,
        } => {
            let base_key = match idempotency_key {
                Some(k) => k,
                None => generate_idempotency_key()?,
            };
            let quote = client
                .create_quote(
                    &QuoteRequest {
                        action: "transfer".to_string(),
                        chain,
                        asset_in: token,
                        asset_out: None,
                        amount_in: amount,
                        recipient: Some(recipient),
                        slippage_bps: None,
                    },
                    &format!("{base_key}:quote"),
                )
                .await?;
            let approval = client
                .request_approval(
                    &ApprovalCreateRequest {
                        quote_id: quote.quote_id,
                        reason,
                    },
                    &format!("{base_key}:approval"),
                )
                .await?;
            let final_res = if wait {
                client
                    .wait_for_approval(&approval.approval_id, timeout_secs, stderr)
                    .await?
            } else {
                approval
            };
            emit_approval(&final_res, json, stdout)?;
            if wait {
                Ok(final_res.state.cli_exit_code())
            } else {
                Ok(approval_non_wait_exit_code(&final_res))
            }
        }
        Commands::Swap {
            amount,
            token_in,
            token_out,
            chain,
            slippage_bps,
            reason,
            wait,
            timeout_secs,
            idempotency_key,
        } => {
            let base_key = match idempotency_key {
                Some(k) => k,
                None => generate_idempotency_key()?,
            };
            let quote = client
                .create_quote(
                    &QuoteRequest {
                        action: "swap".to_string(),
                        chain,
                        asset_in: token_in,
                        asset_out: Some(token_out),
                        amount_in: amount,
                        recipient: None,
                        slippage_bps: Some(slippage_bps),
                    },
                    &format!("{base_key}:quote"),
                )
                .await?;
            let approval = client
                .request_approval(
                    &ApprovalCreateRequest {
                        quote_id: quote.quote_id,
                        reason,
                    },
                    &format!("{base_key}:approval"),
                )
                .await?;
            let final_res = if wait {
                client
                    .wait_for_approval(&approval.approval_id, timeout_secs, stderr)
                    .await?
            } else {
                approval
            };
            emit_approval(&final_res, json, stdout)?;
            if wait {
                Ok(final_res.state.cli_exit_code())
            } else {
                Ok(approval_non_wait_exit_code(&final_res))
            }
        }
    }
}

/// For `request` / `send` / `swap` WITHOUT `--wait`, enqueuing a `PENDING_APPROVAL` succeeds
/// cleanly with exit code 0, while terminal error/unknown states return their specific exit code.
fn approval_non_wait_exit_code(res: &ApprovalResponse) -> CliExitCode {
    match res.state {
        ApprovalState::PendingApproval | ApprovalState::Confirmed | ApprovalState::Finalized => {
            CliExitCode::Ok
        }
        other => other.cli_exit_code(),
    }
}

fn emit_approval(
    res: &ApprovalResponse,
    json: bool,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    emit_result(res, json, stdout, |a, w| {
        writeln!(
            w,
            "Approval {} | code={} | state={:?} | chain={}",
            a.approval_id, a.request_code, a.state, a.chain
        )?;
        if let Some(tx) = &a.tx_hash {
            writeln!(w, "  tx_hash={tx}")?;
        }
        if let Some(url) = &a.explorer_url {
            writeln!(w, "  explorer={url}")?;
        }
        if a.state == ApprovalState::SubmissionUnknown {
            writeln!(
                w,
                "  WARNING: SUBMISSION_UNKNOWN — DO NOT AUTO-RETRY! Reconcile via `postkey status {}`.",
                a.approval_id
            )?;
        }
        Ok(())
    })
}

fn emit_result<T, F>(
    val: &T,
    json: bool,
    stdout: &mut dyn Write,
    human: F,
) -> Result<(), CliError>
where
    T: Serialize,
    F: FnOnce(&T, &mut dyn Write) -> io::Result<()>,
{
    if json {
        let s = serde_json::to_string_pretty(val)
            .map_err(|e| CliError::transport(format!("JSON output error: {e}")))?;
        writeln!(stdout, "{s}").map_err(|e| CliError::transport(format!("stdout error: {e}")))?;
    } else {
        human(val, stdout).map_err(|e| CliError::transport(format!("stdout error: {e}")))?;
    }
    Ok(())
}
