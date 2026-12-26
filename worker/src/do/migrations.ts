/**
 * Versioned SQLite migrations for `WalletCoordinatorDO`.
 * Every migration runs idempotently inside `ctx.storage.transactionSync`.
 */
export const SCHEMA_VERSION = 3;

export function applyMigrations(sql: SqlStorage): void {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS schema_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);

  const row = sql
    .exec<{ value: string }>("SELECT value FROM schema_meta WHERE key = 'version'")
    .toArray()[0];
  const currentVersion = row ? Number(row.value) : 0;

  if (currentVersion < 1) {
    sql.exec(`
      CREATE TABLE IF NOT EXISTS coordinator_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        frozen INTEGER NOT NULL DEFAULT 0,
        freeze_reason TEXT,
        freeze_updated_at INTEGER NOT NULL DEFAULT 0,
        external_vault_address TEXT,
        address_book_json TEXT NOT NULL DEFAULT '{}'
      );

      INSERT OR IGNORE INTO coordinator_state (id, frozen, freeze_updated_at, address_book_json)
      VALUES (1, 0, 0, '{}');

      CREATE TABLE IF NOT EXISTS pairing_challenges (
        pairing_nonce TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL,
        worker_challenge_nonce TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        platform TEXT NOT NULL,
        device_auth_pub_ed25519 TEXT NOT NULL,
        device_auth_pub_mldsa65 TEXT NOT NULL,
        device_kem_pub_x25519 TEXT NOT NULL,
        device_kem_pub_mlkem768 TEXT NOT NULL,
        pocket_address TEXT NOT NULL,
        pocket_mode TEXT NOT NULL,
        pocket_pub_key TEXT NOT NULL,
        factory_address TEXT,
        backup_owner TEXT,
        recovery_delay INTEGER,
        account_salt TEXT,
        commitment_code TEXT NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        device_name TEXT NOT NULL,
        platform TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        device_auth_pub_ed25519 TEXT NOT NULL,
        device_auth_pub_mldsa65 TEXT NOT NULL,
        device_kem_pub_x25519 TEXT NOT NULL,
        device_kem_pub_mlkem768 TEXT NOT NULL,
        kem_key_version INTEGER NOT NULL DEFAULT 1,
        push_platform TEXT,
        push_token TEXT,
        push_sandbox INTEGER,
        created_at INTEGER NOT NULL,
        revoked_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS pockets (
        pocket_id TEXT PRIMARY KEY,
        pocket_address TEXT NOT NULL UNIQUE,
        pocket_mode TEXT NOT NULL,
        pocket_pub_key TEXT NOT NULL,
        factory_address TEXT,
        backup_owner TEXT,
        recovery_delay INTEGER,
        account_salt TEXT,
        status TEXT NOT NULL DEFAULT 'active',
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS device_request_nonces (
        device_id TEXT NOT NULL,
        nonce TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY (device_id, nonce)
      );

      CREATE TABLE IF NOT EXISTS agent_tokens (
        token_id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        token_type TEXT NOT NULL, -- 'static' | 'oauth_access' | 'oauth_refresh'
        client_id TEXT NOT NULL,
        client_name TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER,
        created_at INTEGER NOT NULL,
        revoked_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS agent_controls (
        client_id TEXT PRIMARY KEY,
        muted INTEGER NOT NULL DEFAULT 0,
        consecutive_rejections INTEGER NOT NULL DEFAULT 0,
        cooldown_until INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL,
        redirect_uris_json TEXT NOT NULL,
        source TEXT NOT NULL, -- 'cimd' | 'dcr' | 'static'
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_consents (
        consent_id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        client_name TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        code_challenge_method TEXT NOT NULL,
        state_param TEXT,
        verification_code TEXT NOT NULL,
        poll_secret_hash TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING', -- 'PENDING' | 'APPROVED' | 'DENIED' | 'EXPIRED' | 'CONSUMED'
        auth_code_hash TEXT UNIQUE,
        auth_code_pickup TEXT,
        code_picked_up INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        decided_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS dcr_rate_limits (
        bucket_key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_reset_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_tickets (
        ticket_hash TEXT PRIMARY KEY,
        principal_type TEXT NOT NULL,
        subject_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        token_id TEXT,
        scopes_json TEXT NOT NULL,
        approval_id TEXT,
        used INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS idempotency_keys (
        scope_key TEXT PRIMARY KEY, -- '<endpoint>:<client_id>:<idempotency_key>'
        request_hash TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        response_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS quotes (
        quote_id TEXT PRIMARY KEY,
        pocket_id TEXT NOT NULL,
        chain TEXT NOT NULL,
        chain_id INTEGER NOT NULL,
        action TEXT NOT NULL,
        client_id TEXT NOT NULL,
        intent_json TEXT NOT NULL,
        intent_hash TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        execution_json TEXT NOT NULL,
        execution_payload_hash TEXT NOT NULL,
        usd_micros TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'QUOTED',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS approvals (
        approval_id TEXT PRIMARY KEY,
        quote_id TEXT NOT NULL UNIQUE,
        pocket_id TEXT NOT NULL,
        chain TEXT NOT NULL,
        chain_id INTEGER NOT NULL,
        action TEXT NOT NULL,
        client_id TEXT NOT NULL,
        client_name TEXT NOT NULL,
        request_code TEXT NOT NULL,
        state TEXT NOT NULL,
        sequence INTEGER NOT NULL DEFAULT 1,
        intent_json TEXT NOT NULL,
        intent_hash TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        execution_json TEXT NOT NULL,
        stated_reason TEXT,
        sealed_envelope_json TEXT,
        reserved_nonce INTEGER,
        reserved_usd_micros TEXT NOT NULL DEFAULT '0',
        reservation_released INTEGER NOT NULL DEFAULT 0,
        tx_hash TEXT,
        block_number INTEGER,
        confirmations INTEGER NOT NULL DEFAULT 0,
        error_code TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_approvals_state_chain
        ON approvals (pocket_id, chain_id, state);
      CREATE INDEX IF NOT EXISTS idx_approvals_expires
        ON approvals (state, expires_at);

      CREATE TABLE IF NOT EXISTS nonce_reservations (
        pocket_id TEXT NOT NULL,
        chain_id INTEGER NOT NULL,
        approval_id TEXT NOT NULL UNIQUE,
        nonce INTEGER NOT NULL,
        status TEXT NOT NULL, -- 'RESERVED' | 'SUBMITTED' | 'UNKNOWN'
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (pocket_id, chain_id, approval_id)
      );

      CREATE TABLE IF NOT EXISTS spend_reservations (
        approval_id TEXT PRIMARY KEY,
        pocket_id TEXT NOT NULL,
        chain_id INTEGER NOT NULL,
        asset_id TEXT NOT NULL,
        amount_atomic TEXT NOT NULL,
        usd_micros TEXT NOT NULL,
        day_bucket INTEGER NOT NULL,
        released INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS outbox_jobs (
        job_id TEXT PRIMARY KEY,
        job_type TEXT NOT NULL, -- 'PUSH_APPROVAL' | 'PUSH_CONSENT' | 'RECONCILE_TX'
        payload_json TEXT NOT NULL,
        run_after INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'PENDING', -- 'PENDING' | 'DONE' | 'FAILED'
        last_error TEXT,
        created_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_outbox_due
        ON outbox_jobs (status, run_after);

      CREATE TABLE IF NOT EXISTS event_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
    `);
  }

  if (currentVersion < 2) {
    // Short-lived rendezvous only. Wallet state, grants and signing material
    // never enter this directory. The browser secret is stored as a digest.
    sql.exec(`
      CREATE TABLE IF NOT EXISTS wallet_links (
        consent_id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        client_name TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        state TEXT,
        verification_code TEXT NOT NULL,
        poll_secret_hash TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        wallet_route TEXT,
        ready INTEGER NOT NULL DEFAULT 0 CHECK (ready IN (0, 1)),
        CHECK (ready = 0 OR wallet_route IS NOT NULL)
      );
      CREATE INDEX IF NOT EXISTS idx_wallet_links_expires ON wallet_links (expires_at);
    `);
  }

  if (currentVersion < 3) {
    // Older token pairs cannot be reliably linked by client or timestamp.
    // Keep their individual IDs and revocation semantics.
    sql.exec(`
      ALTER TABLE agent_tokens ADD COLUMN grant_id TEXT;
      CREATE INDEX IF NOT EXISTS idx_agent_tokens_grant ON agent_tokens (grant_id);
    `);
  }

  if (currentVersion < SCHEMA_VERSION) {
    sql.exec(
      "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('version', ?)",
      String(SCHEMA_VERSION)
    );
  }
}
