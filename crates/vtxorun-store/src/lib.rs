use std::str::FromStr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::{params, Connection};
use secp256k1::PublicKey;
use vtxorun_core::{
    DecisionId, DecisionOutcome, Destination, InflightOpKind, InflightOperation, L402Scheme,
    PolicyAction, PolicyDecision, PolicyError, PolicyLock, Session, SessionId, SessionStatus,
    SessionWalletRecord, VtxorunError,
};

/// Embedded initial SQLite migration SQL.
pub const INIT_MIGRATION_SQL: &str = include_str!("../../../migrations/0001_init.sql");
/// Embedded session-scoped idempotency migration SQL.
pub const SESSION_SCOPED_IDEMPOTENCY_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0002_session_scoped_idempotency.sql");
/// Embedded legacy recovery intent migration SQL.
pub const RECOVERY_INTENTS_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0003_recovery_intents.sql");
/// Embedded session treasury metadata migration SQL.
pub const SESSION_TREASURY_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0004_session_treasury.sql");
/// Embedded legacy session funding migration SQL.
pub const SESSION_FUNDING_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0005_session_funding.sql");
/// Embedded v2 Bark-as-Source-of-Truth wrapper migration SQL.
pub const BARK_WRAPPER_V2_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0006_bark_wrapper_v2.sql");
/// Embedded v2.1 Lightning BOLT11 + L402/LSAT migration SQL.
pub const LIGHTNING_L402_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0007_lightning_l402.sql");

/// Atomic reservation returned when reserving session budget for a spend.
#[derive(Debug, Clone)]
pub struct SpendReservation {
    pub session: Session,
    pub decision_id: DecisionId,
}

/// Result of attempting an atomic spend reservation with idempotency check.
#[derive(Debug, Clone)]
pub enum ReserveOutcome {
    Reserved(SpendReservation),
    Replayed(PolicyDecision),
    /// An identical Lightning payment is already in-flight (e.g., pending HTLC settlement).
    /// Caller should poll Bark (`check_lightning_payment`) rather than starting a duplicate send.
    InflightPending(InflightOperation),
}

/// Aggregated point-in-time metrics snapshot read from the SQLite store for `/metrics`.
#[derive(Debug, Clone, Default)]
pub struct StoreMetricsSnapshot {
    pub sessions_by_status: Vec<(String, u64)>,
    pub total_cap_sats: u64,
    pub total_spent_sats: u64,
    pub total_reserved_sats: u64,
    pub inflight_operations_count: u64,
    pub decisions_by_action_outcome: Vec<(String, String, u64)>,
}

/// Persistence contract for session policies, budget reservations, crash-recovery journals,
/// per-session wallet bindings, and idempotent policy decisions.
///
/// vTXO inventory, rounds, and exits are owned exclusively by each session's Bark wallet.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn migrate(&self) -> Result<(), VtxorunError>;

    async fn create_session(&self, session: Session) -> Result<Session, VtxorunError>;

    async fn get_session(&self, session_id: &SessionId) -> Result<Option<Session>, VtxorunError>;

    async fn list_sessions_by_status(
        &self,
        statuses: &[SessionStatus],
    ) -> Result<Vec<Session>, VtxorunError>;

    async fn update_session_status(
        &self,
        session_id: &SessionId,
        expected_status: SessionStatus,
        new_status: SessionStatus,
        updated_at: i64,
    ) -> Result<Session, VtxorunError>;

    async fn upsert_session_wallet(
        &self,
        record: SessionWalletRecord,
    ) -> Result<SessionWalletRecord, VtxorunError>;

    async fn get_session_wallet(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionWalletRecord>, VtxorunError>;

    async fn get_decision_by_idempotency_key(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
    ) -> Result<Option<PolicyDecision>, VtxorunError>;

    async fn list_session_decisions(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<PolicyDecision>, VtxorunError>;

    async fn get_inflight_operation(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<InflightOperation>, VtxorunError>;

    async fn reserve_spend_or_replay(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
        request_hash: &str,
        destination: &Destination,
        requested_sats: u64,
        bark_cursor_movement_id: Option<u64>,
        now: i64,
    ) -> Result<ReserveOutcome, VtxorunError>;

    #[allow(clippy::too_many_arguments)]
    async fn reserve_lightning_pay_or_replay(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
        request_hash: &str,
        destination: &Destination,
        reserved_budget_sats: u64,
        invoice_amount_sats: u64,
        payment_hash_hex: Option<&str>,
        l402_scheme: Option<L402Scheme>,
        l402_macaroon: Option<&str>,
        bark_cursor_movement_id: Option<u64>,
        now: i64,
    ) -> Result<ReserveOutcome, VtxorunError>;

    async fn update_inflight_payment_hash(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        payment_hash_hex: &str,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn commit_spend_decision(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        reserved_sats: u64,
        decision: PolicyDecision,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn commit_spend_decision_with_actual(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        reserved_sats: u64,
        actual_spent_sats: u64,
        decision: PolicyDecision,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn abort_spend_reservation(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        reserved_sats: u64,
        rejected_decision: Option<PolicyDecision>,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn begin_session_recovery(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        idempotency_key: &str,
        request_hash: &str,
        destination: &Destination,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn abort_session_recovery(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
    ) -> Result<(), VtxorunError>;

    async fn commit_session_recovery(
        &self,
        session_id: &SessionId,
        settled: bool,
        decision: Option<PolicyDecision>,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn metrics_snapshot(&self) -> Result<StoreMetricsSnapshot, VtxorunError>;
}

/// SQLite-backed implementation of [`SessionStore`] using `BEGIN IMMEDIATE` transactions
/// for atomic budget reservations and strict `idempotency_key` enforcement.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    /// Opens (or creates) a file-backed SQLite database with WAL mode and foreign keys enabled.
    pub fn open(database_path: impl AsRef<str>) -> Result<Self, VtxorunError> {
        let conn = Connection::open(database_path.as_ref()).map_err(map_sqlite_err)?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(map_sqlite_err)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Creates an isolated in-memory SQLite database for tests.
    pub fn in_memory() -> Result<Self, VtxorunError> {
        let conn = Connection::open_in_memory().map_err(map_sqlite_err)?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(map_sqlite_err)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn with_conn<F, T>(&self, f: F) -> Result<T, VtxorunError>
    where
        F: FnOnce(&mut Connection) -> Result<T, VtxorunError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| VtxorunError::Storage("sqlite mutex poisoned".to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| VtxorunError::Storage(format!("blocking sqlite task failed: {e}")))?
    }
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, VtxorunError> {
    let exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            params![table],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(exists != 0)
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, VtxorunError> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
    let mut rows = stmt.query([]).map_err(map_sqlite_err)?;
    while let Some(row) = rows.next().map_err(map_sqlite_err)? {
        let name: String = row.get(1).map_err(map_sqlite_err)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn map_sqlite_err(err: rusqlite::Error) -> VtxorunError {
    VtxorunError::Storage(err.to_string())
}

fn i64_to_u64(val: i64, field: &str) -> Result<u64, VtxorunError> {
    u64::try_from(val)
        .map_err(|_| VtxorunError::Storage(format!("negative integer in {field}: {val}")))
}

fn i64_to_u32(val: i64, field: &str) -> Result<u32, VtxorunError> {
    u32::try_from(val)
        .map_err(|_| VtxorunError::Storage(format!("invalid u32 in {field}: {val}")))
}

fn u64_to_i64(val: u64, field: &str) -> Result<i64, VtxorunError> {
    i64::try_from(val)
        .map_err(|_| VtxorunError::InvalidRequest(format!("{field} exceeds i64::MAX: {val}")))
}

fn row_to_session(row: &rusqlite::Row<'_>) -> Result<Session, VtxorunError> {
    let session_id = SessionId(row.get::<_, String>(0).map_err(map_sqlite_err)?);
    let status_str = row.get::<_, String>(1).map_err(map_sqlite_err)?;
    let status = SessionStatus::from_str(&status_str)?;
    let agent_hex = row.get::<_, String>(2).map_err(map_sqlite_err)?;
    let policy_hex = row.get::<_, String>(3).map_err(map_sqlite_err)?;
    let recovery_hex = row.get::<_, String>(4).map_err(map_sqlite_err)?;
    let treasury_destination = Destination(row.get::<_, String>(5).map_err(map_sqlite_err)?);
    let _policy_lock_hex = row.get::<_, String>(6).map_err(map_sqlite_err)?;
    let csv_delay_blocks = i64_to_u32(
        row.get::<_, i64>(7).map_err(map_sqlite_err)?,
        "csv_delay_blocks",
    )?;
    let cap_sats = i64_to_u64(row.get::<_, i64>(8).map_err(map_sqlite_err)?, "cap_sats")?;
    let spent_sats = i64_to_u64(row.get::<_, i64>(9).map_err(map_sqlite_err)?, "spent_sats")?;
    let reserved_sats = i64_to_u64(
        row.get::<_, i64>(10).map_err(map_sqlite_err)?,
        "reserved_sats",
    )?;
    let allowlist_json = row.get::<_, String>(11).map_err(map_sqlite_err)?;
    let expires_at = row.get::<_, i64>(12).map_err(map_sqlite_err)?;
    let created_at = row.get::<_, i64>(13).map_err(map_sqlite_err)?;
    let updated_at = row.get::<_, i64>(14).map_err(map_sqlite_err)?;

    let agent_pubkey = PublicKey::from_str(&agent_hex)
        .map_err(|e| VtxorunError::Storage(format!("invalid agent_pubkey: {e}")))?;
    let policy_pubkey = PublicKey::from_str(&policy_hex)
        .map_err(|e| VtxorunError::Storage(format!("invalid policy_pubkey: {e}")))?;
    let recovery_pubkey = PublicKey::from_str(&recovery_hex)
        .map_err(|e| VtxorunError::Storage(format!("invalid recovery_pubkey: {e}")))?;
    let allowlisted_destinations: Vec<Destination> = serde_json::from_str(&allowlist_json)
        .map_err(|e| VtxorunError::Storage(format!("invalid allowlist_json: {e}")))?;

    let agent_recovery_pubkey = match row
        .get::<_, Option<String>>(15)
        .map_err(map_sqlite_err)?
    {
        Some(hex) => Some(
            PublicKey::from_str(&hex)
                .map_err(|e| VtxorunError::Storage(format!("invalid agent_recovery_pubkey: {e}")))?,
        ),
        None => None,
    };
    let server_recovery_pubkey = match row
        .get::<_, Option<String>>(16)
        .map_err(map_sqlite_err)?
    {
        Some(hex) => Some(
            PublicKey::from_str(&hex).map_err(|e| {
                VtxorunError::Storage(format!("invalid server_recovery_pubkey: {e}"))
            })?,
        ),
        None => None,
    };
    let stored_recovery_csv_blocks = match row
        .get::<_, Option<i64>>(17)
        .map_err(map_sqlite_err)?
    {
        Some(value) => Some(i64_to_u32(value, "recovery_csv_blocks")?),
        None => None,
    };
    let stored_treasury_address = row.get::<_, Option<String>>(18).map_err(map_sqlite_err)?;
    let stored_treasury_internal_key_hex =
        row.get::<_, Option<String>>(19).map_err(map_sqlite_err)?;

    let (
        agent_recovery_pubkey,
        server_recovery_pubkey,
        recovery_csv_blocks,
        treasury_address,
        treasury_internal_key_hex,
    ) = match (
        agent_recovery_pubkey,
        server_recovery_pubkey,
        stored_recovery_csv_blocks,
        stored_treasury_address.clone(),
        stored_treasury_internal_key_hex.clone(),
    ) {
        (Some(agent), Some(server), Some(csv), Some(address), Some(internal)) => {
            (agent, server, csv, address, internal)
        }
        _ => {
            let agent = agent_recovery_pubkey.unwrap_or(recovery_pubkey);
            let server = server_recovery_pubkey.unwrap_or(recovery_pubkey);
            let csv = stored_recovery_csv_blocks.unwrap_or(csv_delay_blocks);
            (
                agent,
                server,
                csv,
                stored_treasury_address.unwrap_or_else(|| treasury_destination.0.clone()),
                stored_treasury_internal_key_hex.unwrap_or_default(),
            )
        }
    };

    if treasury_address.trim().is_empty() || bitcoin::Address::from_str(&treasury_address).is_err()
    {
        return Err(VtxorunError::Storage(format!(
            "session {} has invalid Bitcoin treasury address",
            session_id.0
        )));
    }

    Ok(Session {
        session_id,
        status,
        policy_lock: PolicyLock {
            agent_pubkey,
            policy_pubkey,
            recovery_pubkey,
            csv_delay_blocks,
        },
        agent_recovery_pubkey,
        server_recovery_pubkey,
        recovery_csv_blocks,
        treasury_address,
        treasury_internal_key_hex,
        treasury_destination,
        cap_sats,
        spent_sats,
        reserved_sats,
        allowlisted_destinations,
        expires_at,
        created_at,
        updated_at,
    })
}

fn row_to_decision(row: &rusqlite::Row<'_>) -> Result<PolicyDecision, VtxorunError> {
    let decision_id = DecisionId(row.get::<_, String>(0).map_err(map_sqlite_err)?);
    let session_id = SessionId(row.get::<_, String>(1).map_err(map_sqlite_err)?);
    let idempotency_key = row.get::<_, String>(2).map_err(map_sqlite_err)?;
    let action = PolicyAction::from_str(&row.get::<_, String>(3).map_err(map_sqlite_err)?)?;
    let outcome = DecisionOutcome::from_str(&row.get::<_, String>(4).map_err(map_sqlite_err)?)?;
    let requested_sats = i64_to_u64(
        row.get::<_, i64>(5).map_err(map_sqlite_err)?,
        "requested_sats",
    )?;
    let fee_sats = i64_to_u64(row.get::<_, i64>(6).map_err(map_sqlite_err)?, "fee_sats")?;
    let destination = row
        .get::<_, Option<String>>(7)
        .map_err(map_sqlite_err)?
        .map(Destination);
    let movement_id = row.get::<_, Option<String>>(8).map_err(map_sqlite_err)?;
    let request_hash = row.get::<_, String>(9).map_err(map_sqlite_err)?;
    let rejection_reason = row.get::<_, Option<String>>(10).map_err(map_sqlite_err)?;
    let decision_payload_json = row.get::<_, Option<String>>(11).map_err(map_sqlite_err)?;
    let created_at = row.get::<_, i64>(12).map_err(map_sqlite_err)?;

    Ok(PolicyDecision {
        decision_id,
        session_id,
        idempotency_key,
        action,
        outcome,
        requested_sats,
        fee_sats,
        destination,
        movement_id,
        request_hash,
        rejection_reason,
        decision_payload_json,
        created_at,
    })
}

fn row_to_inflight(row: &rusqlite::Row<'_>) -> Result<InflightOperation, VtxorunError> {
    let session_id = SessionId(row.get::<_, String>(0).map_err(map_sqlite_err)?);
    let decision_id = DecisionId(row.get::<_, String>(1).map_err(map_sqlite_err)?);
    let idempotency_key = row.get::<_, String>(2).map_err(map_sqlite_err)?;
    let op_kind = InflightOpKind::from_str(&row.get::<_, String>(3).map_err(map_sqlite_err)?)?;
    let request_hash = row.get::<_, String>(4).map_err(map_sqlite_err)?;
    let amount_sats = i64_to_u64(
        row.get::<_, i64>(5).map_err(map_sqlite_err)?,
        "amount_sats",
    )?;
    let destination = Destination(row.get::<_, String>(6).map_err(map_sqlite_err)?);
    let bark_cursor_movement_id = match row.get::<_, Option<i64>>(7).map_err(map_sqlite_err)? {
        Some(v) => Some(i64_to_u64(v, "bark_cursor_movement_id")?),
        None => None,
    };
    let invoice_amount_sats = match row.get::<_, Option<i64>>(8).map_err(map_sqlite_err)? {
        Some(v) => Some(i64_to_u64(v, "invoice_amount_sats")?),
        None => None,
    };
    let payment_hash_hex = row.get::<_, Option<String>>(9).map_err(map_sqlite_err)?;
    let l402_scheme = match row.get::<_, Option<String>>(10).map_err(map_sqlite_err)? {
        Some(s) => Some(L402Scheme::from_str(&s)?.as_str().to_string()),
        None => None,
    };
    let l402_macaroon = row.get::<_, Option<String>>(11).map_err(map_sqlite_err)?;
    let created_at = row.get::<_, i64>(12).map_err(map_sqlite_err)?;
    let updated_at = row.get::<_, i64>(13).map_err(map_sqlite_err)?;

    Ok(InflightOperation {
        session_id,
        decision_id,
        idempotency_key,
        op_kind,
        request_hash,
        amount_sats,
        destination,
        bark_cursor_movement_id,
        invoice_amount_sats,
        payment_hash_hex,
        l402_scheme,
        l402_macaroon,
        created_at,
        updated_at,
    })
}

fn query_session(conn: &Connection, session_id: &str) -> Result<Option<Session>, VtxorunError> {
    let mut stmt = conn
        .prepare(
            "SELECT s.session_id, s.status, s.agent_pubkey, s.policy_pubkey, s.recovery_pubkey,
                    s.treasury_destination, s.policy_lock_hex, s.csv_delay_blocks,
                    s.cap_sats, s.spent_sats, s.reserved_sats, s.allowlist_json,
                    s.expires_at, s.created_at, s.updated_at,
                    t.agent_recovery_pubkey, t.server_recovery_pubkey, t.recovery_csv_blocks,
                    t.treasury_address, t.treasury_internal_key_hex
             FROM sessions s
             LEFT JOIN session_treasury t ON t.session_id = s.session_id
             WHERE s.session_id = ?1",
        )
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query(params![session_id]).map_err(map_sqlite_err)?;
    match rows.next().map_err(map_sqlite_err)? {
        Some(row) => Ok(Some(row_to_session(row)?)),
        None => Ok(None),
    }
}

fn query_decision_by_key(
    conn: &Connection,
    session_id: &str,
    idempotency_key: &str,
) -> Result<Option<PolicyDecision>, VtxorunError> {
    let mut stmt = conn
        .prepare(
            "SELECT decision_id, session_id, idempotency_key, action, outcome,
                    requested_sats, fee_sats, destination, movement_id, request_hash,
                    rejection_reason, decision_payload_json, created_at
             FROM policy_decisions
             WHERE session_id = ?1 AND idempotency_key = ?2",
        )
        .map_err(map_sqlite_err)?;
    let mut rows = stmt
        .query(params![session_id, idempotency_key])
        .map_err(map_sqlite_err)?;
    match rows.next().map_err(map_sqlite_err)? {
        Some(row) => Ok(Some(row_to_decision(row)?)),
        None => Ok(None),
    }
}

fn query_inflight(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<InflightOperation>, VtxorunError> {
    let mut stmt = conn
        .prepare(
            "SELECT session_id, decision_id, idempotency_key, op_kind, request_hash,
                    amount_sats, destination, bark_cursor_movement_id,
                    invoice_amount_sats, payment_hash_hex, l402_scheme, l402_macaroon,
                    created_at, updated_at
             FROM inflight_operations
             WHERE session_id = ?1",
        )
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query(params![session_id]).map_err(map_sqlite_err)?;
    match rows.next().map_err(map_sqlite_err)? {
        Some(row) => Ok(Some(row_to_inflight(row)?)),
        None => Ok(None),
    }
}

fn query_session_wallet(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<SessionWalletRecord>, VtxorunError> {
    let mut stmt = conn
        .prepare(
            "SELECT session_id, funding_address, wallet_dir, seed_derivation_version, created_at
             FROM session_wallets
             WHERE session_id = ?1",
        )
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query(params![session_id]).map_err(map_sqlite_err)?;
    match rows.next().map_err(map_sqlite_err)? {
        Some(row) => Ok(Some(SessionWalletRecord {
            session_id: SessionId(row.get::<_, String>(0).map_err(map_sqlite_err)?),
            funding_address: row.get::<_, String>(1).map_err(map_sqlite_err)?,
            wallet_dir: row.get::<_, String>(2).map_err(map_sqlite_err)?,
            seed_derivation_version: i64_to_u32(
                row.get::<_, i64>(3).map_err(map_sqlite_err)?,
                "seed_derivation_version",
            )?,
            created_at: row.get::<_, i64>(4).map_err(map_sqlite_err)?,
        })),
        None => Ok(None),
    }
}

fn insert_decision_tx(conn: &Connection, d: &PolicyDecision) -> Result<(), VtxorunError> {
    conn.execute(
        "INSERT INTO policy_decisions (
            decision_id, session_id, idempotency_key, action, outcome,
            requested_sats, fee_sats, destination, movement_id, request_hash,
            rejection_reason, decision_payload_json, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            d.decision_id.0,
            d.session_id.0,
            d.idempotency_key,
            d.action.as_str(),
            d.outcome.as_str(),
            u64_to_i64(d.requested_sats, "requested_sats")?,
            u64_to_i64(d.fee_sats, "fee_sats")?,
            d.destination.as_ref().map(|x| &x.0),
            d.movement_id,
            d.request_hash,
            d.rejection_reason,
            d.decision_payload_json,
            d.created_at,
        ],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

#[async_trait]
impl SessionStore for SqliteStore {
    async fn migrate(&self) -> Result<(), VtxorunError> {
        self.with_conn(|conn| {
            let already_v2 = table_exists(conn, "session_wallets")?
                && table_exists(conn, "inflight_operations")?
                && !table_exists(conn, "vtxo_inventory")?;
            if !already_v2 {
                if !table_exists(conn, "sessions")? {
                    conn.execute_batch(INIT_MIGRATION_SQL)
                        .map_err(map_sqlite_err)?;
                }
                if table_exists(conn, "vtxo_inventory")? {
                    // Ensure pre-v2 intermediate tables exist before v2 migration copies decisions.
                    conn.execute_batch(SESSION_SCOPED_IDEMPOTENCY_MIGRATION_SQL)
                        .map_err(map_sqlite_err)?;
                    conn.execute_batch(RECOVERY_INTENTS_MIGRATION_SQL)
                        .map_err(map_sqlite_err)?;
                    conn.execute_batch(SESSION_TREASURY_MIGRATION_SQL)
                        .map_err(map_sqlite_err)?;
                    conn.execute_batch(SESSION_FUNDING_MIGRATION_SQL)
                        .map_err(map_sqlite_err)?;

                    // Preflight safety guard: refuse destructive drop if v1 has live unsettled vTXOs.
                    let active_legacy: i64 = conn
                        .query_row(
                            "SELECT COUNT(*) FROM vtxo_inventory
                             WHERE status NOT IN ('SETTLED', 'SPENT_OFFCHAIN')",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(map_sqlite_err)?;
                    if active_legacy > 0 {
                        return Err(VtxorunError::Storage(format!(
                            "refusing v2 migration: legacy vtxo_inventory still has {active_legacy} unsettled vTXO(s); drain or reset v1 database first"
                        )));
                    }
                } else {
                    conn.execute_batch(SESSION_TREASURY_MIGRATION_SQL)
                        .map_err(map_sqlite_err)?;
                }

                conn.execute_batch(BARK_WRAPPER_V2_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
            }

            if !column_exists(conn, "inflight_operations", "payment_hash_hex")? {
                conn.execute_batch(LIGHTNING_L402_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
            }
            Ok(())
        })
        .await
    }

    async fn create_session(&self, session: Session) -> Result<Session, VtxorunError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            if let Some(existing) = query_session(&tx, &session.session_id.0)? {
                let same_binding = existing.policy_lock == session.policy_lock
                    && existing.agent_recovery_pubkey == session.agent_recovery_pubkey
                    && existing.server_recovery_pubkey == session.server_recovery_pubkey
                    && existing.recovery_csv_blocks == session.recovery_csv_blocks
                    && existing.treasury_address == session.treasury_address
                    && existing.treasury_internal_key_hex == session.treasury_internal_key_hex
                    && existing.treasury_destination == session.treasury_destination
                    && existing.cap_sats == session.cap_sats
                    && existing.allowlisted_destinations == session.allowlisted_destinations
                    && existing.expires_at == session.expires_at;
                if !same_binding {
                    return Err(VtxorunError::IdempotencyConflict(session.session_id.0));
                }
                tx.commit().map_err(map_sqlite_err)?;
                return Ok(existing);
            }

            let allowlist_json = serde_json::to_string(&session.allowlisted_destinations)
                .map_err(|e| VtxorunError::Storage(e.to_string()))?;
            let policy_lock_hex = session.policy_lock.canonical_lock_hex();
            tx.execute(
                "INSERT INTO sessions (
                    session_id, status, agent_pubkey, policy_pubkey, recovery_pubkey,
                    treasury_destination, policy_lock_hex, csv_delay_blocks,
                    cap_sats, spent_sats, reserved_sats, allowlist_json,
                    expires_at, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    session.session_id.0,
                    session.status.as_str(),
                    session.policy_lock.agent_pubkey.to_string(),
                    session.policy_lock.policy_pubkey.to_string(),
                    session.policy_lock.recovery_pubkey.to_string(),
                    session.treasury_destination.0,
                    policy_lock_hex,
                    i64::from(session.policy_lock.csv_delay_blocks),
                    u64_to_i64(session.cap_sats, "cap_sats")?,
                    u64_to_i64(session.spent_sats, "spent_sats")?,
                    u64_to_i64(session.reserved_sats, "reserved_sats")?,
                    allowlist_json,
                    session.expires_at,
                    session.created_at,
                    session.updated_at,
                ],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "INSERT INTO session_treasury (
                    session_id, agent_recovery_pubkey, server_recovery_pubkey,
                    recovery_csv_blocks, treasury_address, treasury_internal_key_hex
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    session.session_id.0,
                    session.agent_recovery_pubkey.to_string(),
                    session.server_recovery_pubkey.to_string(),
                    i64::from(session.recovery_csv_blocks),
                    session.treasury_address,
                    session.treasury_internal_key_hex,
                ],
            )
            .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(session)
        })
        .await
    }

    async fn get_session(&self, session_id: &SessionId) -> Result<Option<Session>, VtxorunError> {
        let id = session_id.0.clone();
        self.with_conn(move |conn| query_session(conn, &id)).await
    }

    async fn list_sessions_by_status(
        &self,
        statuses: &[SessionStatus],
    ) -> Result<Vec<Session>, VtxorunError> {
        let status_strs: Vec<String> = statuses.iter().map(|s| s.as_str().to_string()).collect();
        self.with_conn(move |conn| {
            if status_strs.is_empty() {
                return Ok(Vec::new());
            }
            let placeholders = (1..=status_strs.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT s.session_id, s.status, s.agent_pubkey, s.policy_pubkey, s.recovery_pubkey,
                        s.treasury_destination, s.policy_lock_hex, s.csv_delay_blocks,
                        s.cap_sats, s.spent_sats, s.reserved_sats, s.allowlist_json,
                        s.expires_at, s.created_at, s.updated_at,
                        t.agent_recovery_pubkey, t.server_recovery_pubkey, t.recovery_csv_blocks,
                        t.treasury_address, t.treasury_internal_key_hex
                 FROM sessions s
                 LEFT JOIN session_treasury t ON t.session_id = s.session_id
                 WHERE s.status IN ({placeholders})
                 ORDER BY s.created_at ASC"
            );
            let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
            let params_refs: Vec<&dyn rusqlite::ToSql> = status_strs
                .iter()
                .map(|s| s as &dyn rusqlite::ToSql)
                .collect();
            let mut rows = stmt.query(params_refs.as_slice()).map_err(map_sqlite_err)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                out.push(row_to_session(row)?);
            }
            Ok(out)
        })
        .await
    }

    async fn update_session_status(
        &self,
        session_id: &SessionId,
        expected_status: SessionStatus,
        new_status: SessionStatus,
        updated_at: i64,
    ) -> Result<Session, VtxorunError> {
        expected_status.transition_to(new_status)?;
        let id = session_id.0.clone();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let current = query_session(&tx, &id)?
                .ok_or_else(|| VtxorunError::SessionNotFound(id.clone()))?;
            if current.status != expected_status {
                return Err(PolicyError::SessionNotActive(
                    id,
                    current.status.as_str().to_string(),
                )
                .into());
            }
            tx.execute(
                "UPDATE sessions SET status = ?1, updated_at = ?2 WHERE session_id = ?3 AND status = ?4",
                params![new_status.as_str(), updated_at, id, expected_status.as_str()],
            )
            .map_err(map_sqlite_err)?;
            let updated = query_session(&tx, &id)?
                .ok_or_else(|| VtxorunError::SessionNotFound(id.clone()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    async fn upsert_session_wallet(
        &self,
        record: SessionWalletRecord,
    ) -> Result<SessionWalletRecord, VtxorunError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            if let Some(existing) = query_session_wallet(&tx, &record.session_id.0)? {
                tx.commit().map_err(map_sqlite_err)?;
                return Ok(existing);
            }
            tx.execute(
                "INSERT INTO session_wallets (
                    session_id, funding_address, wallet_dir, seed_derivation_version, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    record.session_id.0,
                    record.funding_address,
                    record.wallet_dir,
                    i64::from(record.seed_derivation_version),
                    record.created_at,
                ],
            )
            .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(record)
        })
        .await
    }

    async fn get_session_wallet(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionWalletRecord>, VtxorunError> {
        let sid = session_id.0.clone();
        self.with_conn(move |conn| query_session_wallet(conn, &sid))
            .await
    }

    async fn get_decision_by_idempotency_key(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
    ) -> Result<Option<PolicyDecision>, VtxorunError> {
        let sid = session_id.0.clone();
        let key = idempotency_key.to_string();
        self.with_conn(move |conn| query_decision_by_key(conn, &sid, &key))
            .await
    }

    async fn list_session_decisions(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<PolicyDecision>, VtxorunError> {
        let sid = session_id.0.clone();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT decision_id, session_id, idempotency_key, action, outcome,
                            requested_sats, fee_sats, destination, movement_id, request_hash,
                            rejection_reason, decision_payload_json, created_at
                     FROM policy_decisions
                     WHERE session_id = ?1
                     ORDER BY created_at ASC",
                )
                .map_err(map_sqlite_err)?;
            let mut rows = stmt.query(params![sid]).map_err(map_sqlite_err)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                out.push(row_to_decision(row)?);
            }
            Ok(out)
        })
        .await
    }

    async fn get_inflight_operation(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<InflightOperation>, VtxorunError> {
        let sid = session_id.0.clone();
        self.with_conn(move |conn| query_inflight(conn, &sid)).await
    }

    async fn reserve_spend_or_replay(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
        request_hash: &str,
        destination: &Destination,
        requested_sats: u64,
        bark_cursor_movement_id: Option<u64>,
        now: i64,
    ) -> Result<ReserveOutcome, VtxorunError> {
        let sid = session_id.0.clone();
        let idem_key = idempotency_key.to_string();
        let req_hash = request_hash.to_string();
        let dest_str = destination.0.clone();

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            // 1. Atomic idempotency check inside the immediate write lock.
            if let Some(existing) = query_decision_by_key(&tx, &sid, &idem_key)? {
                if existing.request_hash != req_hash {
                    return Err(VtxorunError::IdempotencyConflict(idem_key));
                }
                tx.commit().map_err(map_sqlite_err)?;
                return Ok(ReserveOutcome::Replayed(existing));
            }

            // 2. Refuse overlapping in-flight operations until reconciled.
            if let Some(inflight) = query_inflight(&tx, &sid)? {
                return Err(VtxorunError::InflightConflict(format!(
                    "session {sid} already has an in-flight {:?} operation (key={})",
                    inflight.op_kind, inflight.idempotency_key
                )));
            }

            // 3. Load session & check status, expiry, and cumulative cap atomically.
            let session = query_session(&tx, &sid)?
                .ok_or_else(|| VtxorunError::SessionNotFound(sid.clone()))?;

            if session.status != SessionStatus::Active {
                return Err(PolicyError::SessionNotActive(
                    sid,
                    session.status.as_str().to_string(),
                )
                .into());
            }

            if session.is_expired_at(now) {
                return Err(PolicyError::SessionExpired(sid, session.expires_at, now).into());
            }

            let committed_sats = session.spent_sats.saturating_add(session.reserved_sats);
            let projected_sats = committed_sats.checked_add(requested_sats).ok_or(
                PolicyError::CapExceeded {
                    spent_sats: committed_sats,
                    requested_sats,
                    cap_sats: session.cap_sats,
                },
            )?;
            if projected_sats > session.cap_sats {
                return Err(PolicyError::CapExceeded {
                    spent_sats: committed_sats,
                    requested_sats,
                    cap_sats: session.cap_sats,
                }
                .into());
            }

            let decision_id = DecisionId::new();
            let req_i64 = u64_to_i64(requested_sats, "requested_sats")?;
            let cursor_i64 = match bark_cursor_movement_id {
                Some(v) => Some(u64_to_i64(v, "bark_cursor_movement_id")?),
                None => None,
            };

            // 4. Atomically reserve budget and journal the in-flight spend.
            let sess_rows = tx
                .execute(
                    "UPDATE sessions
                     SET reserved_sats = reserved_sats + ?1,
                         updated_at = ?2
                     WHERE session_id = ?3
                       AND status = 'ACTIVE'
                       AND spent_sats + reserved_sats + ?1 <= cap_sats",
                    params![req_i64, now, sid],
                )
                .map_err(map_sqlite_err)?;
            if sess_rows != 1 {
                return Err(PolicyError::CapExceeded {
                    spent_sats: committed_sats,
                    requested_sats,
                    cap_sats: session.cap_sats,
                }
                .into());
            }

            tx.execute(
                "INSERT INTO inflight_operations (
                    session_id, decision_id, idempotency_key, op_kind, request_hash,
                    amount_sats, destination, bark_cursor_movement_id, created_at, updated_at
                ) VALUES (?1, ?2, ?3, 'ARKOOR_SPEND', ?4, ?5, ?6, ?7, ?8, ?8)",
                params![
                    sid,
                    decision_id.0,
                    idem_key,
                    req_hash,
                    req_i64,
                    dest_str,
                    cursor_i64,
                    now,
                ],
            )
            .map_err(map_sqlite_err)?;

            tx.commit().map_err(map_sqlite_err)?;

            let mut snapshot = session;
            snapshot.spent_sats = committed_sats;

            Ok(ReserveOutcome::Reserved(SpendReservation {
                session: snapshot,
                decision_id,
            }))
        })
        .await
    }

    async fn reserve_lightning_pay_or_replay(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
        request_hash: &str,
        destination: &Destination,
        reserved_budget_sats: u64,
        invoice_amount_sats: u64,
        payment_hash_hex: Option<&str>,
        l402_scheme: Option<L402Scheme>,
        l402_macaroon: Option<&str>,
        bark_cursor_movement_id: Option<u64>,
        now: i64,
    ) -> Result<ReserveOutcome, VtxorunError> {
        let sid = session_id.0.clone();
        let idem_key = idempotency_key.to_string();
        let req_hash = request_hash.to_string();
        let dest_str = destination.0.clone();
        let pay_hash = payment_hash_hex.map(|s| s.to_string());
        let scheme_str = l402_scheme.map(|s| s.as_str().to_string());
        let macaroon_str = l402_macaroon.map(|s| s.to_string());

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            // 1. Atomic idempotency check inside the immediate write lock.
            if let Some(existing) = query_decision_by_key(&tx, &sid, &idem_key)? {
                if existing.request_hash != req_hash {
                    return Err(VtxorunError::IdempotencyConflict(idem_key));
                }
                tx.commit().map_err(map_sqlite_err)?;
                return Ok(ReserveOutcome::Replayed(existing));
            }

            // 2. If the same Lightning payment is already pending in-flight, return it for polling;
            //    if the same key has a different payload, reject as IdempotencyConflict;
            //    otherwise reject overlapping operations with InflightConflict.
            if let Some(inflight) = query_inflight(&tx, &sid)? {
                if inflight.op_kind == InflightOpKind::LightningPay
                    && inflight.idempotency_key == idem_key
                {
                    if inflight.request_hash != req_hash {
                        return Err(VtxorunError::IdempotencyConflict(idem_key));
                    }
                    tx.commit().map_err(map_sqlite_err)?;
                    return Ok(ReserveOutcome::InflightPending(inflight));
                }
                return Err(VtxorunError::InflightConflict(format!(
                    "session {sid} already has an in-flight {:?} operation (key={})",
                    inflight.op_kind, inflight.idempotency_key
                )));
            }

            // 3. Load session & check status, expiry, and cumulative cap atomically.
            let session = query_session(&tx, &sid)?
                .ok_or_else(|| VtxorunError::SessionNotFound(sid.clone()))?;

            if session.status != SessionStatus::Active {
                return Err(PolicyError::SessionNotActive(
                    sid,
                    session.status.as_str().to_string(),
                )
                .into());
            }

            if session.is_expired_at(now) {
                return Err(PolicyError::SessionExpired(sid, session.expires_at, now).into());
            }

            let committed_sats = session.spent_sats.saturating_add(session.reserved_sats);
            let projected_sats = committed_sats.checked_add(reserved_budget_sats).ok_or(
                PolicyError::CapExceeded {
                    spent_sats: committed_sats,
                    requested_sats: reserved_budget_sats,
                    cap_sats: session.cap_sats,
                },
            )?;
            if projected_sats > session.cap_sats {
                return Err(PolicyError::CapExceeded {
                    spent_sats: committed_sats,
                    requested_sats: reserved_budget_sats,
                    cap_sats: session.cap_sats,
                }
                .into());
            }

            let decision_id = DecisionId::new();
            let reserved_i64 = u64_to_i64(reserved_budget_sats, "reserved_budget_sats")?;
            let inv_amt_i64 = u64_to_i64(invoice_amount_sats, "invoice_amount_sats")?;
            let cursor_i64 = match bark_cursor_movement_id {
                Some(v) => Some(u64_to_i64(v, "bark_cursor_movement_id")?),
                None => None,
            };

            // 4. Atomically reserve worst-case budget (invoice + max_fee) and journal the payment.
            let sess_rows = tx
                .execute(
                    "UPDATE sessions
                     SET reserved_sats = reserved_sats + ?1,
                         updated_at = ?2
                     WHERE session_id = ?3
                       AND status = 'ACTIVE'
                       AND spent_sats + reserved_sats + ?1 <= cap_sats",
                    params![reserved_i64, now, sid],
                )
                .map_err(map_sqlite_err)?;
            if sess_rows != 1 {
                return Err(PolicyError::CapExceeded {
                    spent_sats: committed_sats,
                    requested_sats: reserved_budget_sats,
                    cap_sats: session.cap_sats,
                }
                .into());
            }

            tx.execute(
                "INSERT INTO inflight_operations (
                    session_id, decision_id, idempotency_key, op_kind, request_hash,
                    amount_sats, destination, bark_cursor_movement_id,
                    invoice_amount_sats, payment_hash_hex, l402_scheme, l402_macaroon,
                    created_at, updated_at
                ) VALUES (?1, ?2, ?3, 'LIGHTNING_PAY', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                params![
                    sid,
                    decision_id.0,
                    idem_key,
                    req_hash,
                    reserved_i64,
                    dest_str,
                    cursor_i64,
                    inv_amt_i64,
                    pay_hash,
                    scheme_str,
                    macaroon_str,
                    now,
                ],
            )
            .map_err(map_sqlite_err)?;

            tx.commit().map_err(map_sqlite_err)?;

            let mut snapshot = session;
            snapshot.spent_sats = committed_sats;

            Ok(ReserveOutcome::Reserved(SpendReservation {
                session: snapshot,
                decision_id,
            }))
        })
        .await
    }

    async fn update_inflight_payment_hash(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        payment_hash_hex: &str,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let did = decision_id.0.clone();
        let hash = payment_hash_hex.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "UPDATE inflight_operations
                 SET payment_hash_hex = ?1, updated_at = ?2
                 WHERE session_id = ?3 AND decision_id = ?4 AND op_kind = 'LIGHTNING_PAY'",
                params![hash, now, sid, did],
            )
            .map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn commit_spend_decision(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        reserved_sats: u64,
        decision: PolicyDecision,
        now: i64,
    ) -> Result<(), VtxorunError> {
        self.commit_spend_decision_with_actual(
            session_id,
            decision_id,
            reserved_sats,
            reserved_sats,
            decision,
            now,
        )
        .await
    }

    async fn commit_spend_decision_with_actual(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        reserved_sats: u64,
        actual_spent_sats: u64,
        decision: PolicyDecision,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let did = decision_id.0.clone();

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            let session = query_session(&tx, &sid)?
                .ok_or_else(|| VtxorunError::SessionNotFound(sid.clone()))?;
            let max_additional_spent = session.cap_sats.saturating_sub(session.spent_sats);
            let counted_spent_sats = actual_spent_sats.min(max_additional_spent);

            let reserved_i64 = u64_to_i64(reserved_sats, "reserved_sats")?;
            let actual_i64 = u64_to_i64(counted_spent_sats, "actual_spent_sats")?;
            let sess_rows = tx
                .execute(
                    "UPDATE sessions
                     SET reserved_sats = reserved_sats - ?1,
                         spent_sats = spent_sats + ?2,
                         updated_at = ?3
                     WHERE session_id = ?4
                       AND reserved_sats >= ?1
                       AND spent_sats + ?2 <= cap_sats",
                    params![reserved_i64, actual_i64, now, sid],
                )
                .map_err(map_sqlite_err)?;
            if sess_rows != 1 {
                return Err(VtxorunError::Storage(
                    "failed to finalize session spent_sats from reservation".to_string(),
                ));
            }

            tx.execute(
                "DELETE FROM inflight_operations WHERE session_id = ?1 AND decision_id = ?2",
                params![sid, did],
            )
            .map_err(map_sqlite_err)?;

            insert_decision_tx(&tx, &decision)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn abort_spend_reservation(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        reserved_sats: u64,
        rejected_decision: Option<PolicyDecision>,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let did = decision_id.0.clone();

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            let sats_i64 = u64_to_i64(reserved_sats, "reserved_sats")?;
            tx.execute(
                "UPDATE sessions
                 SET reserved_sats = reserved_sats - ?1,
                     updated_at = ?2
                 WHERE session_id = ?3 AND reserved_sats >= ?1",
                params![sats_i64, now, sid],
            )
            .map_err(map_sqlite_err)?;

            tx.execute(
                "DELETE FROM inflight_operations WHERE session_id = ?1 AND decision_id = ?2",
                params![sid, did],
            )
            .map_err(map_sqlite_err)?;

            if let Some(decision) = &rejected_decision {
                insert_decision_tx(&tx, decision)?;
            }

            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn begin_session_recovery(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
        idempotency_key: &str,
        request_hash: &str,
        destination: &Destination,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let did = decision_id.0.clone();
        let idem_key = idempotency_key.to_string();
        let req_hash = request_hash.to_string();
        let dest = destination.0.clone();

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            let existing = query_inflight(&tx, &sid)?;
            if let Some(op) = existing {
                if op.op_kind != InflightOpKind::SessionRecovery
                    || op.idempotency_key != idem_key
                    || op.request_hash != req_hash
                {
                    return Err(VtxorunError::IdempotencyConflict(idem_key));
                }
            }

            let session = query_session(&tx, &sid)?
                .ok_or_else(|| VtxorunError::SessionNotFound(sid.clone()))?;
            if matches!(
                session.status,
                SessionStatus::PendingFunding | SessionStatus::Active | SessionStatus::Paused
            ) {
                tx.execute(
                    "UPDATE sessions SET status = 'EXPIRED_RECOVERY', updated_at = ?1
                     WHERE session_id = ?2",
                    params![now, sid],
                )
                .map_err(map_sqlite_err)?;
            }

            tx.execute(
                "INSERT INTO inflight_operations (
                    session_id, decision_id, idempotency_key, op_kind, request_hash,
                    amount_sats, destination, bark_cursor_movement_id, created_at, updated_at
                ) VALUES (?1, ?2, ?3, 'SESSION_RECOVERY', ?4, 0, ?5, NULL, ?6, ?6)
                ON CONFLICT(session_id) DO UPDATE SET
                    updated_at = excluded.updated_at",
                params![sid, did, idem_key, req_hash, dest, now],
            )
            .map_err(map_sqlite_err)?;

            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn abort_session_recovery(
        &self,
        session_id: &SessionId,
        decision_id: &DecisionId,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let did = decision_id.0.clone();
        self.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM inflight_operations
                 WHERE session_id = ?1 AND decision_id = ?2 AND op_kind = 'SESSION_RECOVERY'",
                params![sid, did],
            )
            .map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn commit_session_recovery(
        &self,
        session_id: &SessionId,
        settled: bool,
        decision: Option<PolicyDecision>,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            if settled {
                tx.execute(
                    "UPDATE sessions SET status = 'CLOSED', updated_at = ?1 WHERE session_id = ?2",
                    params![now, sid],
                )
                .map_err(map_sqlite_err)?;

                tx.execute(
                    "DELETE FROM inflight_operations WHERE session_id = ?1 AND op_kind = 'SESSION_RECOVERY'",
                    params![sid],
                )
                .map_err(map_sqlite_err)?;

                if let Some(d) = &decision {
                    insert_decision_tx(&tx, d)?;
                }
            }

            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn metrics_snapshot(&self) -> Result<StoreMetricsSnapshot, VtxorunError> {
        self.with_conn(move |conn| {
            let mut snap = StoreMetricsSnapshot::default();

            let mut stmt = conn
                .prepare("SELECT status, COUNT(*) FROM sessions GROUP BY status")
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    let status: String = row.get(0)?;
                    let count: i64 = row.get(1)?;
                    Ok((status, count.max(0) as u64))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                snap.sessions_by_status.push(row.map_err(map_sqlite_err)?);
            }

            let (cap, spent, reserved): (i64, i64, i64) = conn
                .query_row(
                    "SELECT COALESCE(SUM(cap_sats), 0), COALESCE(SUM(spent_sats), 0), COALESCE(SUM(reserved_sats), 0) FROM sessions",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(map_sqlite_err)?;
            snap.total_cap_sats = cap.max(0) as u64;
            snap.total_spent_sats = spent.max(0) as u64;
            snap.total_reserved_sats = reserved.max(0) as u64;

            let inflight: i64 = conn
                .query_row("SELECT COUNT(*) FROM inflight_operations", [], |row| {
                    row.get(0)
                })
                .map_err(map_sqlite_err)?;
            snap.inflight_operations_count = inflight.max(0) as u64;

            let mut dstmt = conn
                .prepare(
                    "SELECT action, outcome, COUNT(*) FROM policy_decisions GROUP BY action, outcome",
                )
                .map_err(map_sqlite_err)?;
            let drows = dstmt
                .query_map([], |row| {
                    let action: String = row.get(0)?;
                    let outcome: String = row.get(1)?;
                    let count: i64 = row.get(2)?;
                    Ok((action, outcome, count.max(0) as u64))
                })
                .map_err(map_sqlite_err)?;
            for row in drows {
                snap.decisions_by_action_outcome
                    .push(row.map_err(map_sqlite_err)?);
            }

            Ok(snap)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Secp256k1, SecretKey};

    fn sample_session(id: &str) -> Session {
        let secp = Secp256k1::new();
        let agent_pk =
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[0x01; 32]).unwrap());
        let policy_pk =
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[0x02; 32]).unwrap());
        let recovery_pk =
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[0x03; 32]).unwrap());
        let agent_rec_pk =
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[0x04; 32]).unwrap());
        let treasury = vtxorun_core::derive_treasury(
            agent_rec_pk,
            recovery_pk,
            144,
            bitcoin::Network::Signet,
        )
        .unwrap();
        Session {
            session_id: SessionId(id.to_string()),
            status: SessionStatus::Active,
            policy_lock: PolicyLock {
                agent_pubkey: agent_pk,
                policy_pubkey: policy_pk,
                recovery_pubkey: recovery_pk,
                csv_delay_blocks: 144,
            },
            agent_recovery_pubkey: agent_rec_pk,
            server_recovery_pubkey: recovery_pk,
            recovery_csv_blocks: 144,
            treasury_address: treasury.treasury_address.clone(),
            treasury_internal_key_hex: treasury.treasury_internal_key_hex,
            treasury_destination: Destination(treasury.treasury_address),
            cap_sats: 10_000,
            spent_sats: 0,
            reserved_sats: 0,
            allowlisted_destinations: vec![Destination("tark1payee".to_string())],
            expires_at: 2_000,
            created_at: 1_000,
            updated_at: 1_000,
        }
    }

    #[tokio::test]
    async fn v2_migration_is_idempotent_and_drops_shadow_tables() {
        let store = SqliteStore::in_memory().unwrap();
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();

        let (has_wallets, has_inflight, has_vtxo_inv) = store
            .with_conn(|conn| {
                Ok((
                    table_exists(conn, "session_wallets")?,
                    table_exists(conn, "inflight_operations")?,
                    table_exists(conn, "vtxo_inventory")?,
                ))
            })
            .await
            .unwrap();
        assert!(has_wallets);
        assert!(has_inflight);
        assert!(!has_vtxo_inv);
    }

    #[tokio::test]
    async fn v2_migration_refuses_destructive_drop_when_legacy_vtxos_unsettled() {
        let store = SqliteStore::in_memory().unwrap();
        let sess = sample_session("legacy-1");
        let agent_hex = sess.policy_lock.agent_pubkey.to_string();
        let policy_hex = sess.policy_lock.policy_pubkey.to_string();
        let recovery_hex = sess.policy_lock.recovery_pubkey.to_string();
        let lock_hex = sess.policy_lock.canonical_lock_hex();
        let treasury = sess.treasury_address.clone();

        store
            .with_conn(move |conn| {
                conn.execute_batch(INIT_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
                conn.execute(
                    "INSERT INTO sessions (
                        session_id, status, agent_pubkey, policy_pubkey, recovery_pubkey,
                        treasury_destination, policy_lock_hex, csv_delay_blocks,
                        cap_sats, spent_sats, reserved_sats, allowlist_json,
                        expires_at, created_at, updated_at
                    ) VALUES ('legacy-1', 'ACTIVE', ?1, ?2, ?3, ?4, ?5, 144, 10000, 0, 0, '[]', 2000, 1000, 1000)",
                    params![agent_hex, policy_hex, recovery_hex, treasury, lock_hex],
                )
                .map_err(map_sqlite_err)?;
                conn.execute(
                    "INSERT INTO vtxo_inventory (
                        vtxo_id, session_id, outpoint, amount_sats, status, policy_lock_hex,
                        anchor_height, expiry_height, created_at, updated_at
                    ) VALUES ('v1', 'legacy-1', '0000000000000000000000000000000000000000000000000000000000000000:0', 5000, 'AVAILABLE', ?1, 100, 200, 1000, 1000)",
                    params![lock_hex],
                )
                .map_err(map_sqlite_err)?;
                Ok(())
            })
            .await
            .unwrap();

        let err = store.migrate().await.unwrap_err();
        assert!(matches!(err, VtxorunError::Storage(_)));
        assert!(err.to_string().contains("unsettled vTXO"));
    }

    #[tokio::test]
    async fn reserve_commit_replay_and_inflight_journal_work_atomically() {
        let store = SqliteStore::in_memory().unwrap();
        store.migrate().await.unwrap();
        let sess = sample_session("s1");
        store.create_session(sess.clone()).await.unwrap();

        let dest = Destination("tark1payee".to_string());
        let res = match store
            .reserve_spend_or_replay(&sess.session_id, "k1", "hash1", &dest, 4_000, Some(7), 1_500)
            .await
            .unwrap()
        {
            ReserveOutcome::Reserved(r) => r,
            other => panic!("expected fresh reservation, got {other:?}"),
        };

        // Inflight journal row is recorded and blocks concurrent overlapping reservation.
        let inflight = store
            .get_inflight_operation(&sess.session_id)
            .await
            .unwrap()
            .expect("inflight row must exist");
        assert_eq!(inflight.bark_cursor_movement_id, Some(7));
        assert_eq!(inflight.amount_sats, 4_000);
        let overlap = store
            .reserve_spend_or_replay(&sess.session_id, "k2", "hash2", &dest, 1_000, Some(7), 1_500)
            .await
            .unwrap_err();
        assert!(matches!(overlap, VtxorunError::InflightConflict(_)));

        let decision = PolicyDecision {
            decision_id: res.decision_id.clone(),
            session_id: sess.session_id.clone(),
            idempotency_key: "k1".to_string(),
            action: PolicyAction::ArkoorSpend,
            outcome: DecisionOutcome::Approved,
            requested_sats: 4_000,
            fee_sats: 0,
            destination: Some(dest.clone()),
            movement_id: Some("bark:movement:8".to_string()),
            request_hash: "hash1".to_string(),
            rejection_reason: None,
            decision_payload_json: Some("{\"ok\":true}".to_string()),
            created_at: 1_500,
        };
        store
            .commit_spend_decision(&sess.session_id, &res.decision_id, 4_000, decision, 1_500)
            .await
            .unwrap();

        assert!(store
            .get_inflight_operation(&sess.session_id)
            .await
            .unwrap()
            .is_none());
        let updated = store.get_session(&sess.session_id).await.unwrap().unwrap();
        assert_eq!(updated.spent_sats, 4_000);
        assert_eq!(updated.reserved_sats, 0);

        // Idempotent replay works and conflicting payload fails.
        match store
            .reserve_spend_or_replay(&sess.session_id, "k1", "hash1", &dest, 4_000, Some(8), 1_501)
            .await
            .unwrap()
        {
            ReserveOutcome::Replayed(d) => assert_eq!(d.movement_id.as_deref(), Some("bark:movement:8")),
            other => panic!("expected replay, got {other:?}"),
        }
        let conflict = store
            .reserve_spend_or_replay(&sess.session_id, "k1", "hash-diff", &dest, 4_000, Some(8), 1_501)
            .await
            .unwrap_err();
        assert!(matches!(conflict, VtxorunError::IdempotencyConflict(_)));
    }

    #[tokio::test]
    async fn lightning_reserve_pending_retry_and_fee_headroom_refund() {
        let store = SqliteStore::in_memory().unwrap();
        store.migrate().await.unwrap();
        store.migrate().await.unwrap(); // idempotent 0007 re-run
        let sess = sample_session("ln-s1");
        store.create_session(sess.clone()).await.unwrap();

        let dest = Destination("ln:node:02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        // Reserve 100 sat invoice + 50 sat max_fee = 150 sats.
        let res = match store
            .reserve_lightning_pay_or_replay(
                &sess.session_id,
                "ln-k1",
                "ln-hash1",
                &dest,
                150,
                100,
                Some("11".repeat(32).as_str()),
                Some(L402Scheme::L402),
                Some("AgELbWFj"),
                Some(3),
                1_500,
            )
            .await
            .unwrap()
        {
            ReserveOutcome::Reserved(r) => r,
            other => panic!("expected Reserved, got {other:?}"),
        };

        // Retrying the same key while in-flight returns InflightPending with L402 metadata intact.
        match store
            .reserve_lightning_pay_or_replay(
                &sess.session_id,
                "ln-k1",
                "ln-hash1",
                &dest,
                150,
                100,
                Some("11".repeat(32).as_str()),
                Some(L402Scheme::L402),
                Some("AgELbWFj"),
                Some(3),
                1_501,
            )
            .await
            .unwrap()
        {
            ReserveOutcome::InflightPending(op) => {
                assert_eq!(op.op_kind, InflightOpKind::LightningPay);
                assert_eq!(op.amount_sats, 150);
                assert_eq!(op.invoice_amount_sats, Some(100));
                assert_eq!(op.l402_scheme.as_deref(), Some("L402"));
                assert_eq!(op.l402_macaroon.as_deref(), Some("AgELbWFj"));
            }
            other => panic!("expected InflightPending, got {other:?}"),
        }

        // Same key with mismatched request hash rejects with IdempotencyConflict.
        let err = store
            .reserve_lightning_pay_or_replay(
                &sess.session_id,
                "ln-k1",
                "ln-hash-diff",
                &dest,
                150,
                100,
                Some("11".repeat(32).as_str()),
                Some(L402Scheme::L402),
                Some("AgELbWFj"),
                Some(3),
                1_501,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, VtxorunError::IdempotencyConflict(_)));

        // Commit actual spend = 100 + 3 sat fee = 103 sats; 47 sats fee headroom refunded.
        let decision = PolicyDecision {
            decision_id: res.decision_id.clone(),
            session_id: sess.session_id.clone(),
            idempotency_key: "ln-k1".to_string(),
            action: PolicyAction::LightningPay,
            outcome: DecisionOutcome::Approved,
            requested_sats: 100,
            fee_sats: 3,
            destination: Some(dest),
            movement_id: Some("bark:movement:4".to_string()),
            request_hash: "ln-hash1".to_string(),
            rejection_reason: None,
            decision_payload_json: Some("{\"preimage_hex\":\"aa\"}".to_string()),
            created_at: 1_502,
        };
        store
            .commit_spend_decision_with_actual(
                &sess.session_id,
                &res.decision_id,
                150,
                103,
                decision,
                1_502,
            )
            .await
            .unwrap();

        let updated = store.get_session(&sess.session_id).await.unwrap().unwrap();
        assert_eq!(updated.spent_sats, 103);
        assert_eq!(updated.reserved_sats, 0);
        assert_eq!(updated.remaining_cap_sats(), 10_000 - 103);
    }
}
