use std::str::FromStr;
use std::sync::{Arc, Mutex};

use vtxorun_core::{
    VtxorunError, DecisionId, DecisionOutcome, Destination, DiscoveredVtxo, PolicyAction,
    PolicyDecision, PolicyError, PolicyLock, RefreshConflict, Session, SessionFunding, SessionId,
    SessionStatus, UnassignedFunding, VtxoId, VtxoRecord, VtxoStatus,
};
use async_trait::async_trait;
use bitcoin::OutPoint;
use rusqlite::{params, Connection, OptionalExtension};
use secp256k1::PublicKey;

/// Embedded initial SQLite migration SQL.
pub const INIT_MIGRATION_SQL: &str = include_str!("../../../migrations/0001_init.sql");
/// Embedded session-scoped idempotency migration SQL.
pub const SESSION_SCOPED_IDEMPOTENCY_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0002_session_scoped_idempotency.sql");
/// Embedded in-flight recovery intent migration SQL.
pub const RECOVERY_INTENTS_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0003_recovery_intents.sql");
/// Embedded session treasury metadata migration SQL.
pub const SESSION_TREASURY_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0004_session_treasury.sql");
/// Embedded session funding address and late/unassigned funding migration SQL.
pub const SESSION_FUNDING_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0005_session_funding.sql");

/// Atomic reservation returned when reserving a vTXO and session budget for a spend.
#[derive(Debug, Clone)]
pub struct SpendReservation {
    pub session: Session,
    pub vtxo: VtxoRecord,
    pub decision_id: DecisionId,
}

/// Result of attempting an atomic spend reservation with idempotency check.
#[derive(Debug, Clone)]
pub enum ReserveOutcome {
    Reserved(SpendReservation),
    Replayed(PolicyDecision),
}

/// Persistence contract for sessions, vTXO inventory, and idempotent policy decisions.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn migrate(&self) -> Result<(), VtxorunError>;

    async fn create_session(&self, session: Session) -> Result<Session, VtxorunError>;

    async fn get_session(&self, session_id: &SessionId) -> Result<Option<Session>, VtxorunError>;

    async fn update_session_status(
        &self,
        session_id: &SessionId,
        expected_status: SessionStatus,
        new_status: SessionStatus,
        updated_at: i64,
    ) -> Result<Session, VtxorunError>;

    async fn insert_vtxo(&self, vtxo: VtxoRecord) -> Result<VtxoRecord, VtxorunError>;

    async fn vtxo_exists_by_outpoint(
        &self,
        outpoint: &OutPoint,
    ) -> Result<bool, VtxorunError>;

    async fn list_session_vtxos(
        &self,
        session_id: &SessionId,
        status_filter: Option<VtxoStatus>,
    ) -> Result<Vec<VtxoRecord>, VtxorunError>;

    async fn get_decision_by_idempotency_key(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
    ) -> Result<Option<PolicyDecision>, VtxorunError>;

    async fn record_decision(&self, decision: PolicyDecision) -> Result<(), VtxorunError>;

    async fn reserve_spend_or_replay(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
        request_hash: &str,
        requested_sats: u64,
        fee_sats: u64,
        min_expiry_height_exclusive: u32,
        pending_refresh_conflicts: Vec<RefreshConflict>,
        now: i64,
    ) -> Result<ReserveOutcome, VtxorunError>;

    async fn commit_spend_decision(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        reserved_sats: u64,
        spent_txid: &str,
        change_vtxo: Option<VtxoRecord>,
        decision: PolicyDecision,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn abort_spend_reservation(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        decision_id: &DecisionId,
        reserved_sats: u64,
        rejected_decision: Option<PolicyDecision>,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn commit_recovery_sweep(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        sweep_txid: &str,
        decision: PolicyDecision,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn begin_recovery_sweep(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        idempotency_key: &str,
        request_hash: &str,
        now: i64,
    ) -> Result<(), VtxorunError>;

    async fn get_session_funding(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionFunding>, VtxorunError>;

    async fn insert_session_funding(
        &self,
        funding: SessionFunding,
    ) -> Result<SessionFunding, VtxorunError>;

    async fn get_vtxo_by_outpoint(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<VtxoRecord>, VtxorunError>;

    async fn bind_pending_funding_vtxos(
        &self,
        session_id: &SessionId,
        expected_user_pubkey: &PublicKey,
        expected_policy_lock_hex: &str,
        vtxos: Vec<DiscoveredVtxo>,
        now: i64,
    ) -> Result<Session, VtxorunError>;

    async fn record_unassigned_funding(
        &self,
        record: UnassignedFunding,
    ) -> Result<(), VtxorunError>;

    async fn list_unassigned_funding(
        &self,
        session_id: Option<&SessionId>,
    ) -> Result<Vec<UnassignedFunding>, VtxorunError>;

    /// Whether this session predates the session-funding migration and therefore
    /// has no stable funding-address binding.
    async fn is_legacy_session(&self, session_id: &SessionId) -> Result<bool, VtxorunError>;
}

/// SQLite-backed implementation of [`SessionStore`] using `BEGIN IMMEDIATE` transactions
/// for atomic spend reservations and strict `idempotency_key` enforcement.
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

    let (agent_recovery_pubkey, server_recovery_pubkey, recovery_csv_blocks, treasury_address, treasury_internal_key_hex) =
        match (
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
            "legacy session {} requires migration: invalid Bitcoin treasury address",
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

fn row_to_vtxo(row: &rusqlite::Row<'_>) -> Result<VtxoRecord, VtxorunError> {
    let vtxo_id = VtxoId(row.get::<_, String>(0).map_err(map_sqlite_err)?);
    let session_id = SessionId(row.get::<_, String>(1).map_err(map_sqlite_err)?);
    let outpoint_str = row.get::<_, String>(2).map_err(map_sqlite_err)?;
    let outpoint = OutPoint::from_str(&outpoint_str)
        .map_err(|e| VtxorunError::Storage(format!("invalid outpoint '{outpoint_str}': {e}")))?;
    let amount_sats = i64_to_u64(
        row.get::<_, i64>(3).map_err(map_sqlite_err)?,
        "amount_sats",
    )?;
    let status = VtxoStatus::from_str(&row.get::<_, String>(4).map_err(map_sqlite_err)?)?;
    let policy_lock_hex = row.get::<_, String>(5).map_err(map_sqlite_err)?;
    let anchor_height = i64_to_u32(
        row.get::<_, i64>(6).map_err(map_sqlite_err)?,
        "anchor_height",
    )?;
    let expiry_height = i64_to_u32(
        row.get::<_, i64>(7).map_err(map_sqlite_err)?,
        "expiry_height",
    )?;
    let exit_depth = u16::try_from(row.get::<_, i64>(8).map_err(map_sqlite_err)?).map_err(|_| {
        VtxorunError::Storage("invalid exit_depth value".to_string())
    })?;
    let reserved_by_decision_id = row
        .get::<_, Option<String>>(9)
        .map_err(map_sqlite_err)?
        .map(DecisionId);
    let spent_by_txid = row.get::<_, Option<String>>(10).map_err(map_sqlite_err)?;
    let created_at = row.get::<_, i64>(11).map_err(map_sqlite_err)?;
    let updated_at = row.get::<_, i64>(12).map_err(map_sqlite_err)?;

    Ok(VtxoRecord {
        vtxo_id,
        session_id,
        outpoint,
        amount_sats,
        status,
        policy_lock_hex,
        anchor_height,
        expiry_height,
        exit_depth,
        reserved_by_decision_id,
        spent_by_txid,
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
    let vtxo_id = row
        .get::<_, Option<String>>(8)
        .map_err(map_sqlite_err)?
        .map(VtxoId);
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
        vtxo_id,
        request_hash,
        rejection_reason,
        decision_payload_json,
        created_at,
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
                    requested_sats, fee_sats, destination, vtxo_id, request_hash,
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

fn query_session_funding(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<SessionFunding>, VtxorunError> {
    let mut stmt = conn
        .prepare(
            "SELECT session_id, address, key_index, user_pubkey, created_at
             FROM session_funding
             WHERE session_id = ?1",
        )
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query(params![session_id]).map_err(map_sqlite_err)?;
    match rows.next().map_err(map_sqlite_err)? {
        Some(row) => {
            let sid = SessionId(row.get::<_, String>(0).map_err(map_sqlite_err)?);
            let address = row.get::<_, String>(1).map_err(map_sqlite_err)?;
            let key_index = i64_to_u32(
                row.get::<_, i64>(2).map_err(map_sqlite_err)?,
                "key_index",
            )?;
            let pubkey_hex = row.get::<_, String>(3).map_err(map_sqlite_err)?;
            let user_pubkey = PublicKey::from_str(&pubkey_hex)
                .map_err(|e| VtxorunError::Storage(format!("invalid session funding pubkey: {e}")))?;
            let created_at = row.get::<_, i64>(4).map_err(map_sqlite_err)?;
            Ok(Some(SessionFunding {
                session_id: sid,
                address,
                key_index,
                user_pubkey,
                created_at,
            }))
        }
        None => Ok(None),
    }
}

const VTXO_COLUMNS: &str = "vtxo_id, session_id, outpoint, amount_sats, status, policy_lock_hex, anchor_height, expiry_height, exit_depth, reserved_by_decision_id, spent_by_txid, created_at, updated_at";

fn query_vtxo_by_outpoint(
    conn: &Connection,
    outpoint: &str,
) -> Result<Option<VtxoRecord>, VtxorunError> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {VTXO_COLUMNS} FROM vtxo_inventory WHERE outpoint = ?1"
        ))
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query(params![outpoint]).map_err(map_sqlite_err)?;
    match rows.next().map_err(map_sqlite_err)? {
        Some(row) => Ok(Some(row_to_vtxo(row)?)),
        None => Ok(None),
    }
}

fn row_to_unassigned(row: &rusqlite::Row<'_>) -> Result<UnassignedFunding, VtxorunError> {
    let outpoint_str = row.get::<_, String>(0).map_err(map_sqlite_err)?;
    let outpoint = OutPoint::from_str(&outpoint_str)
        .map_err(|e| VtxorunError::Storage(format!("invalid unassigned outpoint: {e}")))?;
    let session_id = SessionId(row.get::<_, String>(1).map_err(map_sqlite_err)?);
    let address = row.get::<_, String>(2).map_err(map_sqlite_err)?;
    let pubkey_hex = row.get::<_, String>(3).map_err(map_sqlite_err)?;
    let user_pubkey = PublicKey::from_str(&pubkey_hex)
        .map_err(|e| VtxorunError::Storage(format!("invalid unassigned pubkey: {e}")))?;
    let amount_sats = i64_to_u64(row.get::<_, i64>(4).map_err(map_sqlite_err)?, "amount_sats")?;
    let anchor_height = i64_to_u32(
        row.get::<_, i64>(5).map_err(map_sqlite_err)?,
        "anchor_height",
    )?;
    let expiry_height = i64_to_u32(
        row.get::<_, i64>(6).map_err(map_sqlite_err)?,
        "expiry_height",
    )?;
    let exit_depth = u16::try_from(row.get::<_, i64>(7).map_err(map_sqlite_err)?)
        .map_err(|_| VtxorunError::Storage("invalid unassigned exit_depth".to_string()))?;
    let reason = row.get::<_, String>(8).map_err(map_sqlite_err)?;
    let discovered_at = row.get::<_, i64>(9).map_err(map_sqlite_err)?;
    Ok(UnassignedFunding {
        outpoint,
        session_id,
        address,
        user_pubkey,
        amount_sats,
        anchor_height,
        expiry_height,
        exit_depth,
        reason,
        discovered_at,
    })
}

fn insert_vtxo_tx(conn: &Connection, vtxo: &VtxoRecord) -> Result<(), VtxorunError> {
    conn.execute(
        "INSERT INTO vtxo_inventory (
            vtxo_id, session_id, outpoint, amount_sats, status, policy_lock_hex,
            anchor_height, expiry_height, exit_depth, reserved_by_decision_id,
            spent_by_txid, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            vtxo.vtxo_id.0,
            vtxo.session_id.0,
            vtxo.outpoint.to_string(),
            u64_to_i64(vtxo.amount_sats, "amount_sats")?,
            vtxo.status.as_str(),
            vtxo.policy_lock_hex,
            i64::from(vtxo.anchor_height),
            i64::from(vtxo.expiry_height),
            i64::from(vtxo.exit_depth),
            vtxo.reserved_by_decision_id.as_ref().map(|d| &d.0),
            vtxo.spent_by_txid,
            vtxo.created_at,
            vtxo.updated_at,
        ],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn insert_decision_tx(conn: &Connection, d: &PolicyDecision) -> Result<(), VtxorunError> {
    conn.execute(
        "INSERT INTO policy_decisions (
            decision_id, session_id, idempotency_key, action, outcome,
            requested_sats, fee_sats, destination, vtxo_id, request_hash,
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
            d.vtxo_id.as_ref().map(|x| &x.0),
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
            conn.execute_batch(INIT_MIGRATION_SQL)
                .map_err(map_sqlite_err)?;
            conn.execute_batch(SESSION_SCOPED_IDEMPOTENCY_MIGRATION_SQL)
                .map_err(map_sqlite_err)?;
            conn.execute_batch(RECOVERY_INTENTS_MIGRATION_SQL)
                .map_err(map_sqlite_err)?;
            conn.execute_batch(SESSION_TREASURY_MIGRATION_SQL)
                .map_err(map_sqlite_err)?;
            let had_session_funding = table_exists(conn, "session_funding")?;
            let had_legacy_markers = table_exists(conn, "legacy_sessions")?;
            conn.execute_batch(SESSION_FUNDING_MIGRATION_SQL)
                .map_err(map_sqlite_err)?;
            if !had_session_funding || !had_legacy_markers {
                conn.execute(
                    "INSERT OR IGNORE INTO legacy_sessions (session_id, marked_at)
                     SELECT s.session_id, 0
                     FROM sessions s
                     LEFT JOIN session_funding f ON f.session_id = s.session_id
                     WHERE f.session_id IS NULL",
                    [],
                )
                .map_err(map_sqlite_err)?;
            }
            let has_exit_depth = {
                let mut stmt = conn
                    .prepare("PRAGMA table_info(vtxo_inventory)")
                    .map_err(map_sqlite_err)?;
                let mut rows = stmt.query([]).map_err(map_sqlite_err)?;
                let mut found = false;
                while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                    if row.get::<_, String>(1).map_err(map_sqlite_err)? == "exit_depth" {
                        found = true;
                        break;
                    }
                }
                found
            };
            if !has_exit_depth {
                conn.execute_batch(
                    "ALTER TABLE vtxo_inventory ADD COLUMN exit_depth INTEGER NOT NULL DEFAULT 0;",
                )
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

    async fn insert_vtxo(&self, vtxo: VtxoRecord) -> Result<VtxoRecord, VtxorunError> {
        self.with_conn(move |conn| {
            insert_vtxo_tx(conn, &vtxo)?;
            Ok(vtxo)
        })
        .await
    }

    async fn vtxo_exists_by_outpoint(
        &self,
        outpoint: &OutPoint,
    ) -> Result<bool, VtxorunError> {
        let outpoint = outpoint.to_string();
        self.with_conn(move |conn| {
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM vtxo_inventory WHERE outpoint = ?1)",
                    params![outpoint],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_err)?;
            Ok(exists != 0)
        })
        .await
    }

    async fn list_session_vtxos(
        &self,
        session_id: &SessionId,
        status_filter: Option<VtxoStatus>,
    ) -> Result<Vec<VtxoRecord>, VtxorunError> {
        let sid = session_id.0.clone();
        self.with_conn(move |conn| {
            let mut out = Vec::new();
            match status_filter {
                Some(status) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT vtxo_id, session_id, outpoint, amount_sats, status,
                                    policy_lock_hex, anchor_height, expiry_height, exit_depth,
                                    reserved_by_decision_id, spent_by_txid, created_at, updated_at
                             FROM vtxo_inventory
                             WHERE session_id = ?1 AND status = ?2
                             ORDER BY created_at ASC, amount_sats ASC",
                        )
                        .map_err(map_sqlite_err)?;
                    let mut rows = stmt
                        .query(params![sid, status.as_str()])
                        .map_err(map_sqlite_err)?;
                    while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                        out.push(row_to_vtxo(row)?);
                    }
                }
                None => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT vtxo_id, session_id, outpoint, amount_sats, status,
                                    policy_lock_hex, anchor_height, expiry_height, exit_depth,
                                    reserved_by_decision_id, spent_by_txid, created_at, updated_at
                             FROM vtxo_inventory
                             WHERE session_id = ?1
                             ORDER BY created_at ASC, amount_sats ASC",
                        )
                        .map_err(map_sqlite_err)?;
                    let mut rows = stmt.query(params![sid]).map_err(map_sqlite_err)?;
                    while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                        out.push(row_to_vtxo(row)?);
                    }
                }
            }
            Ok(out)
        })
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

    async fn record_decision(&self, decision: PolicyDecision) -> Result<(), VtxorunError> {
        self.with_conn(move |conn| insert_decision_tx(conn, &decision))
            .await
    }

    async fn reserve_spend_or_replay(
        &self,
        session_id: &SessionId,
        idempotency_key: &str,
        request_hash: &str,
        requested_sats: u64,
        fee_sats: u64,
        min_expiry_height_exclusive: u32,
        pending_refresh_conflicts: Vec<RefreshConflict>,
        now: i64,
    ) -> Result<ReserveOutcome, VtxorunError> {
        let sid = session_id.0.clone();
        let idem_key = idempotency_key.to_string();
        let req_hash = request_hash.to_string();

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

            // 2. Load session & check status, expiry, and cap atomically.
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

            // 3. Select the smallest AVAILABLE vTXO covering requested_sats + fee_sats.
            let required_vtxo_sats = requested_sats
                .checked_add(fee_sats)
                .ok_or_else(|| VtxorunError::InvalidRequest("sats overflow".to_string()))?;

            let candidate: Option<VtxoRecord> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT vtxo_id, session_id, outpoint, amount_sats, status,
                                policy_lock_hex, anchor_height, expiry_height, exit_depth,
                                reserved_by_decision_id, spent_by_txid, created_at, updated_at
                         FROM vtxo_inventory
                         WHERE session_id = ?1
                           AND status = 'AVAILABLE'
                           AND amount_sats >= ?2
                           AND expiry_height > ?3
                         ORDER BY expiry_height ASC, exit_depth DESC, amount_sats ASC, created_at ASC
                         LIMIT 1",
                    )
                    .map_err(map_sqlite_err)?;
                stmt.query_row(
                    params![
                        sid,
                        u64_to_i64(required_vtxo_sats, "required_vtxo_sats")?,
                        i64::from(min_expiry_height_exclusive)
                    ],
                    |row| Ok(row_to_vtxo(row)),
                )
                .optional()
                .map_err(map_sqlite_err)?
                .transpose()?
            };

            let mut vtxo = candidate.ok_or(VtxorunError::NoSpendableVtxo(required_vtxo_sats))?;
            if let Some(conflict) = pending_refresh_conflicts
                .iter()
                .find(|conflict| conflict.outpoint == vtxo.outpoint)
            {
                return Err(VtxorunError::PendingRefreshConflict {
                    outpoint: conflict.outpoint.to_string(),
                    round_id: conflict.round_id.clone(),
                    movement_id: conflict.movement_id.clone(),
                    state: conflict.state.clone(),
                    reason: conflict.reason.clone(),
                });
            }
            let decision_id = DecisionId::new();

            // 4. Atomically reserve budget on `sessions` and lock vTXO in `vtxo_inventory`.
            let req_i64 = u64_to_i64(requested_sats, "requested_sats")?;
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

            let vtxo_rows = tx
                .execute(
                    "UPDATE vtxo_inventory
                     SET status = 'RESERVED',
                         reserved_by_decision_id = ?1,
                         updated_at = ?2
                     WHERE vtxo_id = ?3 AND status = 'AVAILABLE'",
                    params![decision_id.0, now, vtxo.vtxo_id.0],
                )
                .map_err(map_sqlite_err)?;
            if vtxo_rows != 1 {
                return Err(VtxorunError::NoSpendableVtxo(required_vtxo_sats));
            }

            vtxo.status = VtxoStatus::Reserved;
            vtxo.reserved_by_decision_id = Some(decision_id.clone());
            vtxo.updated_at = now;

            tx.commit().map_err(map_sqlite_err)?;

            // Note: we pass the session snapshot with spent_sats = committed_sats (before this
            // reservation) so PolicySigner validates committed_sats + requested_sats <= cap_sats.
            let mut snapshot = session;
            snapshot.spent_sats = committed_sats;

            Ok(ReserveOutcome::Reserved(SpendReservation {
                session: snapshot,
                vtxo,
                decision_id,
            }))
        })
        .await
    }

    async fn commit_spend_decision(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        reserved_sats: u64,
        spent_txid: &str,
        change_vtxo: Option<VtxoRecord>,
        decision: PolicyDecision,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let vid = vtxo_id.0.clone();
        let txid = spent_txid.to_string();

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            let sats_i64 = u64_to_i64(reserved_sats, "reserved_sats")?;
            let sess_rows = tx
                .execute(
                    "UPDATE sessions
                     SET reserved_sats = reserved_sats - ?1,
                         spent_sats = spent_sats + ?1,
                         updated_at = ?2
                     WHERE session_id = ?3
                       AND reserved_sats >= ?1
                       AND spent_sats + ?1 <= cap_sats",
                    params![sats_i64, now, sid],
                )
                .map_err(map_sqlite_err)?;
            if sess_rows != 1 {
                return Err(VtxorunError::Storage(
                    "failed to finalize session spent_sats from reservation".to_string(),
                ));
            }

            let vtxo_rows = tx
                .execute(
                    "UPDATE vtxo_inventory
                     SET status = 'SPENT_OFFCHAIN',
                         spent_by_txid = ?1,
                         updated_at = ?2
                     WHERE vtxo_id = ?3
                       AND status = 'RESERVED'
                       AND reserved_by_decision_id = ?4",
                    params![txid, now, vid, decision.decision_id.0],
                )
                .map_err(map_sqlite_err)?;
            if vtxo_rows != 1 {
                return Err(VtxorunError::Storage(
                    "failed to mark reserved vTXO as SPENT_OFFCHAIN".to_string(),
                ));
            }

            if let Some(change) = &change_vtxo {
                insert_vtxo_tx(&tx, change)?;
            }

            insert_decision_tx(&tx, &decision)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn abort_spend_reservation(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        decision_id: &DecisionId,
        reserved_sats: u64,
        rejected_decision: Option<PolicyDecision>,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let vid = vtxo_id.0.clone();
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
                "UPDATE vtxo_inventory
                 SET status = 'AVAILABLE',
                     reserved_by_decision_id = NULL,
                     updated_at = ?1
                 WHERE vtxo_id = ?2
                   AND status = 'RESERVED'
                   AND reserved_by_decision_id = ?3",
                params![now, vid, did],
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

    async fn begin_recovery_sweep(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        idempotency_key: &str,
        request_hash: &str,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let vid = vtxo_id.0.clone();
        let idem_key = idempotency_key.to_string();
        let req_hash = request_hash.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT idempotency_key, request_hash
                     FROM recovery_intents
                     WHERE vtxo_id = ?1",
                    params![vid],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(map_sqlite_err)?;
            if let Some((existing_key, existing_hash)) = existing {
                if existing_key != idem_key || existing_hash != req_hash {
                    return Err(VtxorunError::IdempotencyConflict(idem_key));
                }
            }

            let rows = tx
                .execute(
                    "UPDATE vtxo_inventory
                     SET status = 'SWEEPING',
                         updated_at = ?1
                     WHERE vtxo_id = ?2
                       AND session_id = ?3
                       AND status IN ('AVAILABLE', 'RESERVED', 'SWEEPING')",
                    params![now, vid, sid],
                )
                .map_err(map_sqlite_err)?;
            if rows != 1 {
                return Err(VtxorunError::InvalidRequest(format!(
                    "vtxo {vid} cannot transition to SWEEPING"
                )));
            }
            tx.execute(
                "INSERT INTO recovery_intents (
                    vtxo_id, session_id, idempotency_key, request_hash, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(vtxo_id) DO UPDATE SET
                    idempotency_key = excluded.idempotency_key,
                    request_hash = excluded.request_hash,
                    updated_at = excluded.updated_at",
                params![vid, sid, idem_key, req_hash, now],
            )
            .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn commit_recovery_sweep(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        sweep_txid: &str,
        decision: PolicyDecision,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let sid = session_id.0.clone();
        let vid = vtxo_id.0.clone();
        let txid = sweep_txid.to_string();

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            tx.execute(
                "UPDATE vtxo_inventory
                 SET status = 'SETTLED',
                     spent_by_txid = ?1,
                     updated_at = ?2
                 WHERE vtxo_id = ?3 AND session_id = ?4",
                params![txid, now, vid, sid],
            )
            .map_err(map_sqlite_err)?;

            // If no non-settled vTXOs remain, transition session to CLOSED, else EXPIRED_RECOVERY.
            let remaining: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM vtxo_inventory
                     WHERE session_id = ?1 AND status NOT IN ('SETTLED', 'SPENT_OFFCHAIN')",
                    params![sid],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_err)?;

            let next_status = if remaining == 0 {
                SessionStatus::Closed.as_str()
            } else {
                SessionStatus::ExpiredRecovery.as_str()
            };

            tx.execute(
                "UPDATE sessions SET status = ?1, updated_at = ?2 WHERE session_id = ?3",
                params![next_status, now, sid],
            )
            .map_err(map_sqlite_err)?;

            insert_decision_tx(&tx, &decision)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn get_session_funding(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionFunding>, VtxorunError> {
        let sid = session_id.0.clone();
        self.with_conn(move |conn| query_session_funding(conn, &sid))
            .await
    }

    async fn insert_session_funding(
        &self,
        funding: SessionFunding,
    ) -> Result<SessionFunding, VtxorunError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO session_funding (
                    session_id, address, key_index, user_pubkey, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    funding.session_id.0,
                    funding.address,
                    i64::from(funding.key_index),
                    funding.user_pubkey.to_string(),
                    funding.created_at,
                ],
            )
            .map_err(map_sqlite_err)?;
            Ok(funding)
        })
        .await
    }

    async fn get_vtxo_by_outpoint(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<VtxoRecord>, VtxorunError> {
        let outpoint = outpoint.to_string();
        self.with_conn(move |conn| query_vtxo_by_outpoint(conn, &outpoint))
            .await
    }

    async fn bind_pending_funding_vtxos(
        &self,
        session_id: &SessionId,
        expected_user_pubkey: &PublicKey,
        expected_policy_lock_hex: &str,
        vtxos: Vec<DiscoveredVtxo>,
        now: i64,
    ) -> Result<Session, VtxorunError> {
        let sid = session_id.0.clone();
        let expected_pubkey = *expected_user_pubkey;
        let expected_lock = expected_policy_lock_hex.to_string();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;

            let funding = query_session_funding(&tx, &sid)?.ok_or_else(|| {
                VtxorunError::InvalidRequest(format!(
                    "session {sid} has no persisted funding address"
                ))
            })?;
            if funding.user_pubkey != expected_pubkey {
                return Err(VtxorunError::InvalidRequest(format!(
                    "funding address pubkey mismatch for session {sid}"
                )));
            }

            let session = query_session(&tx, &sid)?
                .ok_or_else(|| VtxorunError::SessionNotFound(sid.clone()))?;
            if session.status != SessionStatus::PendingFunding {
                return Err(PolicyError::SessionNotActive(
                    sid,
                    session.status.as_str().to_string(),
                )
                .into());
            }
            let session_lock = session.policy_lock.canonical_lock_hex();
            if expected_lock != session_lock {
                return Err(PolicyError::InvalidChangePolicyLock {
                    expected: session_lock,
                    actual: expected_lock,
                }
                .into());
            }

            for discovered in vtxos {
                if discovered.user_pubkey != expected_pubkey {
                    return Err(VtxorunError::InvalidRequest(format!(
                        "vtxo {} does not belong to session funding pubkey",
                        discovered.outpoint
                    )));
                }
                if discovered.policy_lock_hex != session_lock {
                    return Err(PolicyError::InvalidChangePolicyLock {
                        expected: session_lock.clone(),
                        actual: discovered.policy_lock_hex,
                    }
                    .into());
                }

                if let Some(existing) = query_vtxo_by_outpoint(&tx, &discovered.outpoint.to_string())? {
                    if existing.session_id.0 == sid {
                        // Same-session outpoints are idempotently skipped regardless of status so
                        // concurrent syncs do not fail on in-flight RESERVED/SPENT/SWEEPING rows.
                        continue;
                    }
                    if matches!(
                        existing.status,
                        VtxoStatus::Reserved
                            | VtxoStatus::SpentOffchain
                            | VtxoStatus::Sweeping
                    ) {
                        return Err(VtxorunError::InvalidRequest(format!(
                            "refusing to bind outpoint {} currently in status {} for another session",
                            discovered.outpoint, existing.status
                        )));
                    }
                    return Err(VtxorunError::InvalidRequest(format!(
                        "outpoint {} is already bound to session {}",
                        discovered.outpoint, existing.session_id
                    )));
                }

                let record = VtxoRecord {
                    vtxo_id: VtxoId::new(),
                    session_id: SessionId(sid.clone()),
                    outpoint: discovered.outpoint,
                    amount_sats: discovered.amount_sats,
                    status: VtxoStatus::Available,
                    policy_lock_hex: discovered.policy_lock_hex,
                    anchor_height: discovered.anchor_height,
                    expiry_height: discovered.expiry_height,
                    exit_depth: discovered.exit_depth,
                    reserved_by_decision_id: None,
                    spent_by_txid: None,
                    created_at: now,
                    updated_at: now,
                };
                insert_vtxo_tx(&tx, &record)?;
            }

            let bound_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM vtxo_inventory WHERE session_id = ?1",
                    params![sid],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_err)?;
            if bound_count > 0 {
                tx.execute(
                    "UPDATE sessions SET status = 'ACTIVE', updated_at = ?1
                     WHERE session_id = ?2 AND status = 'PENDING_FUNDING'",
                    params![now, sid],
                )
                .map_err(map_sqlite_err)?;
            }
            let updated = query_session(&tx, &sid)?
                .ok_or_else(|| VtxorunError::SessionNotFound(sid.clone()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    async fn record_unassigned_funding(
        &self,
        record: UnassignedFunding,
    ) -> Result<(), VtxorunError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO unassigned_funding (
                    outpoint, session_id, address, user_pubkey, amount_sats,
                    anchor_height, expiry_height, exit_depth, reason, discovered_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    record.outpoint.to_string(),
                    record.session_id.0,
                    record.address,
                    record.user_pubkey.to_string(),
                    u64_to_i64(record.amount_sats, "amount_sats")?,
                    i64::from(record.anchor_height),
                    i64::from(record.expiry_height),
                    i64::from(record.exit_depth),
                    record.reason,
                    record.discovered_at,
                ],
            )
            .map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    async fn list_unassigned_funding(
        &self,
        session_id: Option<&SessionId>,
    ) -> Result<Vec<UnassignedFunding>, VtxorunError> {
        let sid = session_id.map(|id| id.0.clone());
        self.with_conn(move |conn| {
            let mut out = Vec::new();
            let sql = match sid {
                Some(_) => {
                    "SELECT outpoint, session_id, address, user_pubkey, amount_sats,
                            anchor_height, expiry_height, exit_depth, reason, discovered_at
                     FROM unassigned_funding WHERE session_id = ?1
                     ORDER BY discovered_at ASC, outpoint ASC"
                }
                None => {
                    "SELECT outpoint, session_id, address, user_pubkey, amount_sats,
                            anchor_height, expiry_height, exit_depth, reason, discovered_at
                     FROM unassigned_funding
                     ORDER BY discovered_at ASC, outpoint ASC"
                }
            };
            let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
            let mut rows = match &sid {
                Some(id) => stmt.query(params![id]).map_err(map_sqlite_err)?,
                None => stmt.query([]).map_err(map_sqlite_err)?,
            };
            while let Some(row) = rows.next().map_err(map_sqlite_err)? {
                out.push(row_to_unassigned(row)?);
            }
            Ok(out)
        })
        .await
    }

    async fn is_legacy_session(&self, session_id: &SessionId) -> Result<bool, VtxorunError> {
        let sid = session_id.0.clone();
        self.with_conn(move |conn| {
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM legacy_sessions WHERE session_id = ?1)",
                    params![sid],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_err)?;
            Ok(exists != 0)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Secp256k1, SecretKey};

    #[tokio::test]
    async fn migration_0004_keeps_legacy_destination_and_fails_closed_on_invalid_values() {
        let secp = Secp256k1::new();
        let agent_pk = secp256k1::PublicKey::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[0x01; 32]).unwrap(),
        );
        let policy_pk = secp256k1::PublicKey::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[0x02; 32]).unwrap(),
        );
        let recovery_pk = secp256k1::PublicKey::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[0x03; 32]).unwrap(),
        );
        let legacy_address = bitcoin::Address::p2tr(
            &secp,
            agent_pk.x_only_public_key().0,
            None,
            bitcoin::Network::Bitcoin,
        )
        .to_string();
        let agent_pk_hex = agent_pk.to_string();
        let policy_pk_hex = policy_pk.to_string();
        let recovery_pk_hex = recovery_pk.to_string();
        let policy_lock_hex = PolicyLock {
            agent_pubkey: agent_pk,
            policy_pubkey: policy_pk,
            recovery_pubkey: recovery_pk,
            csv_delay_blocks: 144,
        }
        .canonical_lock_hex();
        let legacy_address_for_db = legacy_address.clone();

        let store = SqliteStore::in_memory().unwrap();
        store
            .with_conn(move |conn| {
                conn.execute_batch(INIT_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
                conn.execute_batch(SESSION_SCOPED_IDEMPOTENCY_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
                conn.execute_batch(RECOVERY_INTENTS_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
                for (session_id, treasury) in [
                    ("legacy-valid", legacy_address_for_db),
                    ("legacy-empty", String::new()),
                    ("legacy-ark-address", "tark1legacyarkaddress".to_string()),
                ] {
                    conn.execute(
                        "INSERT INTO sessions (
                            session_id, status, agent_pubkey, policy_pubkey, recovery_pubkey,
                            treasury_destination, policy_lock_hex, csv_delay_blocks,
                            cap_sats, spent_sats, reserved_sats, allowlist_json,
                            expires_at, created_at, updated_at
                        ) VALUES (?1, 'ACTIVE', ?2, ?3, ?4, ?5, ?6, 144, 50000, 0, 0, '[]', 2000, 1000, 1000)",
                        params![
                            session_id,
                            agent_pk_hex,
                            policy_pk_hex,
                            recovery_pk_hex,
                            treasury,
                            policy_lock_hex,
                        ],
                    )
                    .map_err(map_sqlite_err)?;
                }
                Ok(())
            })
            .await
            .unwrap();

        // Upgrade an existing pre-0004 database and ensure rerunning migrations is safe.
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();

        let loaded = store
            .get_session(&SessionId("legacy-valid".to_string()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.treasury_destination.0, legacy_address);
        assert_eq!(loaded.treasury_address, legacy_address);
        assert_eq!(loaded.treasury_internal_key_hex, "");
        assert_eq!(loaded.agent_recovery_pubkey, recovery_pk);
        assert_eq!(loaded.server_recovery_pubkey, recovery_pk);
        assert_eq!(loaded.recovery_csv_blocks, 144);

        assert!(store
            .get_session(&SessionId("legacy-empty".to_string()))
            .await
            .is_err());
        assert!(store
            .get_session(&SessionId("legacy-ark-address".to_string()))
            .await
            .is_err());

        let treasury_rows: i64 = store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM session_treasury", [], |row| row.get(0))
                    .map_err(map_sqlite_err)
            })
            .await
            .unwrap();
        assert_eq!(treasury_rows, 3);

        let backfilled = store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT agent_recovery_pubkey, server_recovery_pubkey,
                            recovery_csv_blocks, treasury_address, treasury_internal_key_hex
                     FROM session_treasury WHERE session_id = 'legacy-valid'",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                        ))
                    },
                )
                .map_err(map_sqlite_err)
            })
            .await
            .unwrap();
        assert_eq!(backfilled.0, recovery_pk.to_string());
        assert_eq!(backfilled.1, recovery_pk.to_string());
        assert_eq!(backfilled.2, 144);
        assert_eq!(backfilled.3, legacy_address);
        assert_eq!(backfilled.4, "");
    }

    #[tokio::test]
    async fn migration_0005_marks_pre_existing_sessions_legacy_and_remigration_is_idempotent() {
        let secp = Secp256k1::new();
        let agent_pk = secp256k1::PublicKey::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[0x01; 32]).unwrap(),
        );
        let policy_pk = secp256k1::PublicKey::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[0x02; 32]).unwrap(),
        );
        let recovery_pk = secp256k1::PublicKey::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[0x03; 32]).unwrap(),
        );
        let treasury_address = bitcoin::Address::p2tr(
            &secp,
            agent_pk.x_only_public_key().0,
            None,
            bitcoin::Network::Bitcoin,
        )
        .to_string();
        let policy_lock = PolicyLock {
            agent_pubkey: agent_pk,
            policy_pubkey: policy_pk,
            recovery_pubkey: recovery_pk,
            csv_delay_blocks: 144,
        };
        let policy_lock_hex = policy_lock.canonical_lock_hex();

        let store = SqliteStore::in_memory().unwrap();
        let treasury_for_db = treasury_address.clone();
        let agent_hex = agent_pk.to_string();
        let policy_hex = policy_pk.to_string();
        let recovery_hex = recovery_pk.to_string();
        store
            .with_conn(move |conn| {
                conn.execute_batch(INIT_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
                conn.execute_batch(SESSION_SCOPED_IDEMPOTENCY_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
                conn.execute_batch(RECOVERY_INTENTS_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
                conn.execute_batch(SESSION_TREASURY_MIGRATION_SQL)
                    .map_err(map_sqlite_err)?;
                conn.execute(
                    "INSERT INTO sessions (
                        session_id, status, agent_pubkey, policy_pubkey, recovery_pubkey,
                        treasury_destination, policy_lock_hex, csv_delay_blocks,
                        cap_sats, spent_sats, reserved_sats, allowlist_json,
                        expires_at, created_at, updated_at
                    ) VALUES ('legacy-pending', 'PENDING_FUNDING', ?1, ?2, ?3, ?4, ?5,
                              144, 50000, 0, 0, '[]', 2000, 1000, 1000)",
                    params![
                        agent_hex,
                        policy_hex,
                        recovery_hex,
                        treasury_for_db,
                        policy_lock_hex,
                    ],
                )
                .map_err(map_sqlite_err)?;
                Ok(())
            })
            .await
            .unwrap();

        store.migrate().await.unwrap();
        let legacy_id = SessionId("legacy-pending".to_string());
        assert!(store.is_legacy_session(&legacy_id).await.unwrap());
        assert!(store.get_session_funding(&legacy_id).await.unwrap().is_none());

        // Re-running migrations is idempotent and must not mark newly created sessions legacy.
        let new_session = Session {
            session_id: SessionId("new-after-migration".to_string()),
            status: SessionStatus::PendingFunding,
            policy_lock,
            agent_recovery_pubkey: recovery_pk,
            server_recovery_pubkey: recovery_pk,
            recovery_csv_blocks: 144,
            treasury_address: treasury_address.clone(),
            treasury_internal_key_hex: String::new(),
            treasury_destination: Destination(treasury_address),
            cap_sats: 50_000,
            spent_sats: 0,
            reserved_sats: 0,
            allowlisted_destinations: vec![],
            expires_at: 2_000,
            created_at: 1_000,
            updated_at: 1_000,
        };
        store.create_session(new_session).await.unwrap();
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();
        assert!(store.is_legacy_session(&legacy_id).await.unwrap());
        assert!(!store
            .is_legacy_session(&SessionId("new-after-migration".to_string()))
            .await
            .unwrap());
    }
}
