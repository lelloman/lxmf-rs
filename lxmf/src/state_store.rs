//! SQLite state store, ported from upstream `LXMF/Storage.py` (`LXMFStore`,
//! upstream `c7a902f`).
//!
//! The store keeps the router's small persistent state in
//! `<storagepath>/lxmf/state.db`: outbound stamp costs, delivered and
//! processed transient IDs, and tickets. The schema, indices, pragmas and
//! `user_version` are upstream's, so a Python and a Rust node can open each
//! other's file. The router uses it in place of the legacy msgpack files
//! (`local_deliveries`, `locally_processed`, `outbound_stamp_costs`,
//! `available_tickets`), which it imports once and renames to
//! `<file>.imported`.
//!
//! Methods keep upstream's names and failure semantics: errors are logged
//! and turned into the value upstream returns (a claim that fails counts as
//! already claimed, a lookup that fails finds nothing), and every operation
//! after [`LxmfStore::close`] does nothing.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use rns_core::msgpack::{self, Value};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{params, Connection, OptionalExtension};

use crate::router::now_timestamp;

/// `LXMFStore.CURRENT_VERSION`, stored as `PRAGMA user_version`.
pub const CURRENT_VERSION: i64 = 1;
/// `RNS.Identity.HASHLENGTH//8`.
pub const TRANSIENT_ID_LENGTH: usize = 32;
/// `RNS.Identity.TRUNCATED_HASHLENGTH//8`.
pub const DESTINATION_LENGTH: usize = 16;
/// `RNS.Identity.TRUNCATED_HASHLENGTH//8`.
pub const TICKET_LENGTH: usize = 16;

/// Rows inserted per statement batch when importing legacy files.
pub const IMPORT_CHUNK: usize = 4096;
/// Default number of rows a single cull removes.
pub const CULL_CHUNK: usize = 4096;
/// IDs per `IN (...)` query in [`LxmfStore::known_delivered`].
pub const IN_CHUNK: usize = 512;
/// Default page budget of [`LxmfStore::incremental_vacuum`].
pub const VACUUM_PAGES: u64 = 512;

// The CREATE statements are upstream's, byte for byte (SQLite keeps their
// text in `sqlite_master`).
const CREATE_STAMP_COSTS: &str = "CREATE TABLE IF NOT EXISTS stamp_costs (
                destination_hash BLOB PRIMARY KEY,
                updated          REAL NOT NULL,
                used             REAL,
                cost             REAL)";

const CREATE_DELIVERED: &str = "CREATE TABLE IF NOT EXISTS delivered_transient_ids (
                transient_id BLOB PRIMARY KEY,
                received     REAL NOT NULL)";

const CREATE_PROCESSED: &str = "CREATE TABLE IF NOT EXISTS processed_transient_ids (
                transient_id BLOB PRIMARY KEY,
                received     REAL NOT NULL)";

const CREATE_TICKETS_OUTBOUND: &str = "CREATE TABLE IF NOT EXISTS tickets_outbound (
                destination_hash BLOB PRIMARY KEY,
                expires          REAL NOT NULL,
                ticket           BLOB NOT NULL)";

const CREATE_TICKETS_INBOUND: &str = "CREATE TABLE IF NOT EXISTS tickets_inbound (
                ticket           BLOB PRIMARY KEY,
                destination_hash BLOB NOT NULL,
                expires          REAL NOT NULL)";

const CREATE_TICKET_DELIVERIES: &str = "CREATE TABLE IF NOT EXISTS ticket_deliveries (
                destination_hash BLOB PRIMARY KEY,
                timestamp        REAL NOT NULL)";

const CREATE_INDICES: [&str; 4] = [
    "CREATE INDEX IF NOT EXISTS idx_delivered_received ON delivered_transient_ids (received)",
    "CREATE INDEX IF NOT EXISTS idx_processed_received ON processed_transient_ids (received)",
    "CREATE INDEX IF NOT EXISTS idx_stampcost_updated ON stamp_costs (updated)",
    "CREATE INDEX IF NOT EXISTS idx_tickets_in_dest ON tickets_inbound (destination_hash)",
];

/// Why the store could not be opened.
#[derive(Debug)]
pub enum StoreError {
    /// SQLite failed to open the database or set up the schema.
    Sqlite(rusqlite::Error),
    /// The database has a newer `user_version` than [`CURRENT_VERSION`].
    NewerVersion(i64),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Sqlite(err) => write!(f, "{err}"),
            StoreError::NewerVersion(version) => write!(
                f,
                "Store database version {version} is newer than supported version {CURRENT_VERSION}"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        StoreError::Sqlite(err)
    }
}

/// Upstream's `LXMFStore`.
pub struct LxmfStore {
    db_path: PathBuf,
    conn: Mutex<Option<Connection>>,
    close_warned: AtomicBool,
}

/// Run a statement to completion, discarding any rows it returns (pragmas
/// such as `journal_mode` return one).
fn run(conn: &Connection, sql: &str) -> rusqlite::Result<()> {
    let mut statement = conn.prepare(sql)?;
    let mut rows = statement.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

fn pragma_i64(conn: &Connection, sql: &str) -> rusqlite::Result<i64> {
    conn.query_row(sql, [], |row| row.get(0))
}

/// A REAL column read back as upstream's Python would use it.
fn real(value: ValueRef<'_>) -> Option<f64> {
    match value {
        ValueRef::Real(value) => Some(value),
        ValueRef::Integer(value) => Some(value as f64),
        _ => None,
    }
}

impl LxmfStore {
    /// Open (creating if needed) the store at `db_path`, set upstream's
    /// pragmas and create the schema.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db_path = db_path.as_ref().to_path_buf();
        let conn = Connection::open(&db_path)?;

        run(&conn, "PRAGMA auto_vacuum=INCREMENTAL")?;
        run(&conn, "PRAGMA journal_mode=WAL")?;
        run(&conn, "PRAGMA synchronous=NORMAL")?;
        run(&conn, "PRAGMA journal_size_limit=8388608")?;
        run(&conn, "PRAGMA busy_timeout=1500")?;

        Self::create_schema(&conn, &db_path)?;

        Ok(Self {
            db_path,
            conn: Mutex::new(Some(conn)),
            close_warned: AtomicBool::new(false),
        })
    }

    fn create_schema(conn: &Connection, db_path: &Path) -> Result<(), StoreError> {
        let db_version = pragma_i64(conn, "PRAGMA user_version")?;
        if db_version > CURRENT_VERSION {
            log::error!(
                "Cannot open store {}: database version {} is newer than supported version {}",
                db_path.display(),
                db_version,
                CURRENT_VERSION
            );
            return Err(StoreError::NewerVersion(db_version));
        }

        let result = (|| -> rusqlite::Result<()> {
            run(conn, "BEGIN")?;
            for sql in [
                CREATE_STAMP_COSTS,
                CREATE_DELIVERED,
                CREATE_PROCESSED,
                CREATE_TICKETS_OUTBOUND,
                CREATE_TICKETS_INBOUND,
                CREATE_TICKET_DELIVERIES,
            ] {
                run(conn, sql)?;
            }
            for sql in CREATE_INDICES {
                run(conn, sql)?;
            }
            run(conn, &format!("PRAGMA user_version = {CURRENT_VERSION}"))?;
            run(conn, "COMMIT")
        })();

        if let Err(err) = result {
            log::error!(
                "Could not initialise store schema at {}. The contained exception was: {}",
                db_path.display(),
                err
            );
            let _ = run(conn, "ROLLBACK");
            return Err(err.into());
        }
        Ok(())
    }

    /// Path of the database file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Run `PRAGMA optimize` and close the database. Every later operation
    /// does nothing and returns its "not available" value.
    pub fn close(&self) {
        let mut conn = self.lock();
        if let Some(open) = conn.take() {
            let _ = run(&open, "PRAGMA optimize");
            if let Err((_, err)) = open.close() {
                log::error!("Could not close the LXMF store cleanly: {}", err);
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Connection>> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The open connection, or `None` (logged once) after close (`_ready`).
    fn ready<'a>(&self, conn: &'a Option<Connection>) -> Option<&'a Connection> {
        if conn.is_none() && !self.close_warned.swap(true, Ordering::Relaxed) {
            log::error!("Store operation attempted after close");
        }
        conn.as_ref()
    }

    fn claim(&self, table: &str, key: &[u8], timestamp: f64) -> bool {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return true;
        };
        let sql = format!(
            "INSERT INTO {table} (transient_id, received) VALUES (?, ?) ON CONFLICT(transient_id) DO NOTHING"
        );
        match conn.execute(&sql, params![key, timestamp]) {
            Ok(changed) => changed == 1,
            Err(err) => {
                log::error!(
                    "Could not claim entry in {} of store, treating as claimed. The contained exception was: {}",
                    table,
                    err
                );
                true
            }
        }
    }

    fn upsert_timestamp(
        &self,
        table: &str,
        key_column: &str,
        key: &[u8],
        ts_column: &str,
        timestamp: f64,
    ) -> bool {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return false;
        };
        let sql = format!(
            "INSERT INTO {table} ({key_column}, {ts_column}) VALUES (?, ?) ON CONFLICT({key_column}) DO UPDATE SET {ts_column}=excluded.{ts_column}"
        );
        match conn.execute(&sql, params![key, timestamp]) {
            Ok(_) => true,
            Err(err) => {
                log::error!(
                    "Could not upsert entry in {} of store. The contained exception was: {}",
                    table,
                    err
                );
                false
            }
        }
    }

    fn cull(&self, table: &str, ts_column: &str, cutoff: f64, max_entries: usize) -> usize {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return 0;
        };
        let sql = format!(
            "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {ts_column} < ? LIMIT {max_entries})"
        );
        match conn.execute(&sql, params![cutoff]) {
            Ok(removed) => removed,
            Err(err) => {
                log::error!(
                    "Could not cull entries in {} of store. The contained exception was: {}",
                    table,
                    err
                );
                0
            }
        }
    }

    // Outbound stamp costs

    /// Record `cost` (`None` for no cost) as the destination's announced
    /// stamp cost, updated now. Keeps the `used` time of an existing row.
    pub fn update_stamp_cost(&self, destination_hash: &[u8], cost: Option<f64>) -> bool {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return false;
        };
        match conn.execute(
            "INSERT INTO stamp_costs (destination_hash, updated, used, cost) VALUES (?, ?, NULL, ?) ON CONFLICT(destination_hash) DO UPDATE SET updated=excluded.updated, cost=excluded.cost",
            params![destination_hash, now_timestamp(), cost],
        ) {
            Ok(_) => true,
            Err(err) => {
                log::error!(
                    "Could not update outbound stamp cost in store. The contained exception was: {}",
                    err
                );
                false
            }
        }
    }

    /// The destination's stored stamp cost. A destination that has a row
    /// gets its `used` column set to now, even when its cost is `NULL`.
    pub fn get_outbound_stamp_cost(&self, destination_hash: &[u8]) -> Option<f64> {
        let conn = self.lock();
        let conn = self.ready(&conn)?;
        let row = conn
            .query_row(
                "SELECT cost FROM stamp_costs WHERE destination_hash=?",
                params![destination_hash],
                |row| Ok(real(row.get_ref(0)?)),
            )
            .optional();
        match row {
            Ok(Some(cost)) => {
                if let Err(err) = conn.execute(
                    "UPDATE stamp_costs SET used=? WHERE destination_hash=?",
                    params![now_timestamp(), destination_hash],
                ) {
                    log::error!(
                        "Could not update stamp cost usage time in store. The contained exception was: {}",
                        err
                    );
                }
                cost
            }
            Ok(None) => None,
            Err(err) => {
                log::error!(
                    "Could not recall outbound stamp cost from store. The contained exception was: {}",
                    err
                );
                None
            }
        }
    }

    /// Remove up to `max_entries` stamp costs updated before `cutoff`.
    pub fn cull_stamp_costs(&self, cutoff: f64, max_entries: usize) -> usize {
        self.cull("stamp_costs", "updated", cutoff, max_entries)
    }

    // Transient ID deduplication

    /// Whether `transient_id` is recorded as delivered.
    pub fn has_delivered(&self, transient_id: &[u8]) -> bool {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return false;
        };
        match conn
            .query_row(
                "SELECT transient_id FROM delivered_transient_ids WHERE transient_id=?",
                params![transient_id],
                |_| Ok(()),
            )
            .optional()
        {
            Ok(row) => row.is_some(),
            Err(err) => {
                log::error!(
                    "Could not query delivered transient ID in store. The contained exception was: {}",
                    err
                );
                false
            }
        }
    }

    /// The subset of `transient_ids` recorded as delivered.
    pub fn known_delivered<'a>(
        &self,
        transient_ids: impl IntoIterator<Item = &'a [u8]>,
    ) -> HashSet<Vec<u8>> {
        let mut known = HashSet::new();
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return known;
        };
        let ids: Vec<&[u8]> = transient_ids
            .into_iter()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let result = (|| -> rusqlite::Result<()> {
            for chunk in ids.chunks(IN_CHUNK) {
                let marks = vec!["?"; chunk.len()].join(",");
                let mut statement = conn.prepare(&format!(
                    "SELECT transient_id FROM delivered_transient_ids WHERE transient_id IN ({marks})"
                ))?;
                let mut rows = statement.query(rusqlite::params_from_iter(chunk.iter()))?;
                while let Some(row) = rows.next()? {
                    if let ValueRef::Blob(id) = row.get_ref(0)? {
                        known.insert(id.to_vec());
                    }
                }
            }
            Ok(())
        })();
        if let Err(err) = result {
            log::error!(
                "Could not query known delivered transient IDs in store. The contained exception was: {}",
                err
            );
            return HashSet::new();
        }
        known
    }

    /// Record `transient_id` as delivered at `received`, replacing the time
    /// of an existing record.
    pub fn mark_locally_delivered(&self, transient_id: &[u8], received: f64) -> bool {
        self.upsert_timestamp(
            "delivered_transient_ids",
            "transient_id",
            transient_id,
            "received",
            received,
        )
    }

    /// Record `transient_id` as processed at `received`, replacing the time
    /// of an existing record.
    pub fn unconditionally_mark_processed(&self, transient_id: &[u8], received: f64) -> bool {
        self.upsert_timestamp(
            "processed_transient_ids",
            "transient_id",
            transient_id,
            "received",
            received,
        )
    }

    /// Record `transient_id` as delivered unless it already is. Returns
    /// whether this call recorded it: `false` means a duplicate. Errors and
    /// a closed store count as a duplicate.
    pub fn conditionally_claim_delivered(&self, transient_id: &[u8], received: f64) -> bool {
        self.claim("delivered_transient_ids", transient_id, received)
    }

    /// Record `transient_id` as processed unless it already is. Returns
    /// whether this call recorded it: `false` means a duplicate. Errors and
    /// a closed store count as a duplicate.
    pub fn conditionally_claim_processed(&self, transient_id: &[u8], received: f64) -> bool {
        self.claim("processed_transient_ids", transient_id, received)
    }

    /// Remove up to `max_entries` processed IDs received before `cutoff`.
    pub fn cull_processed(&self, cutoff: f64, max_entries: usize) -> usize {
        self.cull("processed_transient_ids", "received", cutoff, max_entries)
    }

    /// Remove up to `max_entries` delivered IDs received before `cutoff`.
    pub fn cull_delivered(&self, cutoff: f64, max_entries: usize) -> usize {
        self.cull("delivered_transient_ids", "received", cutoff, max_entries)
    }

    // Tickets

    /// Remember the ticket a destination gave us (`ticket_entry` is
    /// `[expires, ticket]` upstream), replacing any earlier one.
    pub fn remember_ticket(&self, destination_hash: &[u8], expires: f64, ticket: &[u8]) -> bool {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return false;
        };
        match conn.execute(
            "INSERT INTO tickets_outbound (destination_hash, expires, ticket) VALUES (?, ?, ?) ON CONFLICT(destination_hash) DO UPDATE SET expires=excluded.expires, ticket=excluded.ticket",
            params![destination_hash, expires, ticket],
        ) {
            Ok(_) => true,
            Err(err) => {
                log::error!(
                    "Could not remember ticket in store. The contained exception was: {}",
                    err
                );
                false
            }
        }
    }

    fn query_optional<T>(
        &self,
        sql: &str,
        params: &[&dyn rusqlite::ToSql],
        what: &str,
        map: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Option<T> {
        let conn = self.lock();
        let conn = self.ready(&conn)?;
        match conn.query_row(sql, params, map).optional() {
            Ok(value) => value,
            Err(err) => {
                log::error!(
                    "Could not recall {} from store. The contained exception was: {}",
                    what,
                    err
                );
                None
            }
        }
    }

    /// The unexpired ticket the destination gave us.
    pub fn get_outbound_ticket(&self, destination_hash: &[u8]) -> Option<Vec<u8>> {
        self.query_optional(
            "SELECT ticket FROM tickets_outbound WHERE destination_hash=? AND expires > ?",
            &[&destination_hash, &now_timestamp()],
            "outbound ticket",
            |row| row.get(0),
        )
    }

    /// The expiry of the unexpired ticket the destination gave us.
    pub fn get_outbound_ticket_expiry(&self, destination_hash: &[u8]) -> Option<f64> {
        self.query_optional(
            "SELECT expires FROM tickets_outbound WHERE destination_hash=? AND expires > ?",
            &[&destination_hash, &now_timestamp()],
            "outbound ticket expiry",
            |row| Ok(real(row.get_ref(0)?)),
        )
        .flatten()
    }

    /// The latest-expiring ticket we issued to the destination that is valid
    /// for more than `renew_before` seconds, as `(expires, ticket)`.
    pub fn get_reusable_inbound_ticket(
        &self,
        destination_hash: &[u8],
        renew_before: f64,
    ) -> Option<(f64, Vec<u8>)> {
        self.query_optional(
            "SELECT expires, ticket FROM tickets_inbound WHERE destination_hash=? AND expires > ? ORDER BY expires DESC LIMIT 1",
            &[&destination_hash, &(now_timestamp() + renew_before)],
            "reusable inbound ticket",
            |row| match real(row.get_ref(0)?) {
                Some(expires) => Ok(Some((expires, row.get(1)?))),
                None => Ok(None),
            },
        )
        .flatten()
    }

    /// Store a ticket we issued to the destination.
    pub fn store_inbound_ticket(
        &self,
        destination_hash: &[u8],
        ticket: &[u8],
        expires: f64,
    ) -> bool {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return false;
        };
        match conn.execute(
            "INSERT INTO tickets_inbound (ticket, destination_hash, expires) VALUES (?, ?, ?) ON CONFLICT(ticket) DO UPDATE SET destination_hash=excluded.destination_hash, expires=excluded.expires",
            params![ticket, destination_hash, expires],
        ) {
            Ok(_) => true,
            Err(err) => {
                log::error!(
                    "Could not save inbound ticket in store. The contained exception was: {}",
                    err
                );
                false
            }
        }
    }

    /// The unexpired tickets we issued to the destination, or `None` when
    /// there are none.
    pub fn get_inbound_tickets(&self, destination_hash: &[u8]) -> Option<Vec<Vec<u8>>> {
        let conn = self.lock();
        let conn = self.ready(&conn)?;
        let result = (|| -> rusqlite::Result<Vec<Vec<u8>>> {
            let mut statement = conn.prepare(
                "SELECT ticket FROM tickets_inbound WHERE destination_hash=? AND expires > ?",
            )?;
            let rows = statement.query_map(params![destination_hash, now_timestamp()], |row| {
                row.get::<_, Vec<u8>>(0)
            })?;
            rows.collect()
        })();
        match result {
            Ok(tickets) if !tickets.is_empty() => Some(tickets),
            Ok(_) => None,
            Err(err) => {
                log::error!(
                    "Could not recall inbound tickets from store. The contained exception was: {}",
                    err
                );
                None
            }
        }
    }

    /// When a message carrying a ticket was last delivered to the
    /// destination.
    pub fn get_last_ticket_delivery(&self, destination_hash: &[u8]) -> Option<f64> {
        self.query_optional(
            "SELECT timestamp FROM ticket_deliveries WHERE destination_hash=?",
            &[&destination_hash],
            "last ticket delivery",
            |row| Ok(real(row.get_ref(0)?)),
        )
        .flatten()
    }

    /// Record that a message carrying a ticket was delivered to the
    /// destination at `timestamp`.
    pub fn mark_last_ticket_delivery(&self, destination_hash: &[u8], timestamp: f64) -> bool {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return false;
        };
        match conn.execute(
            "INSERT INTO ticket_deliveries (destination_hash, timestamp) VALUES (?, ?) ON CONFLICT(destination_hash) DO UPDATE SET timestamp=excluded.timestamp",
            params![destination_hash, timestamp],
        ) {
            Ok(_) => true,
            Err(err) => {
                log::error!(
                    "Could not record last ticket delivery in store. The contained exception was: {}",
                    err
                );
                false
            }
        }
    }

    /// Remove up to `max_entries` tickets given to us that expire before
    /// `cutoff`.
    pub fn cull_tickets_outbound(&self, cutoff: f64, max_entries: usize) -> usize {
        self.cull("tickets_outbound", "expires", cutoff, max_entries)
    }

    /// Remove up to `max_entries` tickets we issued that expire before
    /// `cutoff`.
    pub fn cull_tickets_inbound(&self, cutoff: f64, max_entries: usize) -> usize {
        self.cull("tickets_inbound", "expires", cutoff, max_entries)
    }

    // Maintenance

    /// Return up to `max_pages` free pages to the file system. Returns the
    /// number of pages freed.
    pub fn incremental_vacuum(&self, max_pages: u64) -> u64 {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return 0;
        };
        let result = (|| -> rusqlite::Result<u64> {
            let mut freed = 0u64;
            while freed < max_pages {
                let before = pragma_i64(conn, "PRAGMA freelist_count")?;
                run(
                    conn,
                    &format!("PRAGMA incremental_vacuum({})", max_pages - freed),
                )?;
                let after = pragma_i64(conn, "PRAGMA freelist_count")?;
                if after >= before {
                    break;
                }
                freed += (before - after) as u64;
            }
            Ok(freed)
        })();
        result.unwrap_or_else(|err| {
            log::error!(
                "Could not run incremental vacuum on store. The contained exception was: {}",
                err
            );
            0
        })
    }

    // Legacy storage migration

    /// Import upstream's legacy `local_deliveries` file. Returns the number
    /// of valid entries imported, or -1 when the file could not be read or
    /// imported (it is then left in place).
    pub fn import_legacy_delivered(&self, path: &Path) -> i64 {
        self.import_legacy_timestamps(path, "delivered_transient_ids")
    }

    /// Import upstream's legacy `locally_processed` file. Returns as
    /// [`LxmfStore::import_legacy_delivered`].
    pub fn import_legacy_processed(&self, path: &Path) -> i64 {
        self.import_legacy_timestamps(path, "processed_transient_ids")
    }

    fn import_legacy_timestamps(&self, path: &Path, table: &str) -> i64 {
        let started = Instant::now();
        let legacy = match read_legacy(path) {
            Ok(legacy) => legacy,
            Err(err) => {
                log::error!(
                    "Could not read legacy transient ID cache at {}: {}",
                    path.display(),
                    err
                );
                return -1;
            }
        };
        let Value::Map(entries) = legacy else {
            log::error!(
                "Invalid data format in legacy transient ID cache at {}, not importing",
                path.display()
            );
            return -1;
        };

        let mut rows: Vec<(Vec<u8>, f64)> = Vec::new();
        for (transient_id, timestamp) in entries {
            if let (Value::Bin(transient_id), Some(timestamp)) =
                (transient_id, py_number(&timestamp))
            {
                if transient_id.len() == TRANSIENT_ID_LENGTH && timestamp > 0.0 {
                    rows.push((transient_id, timestamp));
                }
            }
        }

        let sql = format!("INSERT OR IGNORE INTO {table} (transient_id, received) VALUES (?, ?)");
        let imported = self.import_rows(path, "legacy transient ID cache", |conn| {
            let mut statement = conn.prepare(&sql)?;
            for chunk in rows.chunks(IMPORT_CHUNK) {
                for (transient_id, timestamp) in chunk {
                    statement.execute(params![transient_id, timestamp])?;
                }
            }
            Ok(rows.len() as i64)
        });
        self.finish_import(path, imported, started)
    }

    /// Import upstream's legacy `outbound_stamp_costs` file. Returns as
    /// [`LxmfStore::import_legacy_delivered`].
    pub fn import_legacy_stamp_costs(&self, path: &Path) -> i64 {
        let started = Instant::now();
        let legacy = match read_legacy(path) {
            Ok(legacy) => legacy,
            Err(err) => {
                log::error!(
                    "Could not read legacy outbound stamp cost cache at {}: {}",
                    path.display(),
                    err
                );
                return -1;
            }
        };
        let Value::Map(entries) = legacy else {
            log::error!(
                "Invalid data format in legacy outbound stamp cost cache at {}, not importing",
                path.display()
            );
            return -1;
        };

        let mut rows: Vec<(Vec<u8>, f64, SqlValue)> = Vec::new();
        let mut unbindable = false;
        for (destination_hash, entry) in entries {
            let (Value::Bin(destination_hash), Value::Array(entry)) = (destination_hash, entry)
            else {
                continue;
            };
            if destination_hash.len() != DESTINATION_LENGTH || entry.len() < 2 {
                continue;
            }
            let Some(last_heard) = py_number(&entry[0]) else {
                continue;
            };
            // The cost is bound as Python has it: None, int or float.
            let cost = match &entry[1] {
                Value::Nil => SqlValue::Null,
                Value::Int(cost) => SqlValue::Integer(*cost),
                Value::UInt(cost) => match i64::try_from(*cost) {
                    Ok(cost) => SqlValue::Integer(cost),
                    Err(_) => {
                        // Python's sqlite3 cannot bind it and the import
                        // fails as a whole.
                        unbindable = true;
                        SqlValue::Null
                    }
                },
                Value::Float(cost) => SqlValue::Real(*cost),
                _ => continue,
            };
            rows.push((destination_hash, last_heard, cost));
        }

        let imported = self.import_rows(path, "legacy outbound stamp cost cache", |conn| {
            if unbindable {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    "Python int too large to convert to SQLite INTEGER".into(),
                ));
            }
            let mut statement = conn.prepare(
                "INSERT OR IGNORE INTO stamp_costs (destination_hash, updated, used, cost) VALUES (?, ?, NULL, ?)",
            )?;
            for chunk in rows.chunks(IMPORT_CHUNK) {
                for (destination_hash, last_heard, cost) in chunk {
                    statement.execute(params![destination_hash, last_heard, cost])?;
                }
            }
            Ok(rows.len() as i64)
        });
        self.finish_import(path, imported, started)
    }

    /// Import upstream's legacy `available_tickets` file. Returns as
    /// [`LxmfStore::import_legacy_delivered`], counting outbound and inbound
    /// tickets and last deliveries together.
    pub fn import_legacy_tickets(&self, path: &Path) -> i64 {
        let started = Instant::now();
        let legacy = match read_legacy(path) {
            Ok(legacy) => legacy,
            Err(err) => {
                log::error!(
                    "Could not read legacy available tickets file at {}: {}",
                    path.display(),
                    err
                );
                return -1;
            }
        };
        let Value::Map(sections) = legacy else {
            log::error!(
                "Invalid data format in legacy available tickets file at {}, not importing",
                path.display()
            );
            return -1;
        };
        let section = |name: &str| {
            sections
                .iter()
                .find(|(key, _)| matches!(key, Value::Str(key) if key == name))
                .map(|(_, value)| value)
        };
        let destination = |value: &Value| -> Option<Vec<u8>> {
            match value {
                Value::Bin(hash) if hash.len() == DESTINATION_LENGTH => Some(hash.clone()),
                _ => None,
            }
        };

        let mut rows_outbound: Vec<(Vec<u8>, f64, Vec<u8>)> = Vec::new();
        let mut rows_inbound: Vec<(Vec<u8>, Vec<u8>, f64)> = Vec::new();
        let mut rows_deliveries: Vec<(Vec<u8>, f64)> = Vec::new();

        if let Some(Value::Map(outbound)) = section("outbound") {
            for (destination_hash, entry) in outbound {
                let (Some(destination_hash), Value::Array(entry)) =
                    (destination(destination_hash), entry)
                else {
                    continue;
                };
                if entry.len() < 2 {
                    continue;
                }
                if let (Some(expires), Value::Bin(ticket)) = (py_number(&entry[0]), &entry[1]) {
                    if ticket.len() == TICKET_LENGTH {
                        rows_outbound.push((destination_hash, expires, ticket.clone()));
                    }
                }
            }
        }

        if let Some(Value::Map(inbound)) = section("inbound") {
            for (destination_hash, tickets) in inbound {
                let (Some(destination_hash), Value::Map(tickets)) =
                    (destination(destination_hash), tickets)
                else {
                    continue;
                };
                for (ticket, entry) in tickets {
                    let (Value::Bin(ticket), Value::Array(entry)) = (ticket, entry) else {
                        continue;
                    };
                    if ticket.len() != TICKET_LENGTH || entry.is_empty() {
                        continue;
                    }
                    if let Some(expires) = py_number(&entry[0]) {
                        rows_inbound.push((ticket.clone(), destination_hash.clone(), expires));
                    }
                }
            }
        }

        if let Some(Value::Map(last_deliveries)) = section("last_deliveries") {
            for (destination_hash, timestamp) in last_deliveries {
                if let (Some(destination_hash), Some(timestamp)) =
                    (destination(destination_hash), py_number(timestamp))
                {
                    rows_deliveries.push((destination_hash, timestamp));
                }
            }
        }

        let total = (rows_outbound.len() + rows_inbound.len() + rows_deliveries.len()) as i64;
        let imported = self.import_rows(path, "available tickets file", |conn| {
            let mut statement = conn.prepare(
                "INSERT OR IGNORE INTO tickets_outbound (destination_hash, expires, ticket) VALUES (?, ?, ?)",
            )?;
            for (destination_hash, expires, ticket) in &rows_outbound {
                statement.execute(params![destination_hash, expires, ticket])?;
            }
            let mut statement = conn.prepare(
                "INSERT OR IGNORE INTO tickets_inbound (ticket, destination_hash, expires) VALUES (?, ?, ?)",
            )?;
            for (ticket, destination_hash, expires) in &rows_inbound {
                statement.execute(params![ticket, destination_hash, expires])?;
            }
            let mut statement = conn.prepare(
                "INSERT OR IGNORE INTO ticket_deliveries (destination_hash, timestamp) VALUES (?, ?)",
            )?;
            for (destination_hash, timestamp) in &rows_deliveries {
                statement.execute(params![destination_hash, timestamp])?;
            }
            Ok(total)
        });
        self.finish_import(path, imported, started)
    }

    /// Insert rows in one transaction; -1 when the store is closed or the
    /// transaction failed (rolled back).
    fn import_rows(
        &self,
        path: &Path,
        what: &str,
        insert: impl FnOnce(&Connection) -> rusqlite::Result<i64>,
    ) -> i64 {
        let conn = self.lock();
        let Some(conn) = self.ready(&conn) else {
            return -1;
        };
        let result = run(conn, "BEGIN")
            .and_then(|()| insert(conn))
            .and_then(|imported| run(conn, "COMMIT").map(|()| imported));
        match result {
            Ok(imported) => imported,
            Err(err) => {
                log::error!(
                    "Could not import {} at {} into store. The contained exception was: {}",
                    what,
                    path.display(),
                    err
                );
                let _ = run(conn, "ROLLBACK");
                -1
            }
        }
    }

    /// Rename an imported file to `<file>.imported`.
    fn finish_import(&self, path: &Path, imported: i64, started: Instant) -> i64 {
        if imported >= 0 {
            let mut imported_path = path.as_os_str().to_owned();
            imported_path.push(".imported");
            if let Err(err) = std::fs::rename(path, &imported_path) {
                log::warn!(
                    "Could not mark legacy file {} as imported: {}",
                    path.display(),
                    err
                );
            }
            log::debug!(
                "Imported {} entries from {} into store in {:.3}s",
                imported,
                path.file_name()
                    .map(|name| name.to_string_lossy())
                    .unwrap_or_default(),
                started.elapsed().as_secs_f64()
            );
        }
        imported
    }
}

/// `int` or `float` (not `bool`) as Python's `float()` of it.
fn py_number(value: &Value) -> Option<f64> {
    match value {
        Value::UInt(value) => Some(*value as f64),
        Value::Int(value) => Some(*value as f64),
        Value::Float(value) => Some(*value),
        _ => None,
    }
}

/// Read a legacy msgpack file as upstream's `umsgpack.unpackb` does:
/// trailing bytes are ignored, and maps follow Python `dict` semantics (a
/// duplicate or unhashable key fails the whole read; array keys become
/// tuples, and a repeated one keeps its last value).
fn read_legacy(path: &Path) -> Result<Value, String> {
    let data = std::fs::read(path).map_err(|err| err.to_string())?;
    let (value, _) = msgpack::unpack(&data).map_err(|err| format!("{err:?}"))?;
    python_dicts(value)
}

fn python_dicts(value: Value) -> Result<Value, String> {
    match value {
        Value::Array(items) => Ok(Value::Array(
            items
                .into_iter()
                .map(python_dicts)
                .collect::<Result<_, _>>()?,
        )),
        Value::Map(entries) => {
            let mut dict: Vec<(Value, Value)> = Vec::with_capacity(entries.len());
            // Keys by `py_hash` bucket, so finding an equal key does not scan
            // the whole dict: a legacy cache holds hundreds of thousands.
            let mut buckets: HashMap<u64, Vec<usize>> = HashMap::with_capacity(entries.len());
            for (key, value) in entries {
                let key = python_dicts(key)?;
                let value = python_dicts(value)?;
                if matches!(key, Value::Map(_)) || !py_hashable(&key) {
                    return Err("encountered unhashable key".into());
                }
                let bucket = buckets.entry(py_hash(&key)).or_default();
                let known = bucket
                    .iter()
                    .copied()
                    .find(|position| py_eq(&dict[*position].0, &key));
                match (&key, known) {
                    (Value::Array(_), Some(position)) => dict[position].1 = value,
                    (_, Some(_)) => return Err("encountered duplicate key".into()),
                    (_, None) => {
                        bucket.push(dict.len());
                        dict.push((key, value));
                    }
                }
            }
            Ok(Value::Map(dict))
        }
        other => Ok(other),
    }
}

fn py_hashable(value: &Value) -> bool {
    match value {
        Value::Map(_) => false,
        Value::Array(items) => items.iter().all(py_hashable),
        _ => true,
    }
}

/// A hash consistent with `py_eq`: keys it calls equal hash alike. Numbers
/// equal to an integer hash as that integer (`1`, `1.0` and `True`); arrays
/// share one bucket.
fn py_hash(value: &Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let integer = |float: f64| {
        (float.is_finite() && float.fract() == 0.0 && float.abs() < 2f64.powi(100))
            .then_some(float as i128)
    };
    match value {
        Value::Bool(value) => (0u8, i128::from(*value)).hash(&mut hasher),
        Value::UInt(value) => (0u8, i128::from(*value)).hash(&mut hasher),
        Value::Int(value) => (0u8, i128::from(*value)).hash(&mut hasher),
        Value::Float(value) => match integer(*value) {
            Some(integer) => (0u8, integer).hash(&mut hasher),
            None => (1u8, value.to_bits()).hash(&mut hasher),
        },
        Value::Bin(bytes) => (2u8, bytes).hash(&mut hasher),
        Value::Str(text) => (3u8, text).hash(&mut hasher),
        Value::Nil => 4u8.hash(&mut hasher),
        _ => 5u8.hash(&mut hasher),
    }
    hasher.finish()
}

/// Python `==` between unpacked values (`1 == 1.0 == True`).
fn py_eq(a: &Value, b: &Value) -> bool {
    enum Number {
        Int(i128),
        Float(f64),
    }
    fn number(value: &Value) -> Option<Number> {
        match value {
            Value::Bool(value) => Some(Number::Int(i128::from(*value))),
            Value::UInt(value) => Some(Number::Int(i128::from(*value))),
            Value::Int(value) => Some(Number::Int(i128::from(*value))),
            Value::Float(value) => Some(Number::Float(*value)),
            _ => None,
        }
    }
    fn int_eq_float(int: i128, float: f64) -> bool {
        float.is_finite()
            && float.fract() == 0.0
            && float.abs() < 2f64.powi(100)
            && float as i128 == int
    }
    if let (Some(a), Some(b)) = (number(a), number(b)) {
        return match (a, b) {
            (Number::Int(a), Number::Int(b)) => a == b,
            (Number::Float(a), Number::Float(b)) => a == b,
            (Number::Int(a), Number::Float(b)) | (Number::Float(b), Number::Int(a)) => {
                int_eq_float(a, b)
            }
        };
    }
    match (a, b) {
        (Value::Nil, Value::Nil) => true,
        (Value::Bin(a), Value::Bin(b)) => a == b,
        (Value::Str(a), Value::Str(b)) => a == b,
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| py_eq(a, b))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "lxmf_state_store_{}_{}_{}",
            name,
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn open(name: &str) -> (LxmfStore, PathBuf) {
        let dir = temp_dir(name);
        (LxmfStore::open(dir.join("state.db")).unwrap(), dir)
    }

    fn with_conn<T>(store: &LxmfStore, f: impl FnOnce(&Connection) -> T) -> T {
        f(store.lock().as_ref().unwrap())
    }

    fn count(store: &LxmfStore, table: &str) -> i64 {
        with_conn(store, |conn| {
            pragma_i64(conn, &format!("SELECT COUNT(*) FROM {table}")).unwrap()
        })
    }

    fn received(store: &LxmfStore, table: &str, id: &[u8]) -> f64 {
        with_conn(store, |conn| {
            conn.query_row(
                &format!("SELECT received FROM {table} WHERE transient_id=?"),
                params![id],
                |row| row.get(0),
            )
            .unwrap()
        })
    }

    /// A node's real caches hold hundreds of thousands of IDs: the import
    /// must be linear. (Checking each key against all the earlier ones took
    /// over five minutes for 412 000 IDs, and the node never started.)
    #[test]
    fn imports_a_large_legacy_cache_quickly() {
        let (store, dir) = open("large_import");
        let ids: HashMap<[u8; 32], f64> = (0..300_000u64)
            .map(|n| {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&n.to_le_bytes());
                id[24..].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
                (id, 1_795_000_000.0 + n as f64)
            })
            .collect();
        let path = dir.join("locally_processed");
        crate::storage::save_transient_ids(&path, &ids).unwrap();

        let started = Instant::now();
        assert_eq!(store.import_legacy_processed(&path), 300_000);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "import took {:?}",
            started.elapsed()
        );
        assert_eq!(count(&store, "processed_transient_ids"), 300_000);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn python_equal_keys_are_duplicates_and_others_are_not() {
        let dict = |keys: Vec<Value>| {
            python_dicts(Value::Map(
                keys.into_iter().map(|key| (key, Value::Nil)).collect(),
            ))
        };
        for (a, b) in [
            (Value::UInt(1), Value::Float(1.0)),
            (Value::Bool(true), Value::Int(1)),
            (Value::Int(0), Value::Float(-0.0)),
            (Value::Bin(vec![1, 2]), Value::Bin(vec![1, 2])),
        ] {
            assert!(dict(vec![a, b]).is_err());
        }
        for (a, b) in [
            (Value::UInt(1), Value::Float(1.5)),
            (Value::Bin(b"a".to_vec()), Value::Str("a".into())),
            (Value::Float(f64::NAN), Value::Float(f64::NAN)),
        ] {
            assert!(dict(vec![a, b]).is_ok());
        }
        // A repeated tuple key keeps the last value, as a Python dict does.
        let tuple = || Value::Array(vec![Value::UInt(1)]);
        let merged = python_dicts(Value::Map(vec![
            (tuple(), Value::UInt(1)),
            (Value::Array(vec![Value::Float(1.0)]), Value::UInt(2)),
        ]))
        .unwrap();
        assert_eq!(merged, Value::Map(vec![(tuple(), Value::UInt(2))]));
    }

    #[test]
    fn open_sets_upstream_pragmas_and_schema() {
        let (store, dir) = open("schema");
        with_conn(&store, |conn| {
            assert_eq!(pragma_i64(conn, "PRAGMA user_version").unwrap(), 1);
            assert_eq!(pragma_i64(conn, "PRAGMA auto_vacuum").unwrap(), 2);
            assert_eq!(pragma_i64(conn, "PRAGMA synchronous").unwrap(), 1);
            assert_eq!(
                pragma_i64(conn, "PRAGMA journal_size_limit").unwrap(),
                8_388_608
            );
            assert_eq!(pragma_i64(conn, "PRAGMA busy_timeout").unwrap(), 1500);
            let mode: String = conn
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .unwrap();
            assert_eq!(mode, "wal");
            let names: Vec<String> = conn
                .prepare(
                    "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
                )
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(
                names,
                [
                    "delivered_transient_ids",
                    "idx_delivered_received",
                    "idx_processed_received",
                    "idx_stampcost_updated",
                    "idx_tickets_in_dest",
                    "processed_transient_ids",
                    "stamp_costs",
                    "ticket_deliveries",
                    "tickets_inbound",
                    "tickets_outbound",
                ]
            );
        });
        store.close();
        // Reopening an existing store keeps it.
        assert!(LxmfStore::open(dir.join("state.db")).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_refuses_a_newer_database_version() {
        let dir = temp_dir("newer");
        let path = dir.join("state.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version = 2")
            .unwrap();
        assert!(matches!(
            LxmfStore::open(&path),
            Err(StoreError::NewerVersion(2))
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_fails_where_no_database_can_be() {
        let dir = temp_dir("unopenable");
        std::fs::create_dir(dir.join("state.db")).unwrap();
        assert!(matches!(
            LxmfStore::open(dir.join("state.db")),
            Err(StoreError::Sqlite(_))
        ));
        assert!(LxmfStore::open(dir.join("missing").join("state.db")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn conditional_claims_insert_only_when_absent() {
        let (store, dir) = open("claims");
        let id = [0x11; 32];
        assert!(store.conditionally_claim_delivered(&id, 10.0));
        assert!(!store.conditionally_claim_delivered(&id, 20.0));
        assert_eq!(received(&store, "delivered_transient_ids", &id), 10.0);
        assert!(store.has_delivered(&id));
        assert!(!store.has_delivered(&[0x12; 32]));

        // The processed IDs are a separate table.
        assert!(store.conditionally_claim_processed(&id, 30.0));
        assert!(!store.conditionally_claim_processed(&id, 40.0));
        assert_eq!(received(&store, "processed_transient_ids", &id), 30.0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unconditional_marks_insert_or_update_the_time() {
        let (store, dir) = open("marks");
        let id = [0x21; 32];
        assert!(store.mark_locally_delivered(&id, 10.0));
        assert!(store.mark_locally_delivered(&id, 15.0));
        assert_eq!(received(&store, "delivered_transient_ids", &id), 15.0);
        assert!(!store.conditionally_claim_delivered(&id, 20.0));

        assert!(store.unconditionally_mark_processed(&id, 10.0));
        assert!(!store.conditionally_claim_processed(&id, 12.0));
        assert!(store.unconditionally_mark_processed(&id, 18.0));
        assert_eq!(received(&store, "processed_transient_ids", &id), 18.0);
        assert_eq!(count(&store, "processed_transient_ids"), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn known_delivered_answers_in_chunks() {
        let (store, dir) = open("known");
        let ids: Vec<[u8; 32]> = (0..1300u32)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                id
            })
            .collect();
        for id in ids.iter().step_by(2) {
            store.mark_locally_delivered(id, 1.0);
        }
        // Duplicates in the query are answered once.
        let query = ids.iter().chain(ids.iter().take(10)).map(|id| &id[..]);
        let known = store.known_delivered(query);
        assert_eq!(known.len(), 650);
        assert!(ids
            .iter()
            .step_by(2)
            .all(|id| known.contains(id.as_slice())));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn culls_remove_entries_before_the_cutoff_in_bounded_batches() {
        let (store, dir) = open("culls");
        for i in 0..10u8 {
            store.mark_locally_delivered(&[i; 32], f64::from(i));
            store.unconditionally_mark_processed(&[i; 32], f64::from(i));
        }
        // Strictly before the cutoff, at most `max_entries` at a time.
        assert_eq!(store.cull_delivered(5.0, 3), 3);
        assert_eq!(store.cull_delivered(5.0, 3), 2);
        assert_eq!(store.cull_delivered(5.0, 3), 0);
        assert!(store.has_delivered(&[5; 32]));
        assert!(!store.has_delivered(&[4; 32]));
        assert_eq!(store.cull_processed(100.0, CULL_CHUNK), 10);

        store.update_stamp_cost(&[1; 16], Some(3.0));
        assert_eq!(
            store.cull_stamp_costs(now_timestamp() - 60.0, CULL_CHUNK),
            0
        );
        assert_eq!(
            store.cull_stamp_costs(now_timestamp() + 60.0, CULL_CHUNK),
            1
        );

        store.remember_ticket(&[1; 16], 100.0, &[0xA1; 16]);
        store.remember_ticket(&[2; 16], 200.0, &[0xA2; 16]);
        assert_eq!(store.cull_tickets_outbound(150.0, CULL_CHUNK), 1);
        store.store_inbound_ticket(&[1; 16], &[0xB1; 16], 100.0);
        store.store_inbound_ticket(&[1; 16], &[0xB2; 16], 200.0);
        assert_eq!(store.cull_tickets_inbound(200.0, CULL_CHUNK), 1);
        assert_eq!(count(&store, "tickets_outbound"), 1);
        assert_eq!(count(&store, "tickets_inbound"), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stamp_costs_track_updates_and_use() {
        let (store, dir) = open("stamp_costs");
        let used = |hash: &[u8]| -> Option<f64> {
            with_conn(&store, |conn| {
                conn.query_row(
                    "SELECT used FROM stamp_costs WHERE destination_hash=?",
                    params![hash],
                    |row| row.get(0),
                )
                .unwrap()
            })
        };
        assert_eq!(store.get_outbound_stamp_cost(&[1; 16]), None);

        let before = now_timestamp();
        assert!(store.update_stamp_cost(&[1; 16], Some(12.5)));
        assert_eq!(used(&[1; 16]), None);
        assert_eq!(store.get_outbound_stamp_cost(&[1; 16]), Some(12.5));
        let first_use = used(&[1; 16]).unwrap();
        assert!(first_use >= before);

        // An update keeps `used` and replaces the cost and its time.
        assert!(store.update_stamp_cost(&[1; 16], None));
        assert_eq!(used(&[1; 16]), Some(first_use));
        // A NULL cost reads as none, and still counts as used.
        assert_eq!(store.get_outbound_stamp_cost(&[1; 16]), None);
        assert!(used(&[1; 16]).unwrap() >= first_use);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tickets_are_stored_and_recalled_while_unexpired() {
        let (store, dir) = open("tickets");
        let now = now_timestamp();
        let destination = [0x33; 16];

        assert!(store.remember_ticket(&destination, now + 100.0, &[0xA1; 16]));
        assert_eq!(
            store.get_outbound_ticket(&destination),
            Some(vec![0xA1; 16])
        );
        assert_eq!(
            store.get_outbound_ticket_expiry(&destination),
            Some(now + 100.0)
        );
        // Replaced by a later one; an expired one is not returned.
        assert!(store.remember_ticket(&destination, now - 1.0, &[0xA2; 16]));
        assert_eq!(store.get_outbound_ticket(&destination), None);
        assert_eq!(store.get_outbound_ticket_expiry(&destination), None);

        assert_eq!(store.get_inbound_tickets(&destination), None);
        store.store_inbound_ticket(&destination, &[0xB1; 16], now + 1000.0);
        store.store_inbound_ticket(&destination, &[0xB2; 16], now + 2000.0);
        store.store_inbound_ticket(&destination, &[0xB3; 16], now - 1.0);
        store.store_inbound_ticket(&[0x34; 16], &[0xB4; 16], now + 3000.0);
        let mut inbound = store.get_inbound_tickets(&destination).unwrap();
        inbound.sort();
        assert_eq!(inbound, vec![vec![0xB1; 16], vec![0xB2; 16]]);

        assert_eq!(store.get_last_ticket_delivery(&destination), None);
        assert!(store.mark_last_ticket_delivery(&destination, 5.0));
        assert!(store.mark_last_ticket_delivery(&destination, 6.0));
        assert_eq!(store.get_last_ticket_delivery(&destination), Some(6.0));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reusable_inbound_ticket_is_the_latest_valid_beyond_renewal() {
        let (store, dir) = open("reusable");
        let now = now_timestamp();
        let destination = [0x44; 16];
        let renew = 1000.0;
        store.store_inbound_ticket(&destination, &[0xC1; 16], now + 500.0);
        assert_eq!(store.get_reusable_inbound_ticket(&destination, renew), None);

        store.store_inbound_ticket(&destination, &[0xC2; 16], now + 5000.0);
        store.store_inbound_ticket(&destination, &[0xC3; 16], now + 9000.0);
        assert_eq!(
            store.get_reusable_inbound_ticket(&destination, renew),
            Some((now + 9000.0, vec![0xC3; 16]))
        );
        // A ticket is moved to another destination when stored again.
        store.store_inbound_ticket(&[0x45; 16], &[0xC3; 16], now + 9000.0);
        assert_eq!(
            store.get_reusable_inbound_ticket(&destination, renew),
            Some((now + 5000.0, vec![0xC2; 16]))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn incremental_vacuum_frees_at_most_the_page_budget() {
        let (store, dir) = open("vacuum");
        for i in 0..4000u32 {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            store.mark_locally_delivered(&id, 1.0);
        }
        assert_eq!(store.cull_delivered(2.0, CULL_CHUNK), 4000);
        let freelist = || {
            with_conn(&store, |conn| {
                pragma_i64(conn, "PRAGMA freelist_count").unwrap()
            })
        };
        let free = freelist();
        assert!(free > 10, "{free} free pages");

        assert_eq!(store.incremental_vacuum(5), 5);
        assert_eq!(freelist(), free - 5);
        assert_eq!(store.incremental_vacuum(VACUUM_PAGES), (free - 5) as u64);
        assert_eq!(freelist(), 0);
        assert_eq!(store.incremental_vacuum(VACUUM_PAGES), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_closed_store_does_nothing() {
        let (store, dir) = open("closed");
        store.mark_locally_delivered(&[1; 32], 1.0);
        store.close();
        store.close();
        // A claim that cannot be made counts as a duplicate.
        assert!(store.conditionally_claim_delivered(&[2; 32], 1.0));
        assert!(store.conditionally_claim_processed(&[2; 32], 1.0));
        assert!(!store.mark_locally_delivered(&[2; 32], 1.0));
        assert!(!store.unconditionally_mark_processed(&[2; 32], 1.0));
        assert!(!store.has_delivered(&[1; 32]));
        assert!(store.known_delivered([&[1u8; 32][..]]).is_empty());
        assert!(!store.update_stamp_cost(&[1; 16], Some(1.0)));
        assert_eq!(store.get_outbound_stamp_cost(&[1; 16]), None);
        assert!(!store.remember_ticket(&[1; 16], f64::MAX, &[1; 16]));
        assert!(!store.store_inbound_ticket(&[1; 16], &[1; 16], f64::MAX));
        assert!(!store.mark_last_ticket_delivery(&[1; 16], 1.0));
        assert_eq!(store.get_outbound_ticket(&[1; 16]), None);
        assert_eq!(store.get_inbound_tickets(&[1; 16]), None);
        assert_eq!(store.cull_delivered(f64::MAX, CULL_CHUNK), 0);
        assert_eq!(store.incremental_vacuum(VACUUM_PAGES), 0);

        // An import into a closed store fails and keeps the file.
        let legacy = dir.join("local_deliveries");
        std::fs::write(
            &legacy,
            msgpack::pack(&Value::Map(vec![(
                Value::Bin(vec![3; 32]),
                Value::Float(5.0),
            )])),
        )
        .unwrap();
        assert_eq!(store.import_legacy_delivered(&legacy), -1);
        assert!(legacy.exists());

        // The data written before close is in the file.
        let reopened = LxmfStore::open(dir.join("state.db")).unwrap();
        assert!(reopened.has_delivered(&[1; 32]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn write_legacy(dir: &Path, name: &str, value: &Value) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, msgpack::pack(value)).unwrap();
        path
    }

    fn imported(path: &Path) -> bool {
        let mut imported = path.as_os_str().to_owned();
        imported.push(".imported");
        Path::new(&imported).exists() && !path.exists()
    }

    #[test]
    fn legacy_transient_ids_import_valid_entries_and_rename_the_file() {
        let (store, dir) = open("import_ids");
        store.mark_locally_delivered(&[1; 32], 99.0);
        let path = write_legacy(
            &dir,
            "local_deliveries",
            &Value::Map(vec![
                (Value::Bin(vec![1; 32]), Value::Float(5.0)),
                (Value::Bin(vec![2; 32]), Value::UInt(6)),
                (Value::Bin(vec![3; 32]), Value::Int(-1)),
                (Value::Bin(vec![4; 32]), Value::Bool(true)),
                (Value::Bin(vec![5; 31]), Value::Float(7.0)),
                (Value::Str("x".repeat(32)), Value::Float(8.0)),
                (Value::Bin(vec![6; 32]), Value::Float(f64::NAN)),
                (Value::Bin(vec![7; 32]), Value::Nil),
            ]),
        );
        assert_eq!(store.import_legacy_delivered(&path), 2);
        assert!(imported(&path));
        // Existing entries are kept.
        assert_eq!(received(&store, "delivered_transient_ids", &[1; 32]), 99.0);
        assert_eq!(received(&store, "delivered_transient_ids", &[2; 32]), 6.0);
        assert_eq!(count(&store, "delivered_transient_ids"), 2);

        let path = write_legacy(
            &dir,
            "locally_processed",
            &Value::Map(vec![(Value::Bin(vec![8; 32]), Value::Float(9.0))]),
        );
        assert_eq!(store.import_legacy_processed(&path), 1);
        assert!(imported(&path));
        assert_eq!(received(&store, "processed_transient_ids", &[8; 32]), 9.0);

        // An empty dict imports nothing but still counts as imported.
        let path = write_legacy(&dir, "empty", &Value::Map(Vec::new()));
        assert_eq!(store.import_legacy_processed(&path), 0);
        assert!(imported(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unreadable_legacy_files_are_not_imported() {
        let (store, dir) = open("import_invalid");
        let cases = [
            (
                "not_a_dict",
                msgpack::pack(&Value::Array(vec![Value::UInt(1)])),
            ),
            ("garbage", vec![0xc1]),
            ("truncated", vec![0x81, 0xc4, 0x20]),
            (
                "duplicate_key",
                msgpack::pack(&Value::Map(vec![
                    (Value::Bin(vec![1; 32]), Value::Float(1.0)),
                    (Value::Bin(vec![1; 32]), Value::Float(2.0)),
                ])),
            ),
            (
                // 1 == 1.0 as Python dict keys.
                "numerically_duplicate_key",
                msgpack::pack(&Value::Map(vec![
                    (Value::UInt(1), Value::Float(1.0)),
                    (Value::Float(1.0), Value::Float(2.0)),
                ])),
            ),
            (
                "unhashable_key",
                msgpack::pack(&Value::Map(vec![(
                    Value::Map(Vec::new()),
                    Value::Float(1.0),
                )])),
            ),
        ];
        for (name, data) in cases {
            let path = dir.join(name);
            std::fs::write(&path, data).unwrap();
            assert_eq!(store.import_legacy_delivered(&path), -1, "{name}");
            assert!(path.exists(), "{name}");
        }
        assert_eq!(store.import_legacy_delivered(&dir.join("missing")), -1);

        // Repeated array (tuple) keys keep the last value; trailing bytes
        // are ignored, as by umsgpack.
        let mut data = msgpack::pack(&Value::Map(vec![
            (Value::Array(vec![Value::UInt(1)]), Value::Float(1.0)),
            (Value::Array(vec![Value::UInt(1)]), Value::Float(2.0)),
            (Value::Bin(vec![9; 32]), Value::Float(3.0)),
        ]));
        data.extend_from_slice(&[0, 1, 2]);
        let path = dir.join("tuple_keys");
        std::fs::write(&path, data).unwrap();
        assert_eq!(store.import_legacy_delivered(&path), 1);
        assert!(imported(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_stamp_costs_import_valid_entries() {
        let (store, dir) = open("import_costs");
        store.update_stamp_cost(&[1; 16], Some(50.0));
        let entry = |values: Vec<Value>| Value::Array(values);
        let path = write_legacy(
            &dir,
            "outbound_stamp_costs",
            &Value::Map(vec![
                (
                    Value::Bin(vec![1; 16]),
                    entry(vec![Value::Float(1.0), Value::Float(2.0)]),
                ),
                (
                    Value::Bin(vec![2; 16]),
                    entry(vec![Value::UInt(3), Value::UInt(4)]),
                ),
                (
                    Value::Bin(vec![3; 16]),
                    entry(vec![Value::Float(5.0), Value::Nil]),
                ),
                (
                    Value::Bin(vec![4; 16]),
                    entry(vec![Value::Float(6.0), Value::Str("7".into())]),
                ),
                (Value::Bin(vec![5; 16]), entry(vec![Value::Float(8.0)])),
                (
                    Value::Bin(vec![6; 15]),
                    entry(vec![Value::Float(9.0), Value::Float(1.0)]),
                ),
                (
                    Value::Bin(vec![7; 16]),
                    entry(vec![Value::Nil, Value::Float(1.0)]),
                ),
                (Value::Bin(vec![8; 16]), Value::Float(1.0)),
                (
                    Value::Bin(vec![9; 16]),
                    entry(vec![Value::Float(10.0), Value::Int(-2), Value::Nil]),
                ),
            ]),
        );
        assert_eq!(store.import_legacy_stamp_costs(&path), 4);
        assert!(imported(&path));
        let row = |hash: &[u8]| -> Option<(f64, Option<f64>, Option<f64>)> {
            with_conn(&store, |conn| {
                conn.query_row(
                    "SELECT updated, used, cost FROM stamp_costs WHERE destination_hash=?",
                    params![hash],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .unwrap()
            })
        };
        assert_eq!(row(&[1; 16]).unwrap().2, Some(50.0));
        assert_eq!(row(&[2; 16]), Some((3.0, None, Some(4.0))));
        assert_eq!(row(&[3; 16]), Some((5.0, None, None)));
        assert_eq!(row(&[4; 16]), None);
        assert_eq!(row(&[9; 16]), Some((10.0, None, Some(-2.0))));
        assert_eq!(count(&store, "stamp_costs"), 4);

        // A cost Python's sqlite3 cannot bind fails the whole import.
        let path = write_legacy(
            &dir,
            "huge",
            &Value::Map(vec![
                (
                    Value::Bin(vec![10; 16]),
                    entry(vec![Value::Float(1.0), Value::Float(2.0)]),
                ),
                (
                    Value::Bin(vec![11; 16]),
                    entry(vec![Value::Float(1.0), Value::UInt(u64::MAX)]),
                ),
            ]),
        );
        assert_eq!(store.import_legacy_stamp_costs(&path), -1);
        assert!(path.exists());
        assert_eq!(count(&store, "stamp_costs"), 4);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_tickets_import_valid_entries() {
        let (store, dir) = open("import_tickets");
        let future = now_timestamp() + 10_000.0;
        let bin = |byte: u8, len: usize| Value::Bin(vec![byte; len]);
        let path = write_legacy(
            &dir,
            "available_tickets",
            &Value::Map(vec![
                (
                    Value::Str("outbound".into()),
                    Value::Map(vec![
                        (
                            bin(1, 16),
                            Value::Array(vec![Value::Float(future), bin(0xA1, 16)]),
                        ),
                        (
                            bin(2, 16),
                            Value::Array(vec![Value::Float(future), bin(0xA2, 15)]),
                        ),
                        (bin(3, 16), Value::Array(vec![Value::Float(future)])),
                        (
                            bin(4, 17),
                            Value::Array(vec![Value::Float(future), bin(0xA4, 16)]),
                        ),
                    ]),
                ),
                (
                    Value::Str("inbound".into()),
                    Value::Map(vec![
                        (
                            bin(5, 16),
                            Value::Map(vec![
                                (bin(0xB1, 16), Value::Array(vec![Value::Float(future)])),
                                (bin(0xB2, 16), Value::Array(vec![])),
                                (bin(0xB3, 16), Value::Float(future)),
                                (bin(0xB4, 8), Value::Array(vec![Value::Float(future)])),
                            ]),
                        ),
                        (bin(6, 16), Value::Array(vec![bin(0xB5, 16)])),
                    ]),
                ),
                (
                    Value::Str("last_deliveries".into()),
                    Value::Map(vec![
                        (bin(7, 16), Value::UInt(1234)),
                        (bin(8, 16), Value::Str("now".into())),
                    ]),
                ),
                // Only `str` section names count.
                (
                    Value::Bin(b"outbound".to_vec()),
                    Value::Map(vec![(
                        bin(9, 16),
                        Value::Array(vec![Value::Float(future), bin(0xA9, 16)]),
                    )]),
                ),
            ]),
        );
        assert_eq!(store.import_legacy_tickets(&path), 3);
        assert!(imported(&path));
        assert_eq!(store.get_outbound_ticket(&[1; 16]), Some(vec![0xA1; 16]));
        assert_eq!(store.get_outbound_ticket(&[9; 16]), None);
        assert_eq!(
            store.get_inbound_tickets(&[5; 16]),
            Some(vec![vec![0xB1; 16]])
        );
        assert_eq!(store.get_last_ticket_delivery(&[7; 16]), Some(1234.0));
        assert_eq!(count(&store, "tickets_outbound"), 1);
        assert_eq!(count(&store, "tickets_inbound"), 1);
        assert_eq!(count(&store, "ticket_deliveries"), 1);

        // Missing sections import nothing.
        let path = write_legacy(&dir, "sectionless", &Value::Map(Vec::new()));
        assert_eq!(store.import_legacy_tickets(&path), 0);
        assert!(imported(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
