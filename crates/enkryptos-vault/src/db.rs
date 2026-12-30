use crate::crypto::{self, CryptoError};
use chrono::{DateTime, Utc};
use enkryptos_core::{
    Broker, MailboxConfig, Profile, RemovalRequest, RequestStatus, StateTransitionError, Tier,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault already exists at {0}")]
    AlreadyExists(String),
    #[error("vault does not exist at {0}")]
    NotFound(String),
    #[error("invalid passphrase or corrupted encrypted vault")]
    InvalidPassphrase,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("state transition error: {0}")]
    Transition(#[from] StateTransitionError),
    #[error("record not found: {0}")]
    RecordNotFound(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub event_type: String,
    pub entity_id: Option<String>,
    pub detail: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentMessage {
    pub id: Uuid,
    pub request_id: Uuid,
    pub profile_id: Uuid,
    pub broker_id: String,
    pub mailbox_id: Uuid,
    pub message_id: String,
    pub recipient_email: String,
    pub subject: String,
    pub template_key: String,
    pub disclosure_stage: String,
    /// Full RFC 5322 `.eml` bytes stored encrypted inside SQLCipher for auditability.
    pub raw_eml: String,
    pub sent_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImapCursor {
    pub mailbox_id: Uuid,
    pub folder: String,
    pub uidvalidity: u32,
    pub last_uid: u32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceivedReply {
    pub id: Uuid,
    pub mailbox_id: Uuid,
    pub uidvalidity: u32,
    pub imap_uid: u32,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub from_address: String,
    pub to_address: Option<String>,
    pub subject: String,
    pub body_text: String,
    /// Full RFC 5322 inbound email stored encrypted inside SQLCipher.
    pub raw_eml: String,
    pub matched_request_id: Option<Uuid>,
    pub matched_reference_code: Option<String>,
    pub matched_broker_id: Option<String>,
    pub classification: String,
    pub confidence: f32,
    pub classifier_name: String,
    pub extracted_links: Vec<String>,
    pub summary: String,
    pub received_at: DateTime<Utc>,
    pub processed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultStats {
    pub profile_count: usize,
    pub mailbox_count: usize,
    pub broker_count: usize,
    pub sent_message_count: usize,
    pub received_reply_count: usize,
    pub request_counts_by_status: BTreeMap<String, usize>,
}

/// Policy controlling SLA overdue transitions, non-compliance escalation, and re-check cycles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenancePolicy {
    /// Maximum total send attempts (initial + follow-ups) before escalating overdue -> non_compliant.
    pub max_attempts: u32,
    /// Follow-up SLA window (days) used when re-sending an overdue request.
    pub follow_up_interval_days: Option<u16>,
    /// Automatically move `recheck_due` requests back to `queued` for re-dispatch.
    pub auto_requeue_rechecks: bool,
}

impl Default for MaintenancePolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            follow_up_interval_days: Some(15),
            auto_requeue_rechecks: true,
        }
    }
}

/// Summary of state transitions performed during one lifecycle maintenance pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MaintenanceReport {
    pub marked_overdue: Vec<String>,
    pub marked_non_compliant: Vec<String>,
    pub marked_recheck_due: Vec<String>,
    pub requeued_from_recheck: Vec<String>,
    pub due_followups: usize,
    pub due_queued: usize,
}

impl MaintenanceReport {
    pub fn total_changes(&self) -> usize {
        self.marked_overdue.len()
            + self.marked_non_compliant.len()
            + self.marked_recheck_due.len()
            + self.requeued_from_recheck.len()
    }
}

/// Encrypted local SQLCipher vault storing family PII, Gmail credentials, brokers, and requests.
pub struct Vault {
    conn: Connection,
    path: PathBuf,
    hex_key: Zeroizing<String>,
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mailboxes (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    email_address TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    jurisdiction TEXT NOT NULL,
    is_minor INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS brokers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    domain TEXT NOT NULL,
    tier INTEGER NOT NULL,
    honors_non_statutory_us INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS removal_requests (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL,
    broker_id TEXT NOT NULL,
    reference_code TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_sent_at TEXT,
    next_action_at TEXT,
    notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(profile_id, broker_id),
    FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    FOREIGN KEY(broker_id) REFERENCES brokers(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    entity_id TEXT,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sent_messages (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    broker_id TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    message_id TEXT NOT NULL UNIQUE,
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    template_key TEXT NOT NULL,
    disclosure_stage TEXT NOT NULL,
    raw_eml TEXT NOT NULL,
    sent_at TEXT NOT NULL,
    FOREIGN KEY(request_id) REFERENCES removal_requests(id) ON DELETE CASCADE,
    FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    FOREIGN KEY(broker_id) REFERENCES brokers(id) ON DELETE CASCADE,
    FOREIGN KEY(mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS imap_cursors (
    mailbox_id TEXT NOT NULL,
    folder TEXT NOT NULL,
    uidvalidity INTEGER NOT NULL,
    last_uid INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(mailbox_id, folder),
    FOREIGN KEY(mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS received_replies (
    id TEXT PRIMARY KEY,
    mailbox_id TEXT NOT NULL,
    uidvalidity INTEGER NOT NULL DEFAULT 0,
    imap_uid INTEGER NOT NULL,
    message_id TEXT,
    in_reply_to TEXT,
    from_address TEXT NOT NULL,
    to_address TEXT,
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    raw_eml TEXT NOT NULL,
    matched_request_id TEXT,
    matched_reference_code TEXT,
    matched_broker_id TEXT,
    classification TEXT NOT NULL,
    confidence REAL NOT NULL,
    classifier_name TEXT NOT NULL,
    extracted_links_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    received_at TEXT NOT NULL,
    processed_at TEXT NOT NULL,
    UNIQUE(mailbox_id, uidvalidity, imap_uid),
    FOREIGN KEY(mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE,
    FOREIGN KEY(matched_request_id) REFERENCES removal_requests(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS checklist_completions (
    profile_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    notes TEXT,
    PRIMARY KEY(profile_id, item_id),
    FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_requests_profile_status
    ON removal_requests(profile_id, status);
CREATE INDEX IF NOT EXISTS idx_requests_reference
    ON removal_requests(reference_code);
CREATE INDEX IF NOT EXISTS idx_sent_messages_mailbox_time
    ON sent_messages(mailbox_id, sent_at);
CREATE INDEX IF NOT EXISTS idx_sent_messages_request
    ON sent_messages(request_id);
CREATE INDEX IF NOT EXISTS idx_received_replies_classification
    ON received_replies(classification, received_at);
CREATE INDEX IF NOT EXISTS idx_received_replies_request
    ON received_replies(matched_request_id);
"#;

impl Vault {
    /// Initialize a brand new SQLCipher-encrypted vault at `path`.
    pub fn init(path: &Path, passphrase: &str) -> Result<Self, VaultError> {
        if path.exists() {
            return Err(VaultError::AlreadyExists(path.display().to_string()));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let salt = crypto::create_salt_file(path)?;
        let hex_key = crypto::derive_sqlcipher_hex_key(passphrase.as_bytes(), &salt)?;

        let conn = Connection::open(path)?;
        Self::apply_key_and_pragmas(&conn, &hex_key)?;
        conn.execute_batch(SCHEMA_SQL)?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '5')",
            [],
        )?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }

        let vault = Self {
            conn,
            path: path.to_path_buf(),
            hex_key,
        };
        vault.log_audit("vault_init", None, "Initialized encrypted SQLCipher vault")?;
        Ok(vault)
    }

    /// Open and unlock an existing SQLCipher vault using its companion `.salt` file.
    pub fn open(path: &Path, passphrase: &str) -> Result<Self, VaultError> {
        if !path.exists() {
            return Err(VaultError::NotFound(path.display().to_string()));
        }
        let salt = crypto::read_salt_file(path)?;
        let hex_key = crypto::derive_sqlcipher_hex_key(passphrase.as_bytes(), &salt)?;

        let mut conn = Connection::open(path)?;
        Self::apply_key_and_pragmas(&conn, &hex_key)?;

        // Probe encrypted schema so a bad passphrase fails immediately with InvalidPassphrase.
        let version: Result<String, _> = conn.query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        );
        match version {
            Ok(ver) => {
                if ver != "5" {
                    // Idempotently ensure newer tables & indexes exist when upgrading v1..v4 vaults.
                    conn.execute_batch(SCHEMA_SQL)?;
                    Self::migrate_received_replies_v5(&mut conn)?;
                    conn.execute(
                        "UPDATE meta SET value = '5' WHERE key = 'schema_version'",
                        [],
                    )?;
                }
                Ok(Self {
                    conn,
                    path: path.to_path_buf(),
                    hex_key,
                })
            }
            Err(_) => Err(VaultError::InvalidPassphrase),
        }
    }

    fn migrate_received_replies_v5(conn: &mut Connection) -> Result<(), VaultError> {
        let has_uidvalidity = {
            let mut stmt = conn.prepare("PRAGMA table_info(received_replies)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for col in cols {
                if col? == "uidvalidity" {
                    found = true;
                    break;
                }
            }
            found
        };
        if has_uidvalidity {
            return Ok(());
        }

        let tx = conn.transaction()?;
        tx.execute_batch(
            r#"
            CREATE TABLE received_replies_v5 (
                id TEXT PRIMARY KEY,
                mailbox_id TEXT NOT NULL,
                uidvalidity INTEGER NOT NULL DEFAULT 0,
                imap_uid INTEGER NOT NULL,
                message_id TEXT,
                in_reply_to TEXT,
                from_address TEXT NOT NULL,
                to_address TEXT,
                subject TEXT NOT NULL,
                body_text TEXT NOT NULL,
                raw_eml TEXT NOT NULL,
                matched_request_id TEXT,
                matched_reference_code TEXT,
                matched_broker_id TEXT,
                classification TEXT NOT NULL,
                confidence REAL NOT NULL,
                classifier_name TEXT NOT NULL,
                extracted_links_json TEXT NOT NULL,
                summary TEXT NOT NULL,
                received_at TEXT NOT NULL,
                processed_at TEXT NOT NULL,
                UNIQUE(mailbox_id, uidvalidity, imap_uid),
                FOREIGN KEY(mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE,
                FOREIGN KEY(matched_request_id) REFERENCES removal_requests(id) ON DELETE SET NULL
            );
            INSERT INTO received_replies_v5 (
                id, mailbox_id, uidvalidity, imap_uid, message_id, in_reply_to,
                from_address, to_address, subject, body_text, raw_eml,
                matched_request_id, matched_reference_code, matched_broker_id,
                classification, confidence, classifier_name, extracted_links_json,
                summary, received_at, processed_at
            )
            SELECT
                id, mailbox_id,
                COALESCE((SELECT c.uidvalidity FROM imap_cursors c WHERE c.mailbox_id = received_replies.mailbox_id LIMIT 1), 0),
                imap_uid, message_id, in_reply_to,
                from_address, to_address, subject, body_text, raw_eml,
                matched_request_id, matched_reference_code, matched_broker_id,
                classification, confidence, classifier_name, extracted_links_json,
                summary, received_at, processed_at
            FROM received_replies;
            DROP TABLE received_replies;
            ALTER TABLE received_replies_v5 RENAME TO received_replies;
            CREATE INDEX IF NOT EXISTS idx_received_replies_classification
                ON received_replies(classification, received_at);
            CREATE INDEX IF NOT EXISTS idx_received_replies_request
                ON received_replies(matched_request_id);
            "#,
        )?;
        tx.commit()?;
        Ok(())
    }

    fn apply_key_and_pragmas(conn: &Connection, hex_key: &str) -> Result<(), VaultError> {
        // Raw 256-bit key derived via Argon2id skips SQLCipher's internal PBKDF2 pass.
        conn.execute_batch(&format!(
            "PRAGMA key = \"x'{hex_key}'\";\nPRAGMA foreign_keys = ON;\nPRAGMA journal_mode = WAL;"
        ))
        .map_err(|_| VaultError::InvalidPassphrase)?;
        Ok(())
    }

    /// Create an encrypted online backup of the SQLCipher vault (and companion `.salt`) at `dest_path`.
    pub fn backup_to(&self, dest_path: &Path) -> Result<(), VaultError> {
        let dest_salt = crypto::salt_path_for(dest_path);
        if dest_path.exists() || dest_salt.exists() {
            return Err(VaultError::AlreadyExists(dest_path.display().to_string()));
        }
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if self.hex_key.len() != 64 || !self.hex_key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VaultError::InvalidArgument(
                "internal vault key format invalid".into(),
            ));
        }

        crypto::copy_salt_file(&self.path, dest_path)?;
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");

        let attach_sql = format!(
            "ATTACH DATABASE ?1 AS enk_backup KEY \"x'{}'\"",
            self.hex_key.as_str()
        );
        if let Err(err) = self
            .conn
            .execute(&attach_sql, params![dest_path.to_string_lossy().as_ref()])
        {
            let _ = fs::remove_file(&dest_salt);
            return Err(VaultError::Db(err));
        }

        let export_res = self.conn.query_row("SELECT sqlcipher_export('enk_backup')", [], |_| Ok(()));
        let export_ok = match export_res {
            Ok(()) | Err(rusqlite::Error::QueryReturnedNoRows) => Ok(()),
            Err(err) => Err(VaultError::Db(err)),
        };

        let _ = self.conn.execute("DETACH DATABASE enk_backup", []);

        if let Err(err) = export_ok {
            let _ = fs::remove_file(dest_path);
            let _ = fs::remove_file(&dest_salt);
            return Err(err);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dest_path, fs::Permissions::from_mode(0o600));
        }

        let name = dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup.db");
        self.log_audit("vault_backup", None, &format!("Created encrypted backup `{name}`"))?;
        Ok(())
    }

    /// Rotate the vault master passphrase and companion `.salt` atomically using SQLCipher `PRAGMA rekey`.
    pub fn rekey(&mut self, new_passphrase: &str) -> Result<(), VaultError> {
        if new_passphrase.len() < 8 {
            return Err(VaultError::InvalidArgument(
                "new passphrase must be at least 8 characters".into(),
            ));
        }
        let new_salt = crypto::generate_salt();
        let new_hex_key = crypto::derive_sqlcipher_hex_key(new_passphrase.as_bytes(), &new_salt)?;
        if new_hex_key.len() != 64 || !new_hex_key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VaultError::InvalidArgument(
                "derived key format invalid".into(),
            ));
        }

        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        self.conn
            .execute_batch(&format!("PRAGMA rekey = \"x'{}'\";", new_hex_key.as_str()))?;
        crypto::write_salt_file_atomic(&self.path, &new_salt)?;
        self.hex_key = new_hex_key;
        self.log_audit("vault_rekey", None, "Rotated vault passphrase and salt")?;
        Ok(())
    }

    pub fn log_audit(
        &self,
        event_type: &str,
        entity_id: Option<&str>,
        detail: &str,
    ) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO audit_events (event_type, entity_id, detail, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![event_type, entity_id, detail, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn recent_audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, event_type, entity_id, detail, created_at
             FROM audit_events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let ts: String = row.get(4)?;
            let created_at = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(AuditEvent {
                id: row.get(0)?,
                event_type: row.get(1)?,
                entity_id: row.get(2)?,
                detail: row.get(3)?,
                created_at,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(VaultError::Db)
    }

    // --- Family Profiles ---

    pub fn upsert_profile(&self, profile: &Profile) -> Result<(), VaultError> {
        let json = serde_json::to_string(profile)?;
        self.conn.execute(
            "INSERT INTO profiles (id, jurisdiction, is_minor, payload_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
               jurisdiction = excluded.jurisdiction,
               is_minor = excluded.is_minor,
               payload_json = excluded.payload_json,
               updated_at = excluded.updated_at",
            params![
                profile.id.to_string(),
                profile.jurisdiction.to_string(),
                if profile.is_minor { 1 } else { 0 },
                json,
                profile.created_at.to_rfc3339(),
                profile.updated_at.to_rfc3339(),
            ],
        )?;
        self.log_audit(
            "profile_upsert",
            Some(&profile.id.to_string()),
            &format!(
                "Saved profile (jurisdiction={}, minor={})",
                profile.jurisdiction, profile.is_minor
            ),
        )?;
        Ok(())
    }

    pub fn list_profiles(&self) -> Result<Vec<Profile>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM profiles ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut profiles = Vec::new();
        for row in rows {
            let json = row?;
            profiles.push(serde_json::from_str(&json)?);
        }
        Ok(profiles)
    }

    pub fn get_profile(&self, id: Uuid) -> Result<Option<Profile>, VaultError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM profiles WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn assign_profile_mailbox(
        &self,
        profile_id: Uuid,
        mailbox_id: Uuid,
    ) -> Result<Profile, VaultError> {
        if self.get_mailbox(mailbox_id)?.is_none() {
            return Err(VaultError::RecordNotFound(mailbox_id.to_string()));
        }
        let mut profile = self
            .get_profile(profile_id)?
            .ok_or_else(|| VaultError::RecordNotFound(profile_id.to_string()))?;
        profile.default_mailbox_id = Some(mailbox_id);
        profile.updated_at = Utc::now();
        self.upsert_profile(&profile)?;
        Ok(profile)
    }

    pub fn delete_profile(&self, profile_id: Uuid) -> Result<bool, VaultError> {
        let affected = self.conn.execute(
            "DELETE FROM profiles WHERE id = ?1",
            params![profile_id.to_string()],
        )?;
        if affected > 0 {
            self.log_audit(
                "profile_delete",
                Some(&profile_id.to_string()),
                "Deleted profile and cascaded requests/messages",
            )?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    // --- Gmail / Mailboxes ---

    pub fn upsert_mailbox(&self, mailbox: &MailboxConfig) -> Result<(), VaultError> {
        let json = serde_json::to_string(mailbox)?;
        self.conn.execute(
            "INSERT INTO mailboxes (id, label, email_address, payload_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               label = excluded.label,
               email_address = excluded.email_address,
               payload_json = excluded.payload_json",
            params![
                mailbox.id.to_string(),
                mailbox.label,
                mailbox.email_address,
                json,
                mailbox.created_at.to_rfc3339(),
            ],
        )?;
        self.log_audit(
            "mailbox_upsert",
            Some(&mailbox.id.to_string()),
            &format!(
                "Saved mailbox label=`{}` host=`{}` daily_limit={}",
                mailbox.label, mailbox.smtp_host, mailbox.daily_send_limit
            ),
        )?;
        Ok(())
    }

    pub fn list_mailboxes(&self) -> Result<Vec<MailboxConfig>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM mailboxes ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut mailboxes = Vec::new();
        for row in rows {
            mailboxes.push(serde_json::from_str(&row?)?);
        }
        Ok(mailboxes)
    }

    pub fn get_mailbox(&self, id: Uuid) -> Result<Option<MailboxConfig>, VaultError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM mailboxes WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn delete_mailbox(&mut self, mailbox_id: Uuid) -> Result<bool, VaultError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM mailboxes WHERE id = ?1",
            params![mailbox_id.to_string()],
        )?;
        if affected == 0 {
            return Ok(false);
        }

        // Clear any profile default_mailbox_id references pointing to the deleted mailbox.
        let profile_jsons: Vec<String> = {
            let mut stmt = tx.prepare("SELECT payload_json FROM profiles")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let now = Utc::now();
        for json in profile_jsons {
            let mut profile: Profile = serde_json::from_str(&json)?;
            if profile.default_mailbox_id == Some(mailbox_id) {
                profile.default_mailbox_id = None;
                profile.updated_at = now;
                let updated_json = serde_json::to_string(&profile)?;
                tx.execute(
                    "UPDATE profiles SET payload_json = ?1, updated_at = ?2 WHERE id = ?3",
                    params![updated_json, now.to_rfc3339(), profile.id.to_string()],
                )?;
            }
        }

        tx.execute(
            "INSERT INTO audit_events (event_type, entity_id, detail, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![
                "mailbox_delete",
                mailbox_id.to_string(),
                "Deleted mailbox and cleared profile defaults",
                now.to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    // --- Brokers ---

    pub fn get_broker(&self, id: &str) -> Result<Option<Broker>, VaultError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM brokers WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn upsert_brokers(&mut self, brokers: &[Broker]) -> Result<usize, VaultError> {
        let tx = self.conn.transaction()?;
        let now = Utc::now().to_rfc3339();
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO brokers (id, name, domain, tier, honors_non_statutory_us, payload_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                   name = excluded.name,
                   domain = excluded.domain,
                   tier = excluded.tier,
                   honors_non_statutory_us = excluded.honors_non_statutory_us,
                   payload_json = excluded.payload_json,
                   updated_at = excluded.updated_at",
            )?;
            for broker in brokers {
                let json = serde_json::to_string(broker)?;
                stmt.execute(params![
                    broker.id,
                    broker.name,
                    broker.domain,
                    u8::from(broker.tier),
                    if broker.honors_non_statutory_us { 1 } else { 0 },
                    json,
                    now,
                ])?;
                count += 1;
            }
        }
        tx.commit()?;
        self.log_audit(
            "brokers_sync",
            None,
            &format!("Upserted {count} broker definitions"),
        )?;
        Ok(count)
    }

    pub fn list_brokers(&self, tier_filter: Option<Tier>) -> Result<Vec<Broker>, VaultError> {
        let mut brokers = Vec::new();
        if let Some(tier) = tier_filter {
            let mut stmt = self
                .conn
                .prepare("SELECT payload_json FROM brokers WHERE tier = ?1 ORDER BY name ASC")?;
            let rows = stmt.query_map(params![u8::from(tier)], |row| row.get::<_, String>(0))?;
            for row in rows {
                brokers.push(serde_json::from_str(&row?)?);
            }
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT payload_json FROM brokers ORDER BY tier ASC, name ASC")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                brokers.push(serde_json::from_str(&row?)?);
            }
        }
        Ok(brokers)
    }

    // --- Removal Requests ---

    /// Queue requests for a profile across all brokers in `tier` that don't already have a request.
    /// Returns the number of newly queued requests.
    pub fn queue_requests_for_tier(
        &mut self,
        profile_id: Uuid,
        tier: Tier,
    ) -> Result<usize, VaultError> {
        let brokers = self.list_brokers(Some(tier))?;
        let tx = self.conn.transaction()?;
        let mut inserted = 0usize;
        for broker in brokers {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM removal_requests WHERE profile_id = ?1 AND broker_id = ?2",
                    params![profile_id.to_string(), broker.id],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.is_some() {
                continue;
            }
            let req = RemovalRequest::new_queued(profile_id, broker.id);
            tx.execute(
                "INSERT INTO removal_requests
                 (id, profile_id, broker_id, reference_code, status, attempt_count, last_sent_at, next_action_at, notes, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    req.id.to_string(),
                    req.profile_id.to_string(),
                    req.broker_id,
                    req.reference_code,
                    req.status.to_string(),
                    req.attempt_count,
                    req.last_sent_at.map(|d| d.to_rfc3339()),
                    req.next_action_at.map(|d| d.to_rfc3339()),
                    req.notes,
                    req.created_at.to_rfc3339(),
                    req.updated_at.to_rfc3339(),
                ],
            )?;
            inserted += 1;
        }
        tx.commit()?;
        self.log_audit(
            "requests_queued",
            Some(&profile_id.to_string()),
            &format!("Queued {inserted} tier-{} requests", u8::from(tier)),
        )?;
        Ok(inserted)
    }

    pub fn list_requests(
        &self,
        profile_id: Option<Uuid>,
        status_filter: Option<RequestStatus>,
    ) -> Result<Vec<RemovalRequest>, VaultError> {
        let mut sql = String::from(
            "SELECT id, profile_id, broker_id, reference_code, status, attempt_count,
                    last_sent_at, next_action_at, notes, created_at, updated_at
             FROM removal_requests WHERE 1=1",
        );
        let mut args: Vec<String> = Vec::new();
        if let Some(pid) = profile_id {
            sql.push_str(&format!(" AND profile_id = ?{}", args.len() + 1));
            args.push(pid.to_string());
        }
        if let Some(st) = status_filter {
            sql.push_str(&format!(" AND status = ?{}", args.len() + 1));
            args.push(st.to_string());
        }
        sql.push_str(" ORDER BY updated_at DESC");

        let mut stmt = self.conn.prepare(&sql)?;
        let params_refs: Vec<&dyn rusqlite::ToSql> =
            args.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

        let rows = stmt.query_map(params_refs.as_slice(), Self::row_to_request)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(VaultError::Db)
    }

    fn compute_next_action_for_status(
        conn: &Connection,
        broker_id: &str,
        status: RequestStatus,
        existing: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        match status {
            RequestStatus::Removed | RequestStatus::NoRecord => {
                let recheck_days: u16 = conn
                    .query_row(
                        "SELECT payload_json FROM brokers WHERE id = ?1",
                        params![broker_id],
                        |r| r.get::<_, String>(0),
                    )
                    .ok()
                    .and_then(|j| serde_json::from_str::<Broker>(&j).ok())
                    .map(|b| b.recheck_days)
                    .unwrap_or(180);
                Some(now + chrono::Duration::days(i64::from(recheck_days)))
            }
            RequestStatus::Sent => {
                let sla_days: u16 = conn
                    .query_row(
                        "SELECT payload_json FROM brokers WHERE id = ?1",
                        params![broker_id],
                        |r| r.get::<_, String>(0),
                    )
                    .ok()
                    .and_then(|j| serde_json::from_str::<Broker>(&j).ok())
                    .map(|b| b.expected_sla_days)
                    .unwrap_or(30);
                Some(now + chrono::Duration::days(i64::from(sla_days)))
            }
            RequestStatus::RecheckDue | RequestStatus::Queued => Some(now),
            RequestStatus::NonCompliant
            | RequestStatus::JurisdictionRestricted
            | RequestStatus::Bounced => None,
            _ => existing,
        }
    }

    pub fn transition_request_by_ref(
        &self,
        reference_code: &str,
        next: RequestStatus,
        note: Option<String>,
    ) -> Result<RemovalRequest, VaultError> {
        let mut req = self
            .conn
            .query_row(
                "SELECT id, profile_id, broker_id, reference_code, status, attempt_count,
                        last_sent_at, next_action_at, notes, created_at, updated_at
                 FROM removal_requests WHERE reference_code = ?1",
                params![reference_code],
                Self::row_to_request,
            )
            .optional()?
            .ok_or_else(|| VaultError::RecordNotFound(reference_code.to_string()))?;

        let prev = req.status;
        req.transition(next, note)?;
        if prev != next {
            req.next_action_at = Self::compute_next_action_for_status(
                &self.conn,
                &req.broker_id,
                req.status,
                req.next_action_at,
                req.updated_at,
            );
        }

        self.conn.execute(
            "UPDATE removal_requests
             SET status = ?1, attempt_count = ?2, last_sent_at = ?3,
                 next_action_at = ?4, notes = ?5, updated_at = ?6
             WHERE id = ?7",
            params![
                req.status.to_string(),
                req.attempt_count,
                req.last_sent_at.map(|d| d.to_rfc3339()),
                req.next_action_at.map(|d| d.to_rfc3339()),
                req.notes,
                req.updated_at.to_rfc3339(),
                req.id.to_string(),
            ],
        )?;

        self.log_audit(
            "request_transition",
            Some(&req.reference_code),
            &format!("{} -> {} (broker={})", prev, req.status, req.broker_id),
        )?;
        Ok(req)
    }

    /// Transition a request to `Sent`, set `next_action_at` using `sla_days`, and archive the `.eml`.
    pub fn record_dispatched_email(
        &mut self,
        reference_code: &str,
        sla_days: u16,
        msg: &SentMessage,
    ) -> Result<RemovalRequest, VaultError> {
        let tx = self.conn.transaction()?;
        let mut req = tx
            .query_row(
                "SELECT id, profile_id, broker_id, reference_code, status, attempt_count,
                        last_sent_at, next_action_at, notes, created_at, updated_at
                 FROM removal_requests WHERE reference_code = ?1",
                params![reference_code],
                Self::row_to_request,
            )
            .optional()?
            .ok_or_else(|| VaultError::RecordNotFound(reference_code.to_string()))?;

        let prev = req.status;
        req.transition(
            RequestStatus::Sent,
            Some(format!("Dispatched to {}", msg.recipient_email)),
        )?;
        req.next_action_at = Some(msg.sent_at + chrono::Duration::days(i64::from(sla_days)));

        tx.execute(
            "UPDATE removal_requests
             SET status = ?1, attempt_count = ?2, last_sent_at = ?3,
                 next_action_at = ?4, notes = ?5, updated_at = ?6
             WHERE id = ?7",
            params![
                req.status.to_string(),
                req.attempt_count,
                req.last_sent_at.map(|d| d.to_rfc3339()),
                req.next_action_at.map(|d| d.to_rfc3339()),
                req.notes,
                req.updated_at.to_rfc3339(),
                req.id.to_string(),
            ],
        )?;

        tx.execute(
            "INSERT INTO sent_messages
             (id, request_id, profile_id, broker_id, mailbox_id, message_id, recipient_email,
              subject, template_key, disclosure_stage, raw_eml, sent_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                msg.id.to_string(),
                msg.request_id.to_string(),
                msg.profile_id.to_string(),
                msg.broker_id,
                msg.mailbox_id.to_string(),
                msg.message_id,
                msg.recipient_email,
                msg.subject,
                msg.template_key,
                msg.disclosure_stage,
                msg.raw_eml,
                msg.sent_at.to_rfc3339(),
            ],
        )?;

        tx.execute(
            "INSERT INTO audit_events (event_type, entity_id, detail, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![
                "email_dispatched",
                &req.reference_code,
                format!(
                    "{} -> sent (broker={}, template={}, msg_id={})",
                    prev, req.broker_id, msg.template_key, msg.message_id
                ),
                Utc::now().to_rfc3339(),
            ],
        )?;

        tx.commit()?;
        Ok(req)
    }

    /// Count how many live emails have been dispatched from `mailbox_id` in the last 24 hours.
    pub fn count_sent_last_24h_for_mailbox(
        &self,
        mailbox_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<usize, VaultError> {
        let cutoff = (now - chrono::Duration::hours(24)).to_rfc3339();
        let count: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM sent_messages WHERE mailbox_id = ?1 AND sent_at >= ?2",
            params![mailbox_id.to_string(), cutoff],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    /// List archived sent `.eml` messages, optionally filtered by request reference code.
    pub fn list_sent_messages(
        &self,
        reference_code: Option<&str>,
    ) -> Result<Vec<SentMessage>, VaultError> {
        let parse_dt = |s: &str| {
            DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now())
        };
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<SentMessage> {
            let id_s: String = row.get(0)?;
            let req_s: String = row.get(1)?;
            let prof_s: String = row.get(2)?;
            let mbox_s: String = row.get(4)?;
            let sent_s: String = row.get(11)?;
            Ok(SentMessage {
                id: Uuid::parse_str(&id_s).unwrap_or_else(|_| Uuid::nil()),
                request_id: Uuid::parse_str(&req_s).unwrap_or_else(|_| Uuid::nil()),
                profile_id: Uuid::parse_str(&prof_s).unwrap_or_else(|_| Uuid::nil()),
                broker_id: row.get(3)?,
                mailbox_id: Uuid::parse_str(&mbox_s).unwrap_or_else(|_| Uuid::nil()),
                message_id: row.get(5)?,
                recipient_email: row.get(6)?,
                subject: row.get(7)?,
                template_key: row.get(8)?,
                disclosure_stage: row.get(9)?,
                raw_eml: row.get(10)?,
                sent_at: parse_dt(&sent_s),
            })
        };

        if let Some(ref_code) = reference_code {
            let mut stmt = self.conn.prepare(
                "SELECT m.id, m.request_id, m.profile_id, m.broker_id, m.mailbox_id,
                        m.message_id, m.recipient_email, m.subject, m.template_key,
                        m.disclosure_stage, m.raw_eml, m.sent_at
                 FROM sent_messages m
                 JOIN removal_requests r ON r.id = m.request_id
                 WHERE r.reference_code = ?1
                 ORDER BY m.sent_at DESC",
            )?;
            let rows = stmt.query_map(params![ref_code], map_row)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(VaultError::Db)
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, request_id, profile_id, broker_id, mailbox_id,
                        message_id, recipient_email, subject, template_key,
                        disclosure_stage, raw_eml, sent_at
                 FROM sent_messages
                 ORDER BY sent_at DESC",
            )?;
            let rows = stmt.query_map([], map_row)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(VaultError::Db)
        }
    }

    /// Archive a verification-stage reply email and transition `verification_needed` -> `in_progress`.
    pub fn record_verification_reply_email(
        &mut self,
        reference_code: &str,
        sla_days: u16,
        msg: &SentMessage,
    ) -> Result<RemovalRequest, VaultError> {
        let tx = self.conn.transaction()?;
        let mut req = tx
            .query_row(
                "SELECT id, profile_id, broker_id, reference_code, status, attempt_count,
                        last_sent_at, next_action_at, notes, created_at, updated_at
                 FROM removal_requests WHERE reference_code = ?1",
                params![reference_code],
                Self::row_to_request,
            )
            .optional()?
            .ok_or_else(|| VaultError::RecordNotFound(reference_code.to_string()))?;

        if req.status != RequestStatus::VerificationNeeded {
            return Err(VaultError::InvalidArgument(format!(
                "request `{reference_code}` is in status `{}` (expected `verification_needed`)",
                req.status
            )));
        }

        let prev = req.status;
        req.transition(
            RequestStatus::InProgress,
            Some(format!("Verification reply sent to {}", msg.recipient_email)),
        )?;
        req.next_action_at = Some(msg.sent_at + chrono::Duration::days(i64::from(sla_days)));

        tx.execute(
            "UPDATE removal_requests
             SET status = ?1, next_action_at = ?2, notes = ?3, updated_at = ?4
             WHERE id = ?5",
            params![
                req.status.to_string(),
                req.next_action_at.map(|d| d.to_rfc3339()),
                req.notes,
                req.updated_at.to_rfc3339(),
                req.id.to_string(),
            ],
        )?;

        tx.execute(
            "INSERT INTO sent_messages
             (id, request_id, profile_id, broker_id, mailbox_id, message_id, recipient_email,
              subject, template_key, disclosure_stage, raw_eml, sent_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                msg.id.to_string(),
                msg.request_id.to_string(),
                msg.profile_id.to_string(),
                msg.broker_id,
                msg.mailbox_id.to_string(),
                msg.message_id,
                msg.recipient_email,
                msg.subject,
                msg.template_key,
                msg.disclosure_stage,
                msg.raw_eml,
                msg.sent_at.to_rfc3339(),
            ],
        )?;

        tx.execute(
            "INSERT INTO audit_events (event_type, entity_id, detail, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![
                "verification_reply_dispatched",
                &req.reference_code,
                format!(
                    "{prev} -> in_progress (broker={}, template={}, msg_id={})",
                    req.broker_id, msg.template_key, msg.message_id
                ),
                Utc::now().to_rfc3339(),
            ],
        )?;

        tx.commit()?;
        Ok(req)
    }

    /// Fetch a single archived sent `.eml` receipt by UUID.
    pub fn get_sent_message(&self, id: Uuid) -> Result<Option<SentMessage>, VaultError> {
        let parse_dt = |s: &str| {
            DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now())
        };
        self.conn
            .query_row(
                "SELECT id, request_id, profile_id, broker_id, mailbox_id,
                        message_id, recipient_email, subject, template_key,
                        disclosure_stage, raw_eml, sent_at
                 FROM sent_messages WHERE id = ?1",
                params![id.to_string()],
                |row| {
                    let id_s: String = row.get(0)?;
                    let req_s: String = row.get(1)?;
                    let prof_s: String = row.get(2)?;
                    let mbox_s: String = row.get(4)?;
                    let sent_s: String = row.get(11)?;
                    Ok(SentMessage {
                        id: Uuid::parse_str(&id_s).unwrap_or_else(|_| Uuid::nil()),
                        request_id: Uuid::parse_str(&req_s).unwrap_or_else(|_| Uuid::nil()),
                        profile_id: Uuid::parse_str(&prof_s).unwrap_or_else(|_| Uuid::nil()),
                        broker_id: row.get(3)?,
                        mailbox_id: Uuid::parse_str(&mbox_s).unwrap_or_else(|_| Uuid::nil()),
                        message_id: row.get(5)?,
                        recipient_email: row.get(6)?,
                        subject: row.get(7)?,
                        template_key: row.get(8)?,
                        disclosure_stage: row.get(9)?,
                        raw_eml: row.get(10)?,
                        sent_at: parse_dt(&sent_s),
                    })
                },
            )
            .optional()
            .map_err(VaultError::Db)
    }

    // --- IMAP Cursors & Received Replies ---

    pub fn get_imap_cursor(
        &self,
        mailbox_id: Uuid,
        folder: &str,
    ) -> Result<Option<ImapCursor>, VaultError> {
        let row = self
            .conn
            .query_row(
                "SELECT uidvalidity, last_uid, updated_at FROM imap_cursors
                 WHERE mailbox_id = ?1 AND folder = ?2",
                params![mailbox_id.to_string(), folder],
                |r| {
                    let ts: String = r.get(2)?;
                    let updated_at = DateTime::parse_from_rfc3339(&ts)
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now());
                    Ok(ImapCursor {
                        mailbox_id,
                        folder: folder.to_string(),
                        uidvalidity: r.get(0)?,
                        last_uid: r.get(1)?,
                        updated_at,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn upsert_imap_cursor(&self, cursor: &ImapCursor) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO imap_cursors (mailbox_id, folder, uidvalidity, last_uid, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(mailbox_id, folder) DO UPDATE SET
               uidvalidity = excluded.uidvalidity,
               last_uid = excluded.last_uid,
               updated_at = excluded.updated_at",
            params![
                cursor.mailbox_id.to_string(),
                cursor.folder,
                cursor.uidvalidity,
                cursor.last_uid,
                cursor.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn has_received_reply_uid(
        &self,
        mailbox_id: Uuid,
        uidvalidity: u32,
        imap_uid: u32,
    ) -> Result<bool, VaultError> {
        let exists: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM received_replies WHERE mailbox_id = ?1 AND uidvalidity = ?2 AND imap_uid = ?3",
                params![mailbox_id.to_string(), uidvalidity, imap_uid],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn find_request_by_reference(
        &self,
        reference_code: &str,
    ) -> Result<Option<RemovalRequest>, VaultError> {
        self.conn
            .query_row(
                "SELECT id, profile_id, broker_id, reference_code, status, attempt_count,
                        last_sent_at, next_action_at, notes, created_at, updated_at
                 FROM removal_requests WHERE reference_code = ?1",
                params![reference_code],
                Self::row_to_request,
            )
            .optional()
            .map_err(VaultError::Db)
    }

    /// Match an inbound `In-Reply-To` or `References` Message-ID against archived `sent_messages`.
    pub fn find_request_by_sent_message_id(
        &self,
        message_id: &str,
    ) -> Result<Option<RemovalRequest>, VaultError> {
        let normalized = message_id.trim();
        let bracketed = if normalized.starts_with('<') {
            normalized.to_string()
        } else {
            format!("<{normalized}>")
        };
        self.conn
            .query_row(
                "SELECT r.id, r.profile_id, r.broker_id, r.reference_code, r.status, r.attempt_count,
                        r.last_sent_at, r.next_action_at, r.notes, r.created_at, r.updated_at
                 FROM sent_messages m
                 JOIN removal_requests r ON r.id = m.request_id
                 WHERE m.message_id = ?1 OR m.message_id = ?2
                 ORDER BY m.sent_at DESC LIMIT 1",
                params![normalized, bracketed],
                Self::row_to_request,
            )
            .optional()
            .map_err(VaultError::Db)
    }

    /// Match a Gmail plus-addressed broker tag (e.g., `acxiom` from `user+enk-acxiom@gmail.com`)
    /// or a broker domain against the most recently updated request for that broker.
    pub fn find_request_by_broker_id_or_domain(
        &self,
        broker_id: Option<&str>,
        sender_domain: Option<&str>,
    ) -> Result<Option<RemovalRequest>, VaultError> {
        if let Some(bid) = broker_id {
            let found = self
                .conn
                .query_row(
                    "SELECT id, profile_id, broker_id, reference_code, status, attempt_count,
                            last_sent_at, next_action_at, notes, created_at, updated_at
                     FROM removal_requests
                     WHERE broker_id = ?1
                     ORDER BY updated_at DESC LIMIT 1",
                    params![bid],
                    Self::row_to_request,
                )
                .optional()?;
            if found.is_some() {
                return Ok(found);
            }
        }
        if let Some(domain) = sender_domain {
            let dom_lower = domain.trim().to_ascii_lowercase();
            let found = self
                .conn
                .query_row(
                    "SELECT r.id, r.profile_id, r.broker_id, r.reference_code, r.status, r.attempt_count,
                            r.last_sent_at, r.next_action_at, r.notes, r.created_at, r.updated_at
                     FROM removal_requests r
                     JOIN brokers b ON b.id = r.broker_id
                     WHERE lower(b.domain) = ?1
                     ORDER BY r.updated_at DESC LIMIT 1",
                    params![dom_lower],
                    Self::row_to_request,
                )
                .optional()?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// Store an encrypted inbound reply and optionally transition the matched request status.
    /// Returns `Ok(true)` if a request state transition was applied.
    pub fn record_received_reply(
        &mut self,
        reply: &ReceivedReply,
        auto_apply_status: Option<RequestStatus>,
    ) -> Result<bool, VaultError> {
        let links_json = serde_json::to_string(&reply.extracted_links)?;
        let tx = self.conn.transaction()?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO received_replies
             (id, mailbox_id, uidvalidity, imap_uid, message_id, in_reply_to, from_address, to_address,
              subject, body_text, raw_eml, matched_request_id, matched_reference_code,
              matched_broker_id, classification, confidence, classifier_name,
              extracted_links_json, summary, received_at, processed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            params![
                reply.id.to_string(),
                reply.mailbox_id.to_string(),
                reply.uidvalidity,
                reply.imap_uid,
                reply.message_id,
                reply.in_reply_to,
                reply.from_address,
                reply.to_address,
                reply.subject,
                reply.body_text,
                reply.raw_eml,
                reply.matched_request_id.map(|u| u.to_string()),
                reply.matched_reference_code,
                reply.matched_broker_id,
                reply.classification,
                reply.confidence,
                reply.classifier_name,
                links_json,
                reply.summary,
                reply.received_at.to_rfc3339(),
                reply.processed_at.to_rfc3339(),
            ],
        )?;

        let mut transitioned = false;
        // Guard against duplicate (mailbox_id, imap_uid) replays re-applying state transitions
        // or audit events (`ImapUidAppliedAtMostOnce` in `specs/RequestLifecycle.tla`).
        if inserted > 0 {
            if let (Some(req_id), Some(next_status)) = (reply.matched_request_id, auto_apply_status)
            {
                if let Some(mut req) = tx
                    .query_row(
                        "SELECT id, profile_id, broker_id, reference_code, status, attempt_count,
                                last_sent_at, next_action_at, notes, created_at, updated_at
                         FROM removal_requests WHERE id = ?1",
                        params![req_id.to_string()],
                        Self::row_to_request,
                    )
                    .optional()?
                {
                    let prev = req.status;
                    if prev != next_status
                        && req
                            .transition(next_status, Some(reply.summary.clone()))
                            .is_ok()
                    {
                        req.next_action_at = Self::compute_next_action_for_status(
                            &tx,
                            &req.broker_id,
                            req.status,
                            req.next_action_at,
                            req.updated_at,
                        );
                        tx.execute(
                            "UPDATE removal_requests
                             SET status = ?1, next_action_at = ?2, notes = ?3, updated_at = ?4
                             WHERE id = ?5",
                            params![
                                req.status.to_string(),
                                req.next_action_at.map(|d| d.to_rfc3339()),
                                req.notes,
                                req.updated_at.to_rfc3339(),
                                req.id.to_string(),
                            ],
                        )?;
                        tx.execute(
                            "INSERT INTO audit_events (event_type, entity_id, detail, created_at)
                             VALUES (?1, ?2, ?3, ?4)",
                            params![
                                "reply_auto_transition",
                                &req.reference_code,
                                format!(
                                    "{} -> {} via {} (conf={:.2})",
                                    prev, req.status, reply.classifier_name, reply.confidence
                                ),
                                Utc::now().to_rfc3339(),
                            ],
                        )?;
                        transitioned = true;
                    }
                }
            }
        }

        tx.commit()?;
        Ok(transitioned)
    }

    /// Atomically enforce SLA deadlines, non-compliance escalation, and 90/180-day re-check cycles.
    pub fn run_lifecycle_maintenance(
        &mut self,
        now: DateTime<Utc>,
        policy: &MaintenancePolicy,
    ) -> Result<MaintenanceReport, VaultError> {
        let tx = self.conn.transaction()?;

        let mut brokers: HashMap<String, Broker> = HashMap::new();
        {
            let mut stmt = tx.prepare("SELECT payload_json FROM brokers")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for row in rows {
                let b: Broker = serde_json::from_str(&row?)?;
                brokers.insert(b.id.clone(), b);
            }
        }

        let requests: Vec<RemovalRequest> = {
            let mut stmt = tx.prepare(
                "SELECT id, profile_id, broker_id, reference_code, status, attempt_count,
                        last_sent_at, next_action_at, notes, created_at, updated_at
                 FROM removal_requests ORDER BY created_at ASC",
            )?;
            let rows = stmt.query_map([], Self::row_to_request)?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut report = MaintenanceReport::default();

        let persist = |tx: &rusqlite::Transaction<'_>,
                       req: &RemovalRequest,
                       event_type: &str,
                       detail: &str|
         -> Result<(), VaultError> {
            tx.execute(
                "UPDATE removal_requests
                 SET status = ?1, next_action_at = ?2, notes = ?3, updated_at = ?4
                 WHERE id = ?5",
                params![
                    req.status.to_string(),
                    req.next_action_at.map(|d| d.to_rfc3339()),
                    req.notes,
                    req.updated_at.to_rfc3339(),
                    req.id.to_string(),
                ],
            )?;
            tx.execute(
                "INSERT INTO audit_events (event_type, entity_id, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![event_type, &req.reference_code, detail, now.to_rfc3339()],
            )?;
            Ok(())
        };

        for mut req in requests {
            let broker = brokers.get(&req.broker_id);
            let sla_days = broker.map(|b| b.expected_sla_days).unwrap_or(30);
            let recheck_days = broker.map(|b| b.recheck_days).unwrap_or(180);

            match req.status {
                RequestStatus::Sent
                | RequestStatus::VerificationNeeded
                | RequestStatus::InProgress => {
                    let deadline = req.next_action_at.unwrap_or_else(|| {
                        req.last_sent_at.unwrap_or(req.updated_at)
                            + chrono::Duration::days(i64::from(sla_days))
                    });
                    if now >= deadline {
                        let prev = req.status;
                        req.transition(
                            RequestStatus::Overdue,
                            Some("SLA elapsed without confirmation".into()),
                        )?;
                        req.next_action_at = Some(now);
                        req.updated_at = now;
                        persist(
                            &tx,
                            &req,
                            "lifecycle_overdue",
                            &format!("{prev} -> overdue (broker={})", req.broker_id),
                        )?;
                        report.marked_overdue.push(req.reference_code.clone());

                        if req.attempt_count >= policy.max_attempts {
                            req.transition(
                                RequestStatus::NonCompliant,
                                Some("Exceeded maximum follow-up attempts without compliance".into()),
                            )?;
                            req.next_action_at = None;
                            req.updated_at = now;
                            persist(
                                &tx,
                                &req,
                                "lifecycle_non_compliant",
                                &format!(
                                    "overdue -> non_compliant (broker={}, attempts={})",
                                    req.broker_id, req.attempt_count
                                ),
                            )?;
                            report.marked_non_compliant.push(req.reference_code.clone());
                        }
                    }
                }
                RequestStatus::Overdue => {
                    if req.attempt_count >= policy.max_attempts {
                        req.transition(
                            RequestStatus::NonCompliant,
                            Some("Exceeded maximum follow-up attempts without compliance".into()),
                        )?;
                        req.next_action_at = None;
                        req.updated_at = now;
                        persist(
                            &tx,
                            &req,
                            "lifecycle_non_compliant",
                            &format!(
                                "overdue -> non_compliant (broker={}, attempts={})",
                                req.broker_id, req.attempt_count
                            ),
                        )?;
                        report.marked_non_compliant.push(req.reference_code.clone());
                    }
                }
                RequestStatus::Removed | RequestStatus::NoRecord => {
                    let recheck_at = match req.next_action_at {
                        Some(ts) if ts > req.updated_at => ts,
                        _ => req.updated_at + chrono::Duration::days(i64::from(recheck_days)),
                    };
                    if now >= recheck_at {
                        let prev = req.status;
                        req.transition(
                            RequestStatus::RecheckDue,
                            Some("Periodic re-check window reached".into()),
                        )?;
                        req.next_action_at = Some(now);
                        req.updated_at = now;
                        persist(
                            &tx,
                            &req,
                            "lifecycle_recheck_due",
                            &format!("{prev} -> recheck_due (broker={})", req.broker_id),
                        )?;
                        report.marked_recheck_due.push(req.reference_code.clone());

                        if policy.auto_requeue_rechecks {
                            req.transition(
                                RequestStatus::Queued,
                                Some("Auto-requeued for periodic re-check".into()),
                            )?;
                            req.next_action_at = Some(now);
                            req.updated_at = now;
                            persist(
                                &tx,
                                &req,
                                "lifecycle_requeued",
                                &format!("recheck_due -> queued (broker={})", req.broker_id),
                            )?;
                            report.requeued_from_recheck.push(req.reference_code.clone());
                        }
                    }
                }
                RequestStatus::RecheckDue if policy.auto_requeue_rechecks => {
                    req.transition(
                        RequestStatus::Queued,
                        Some("Auto-requeued for periodic re-check".into()),
                    )?;
                    req.next_action_at = Some(now);
                    req.updated_at = now;
                    persist(
                        &tx,
                        &req,
                        "lifecycle_requeued",
                        &format!("recheck_due -> queued (broker={})", req.broker_id),
                    )?;
                    report.requeued_from_recheck.push(req.reference_code.clone());
                }
                _ => {}
            }

            if req.status == RequestStatus::Overdue && req.attempt_count < policy.max_attempts {
                report.due_followups += 1;
            } else if req.status == RequestStatus::Queued {
                report.due_queued += 1;
            }
        }

        tx.commit()?;
        Ok(report)
    }

    pub fn list_received_replies(
        &self,
        classification_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceivedReply>, VaultError> {
        let parse_dt = |s: &str| {
            DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now())
        };
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<ReceivedReply> {
            let id_s: String = row.get(0)?;
            let mb_s: String = row.get(1)?;
            let matched_id: Option<String> = row.get(11)?;
            let links_json: String = row.get(17)?;
            let rec_s: String = row.get(19)?;
            let proc_s: String = row.get(20)?;
            let extracted_links: Vec<String> =
                serde_json::from_str(&links_json).unwrap_or_default();
            Ok(ReceivedReply {
                id: Uuid::parse_str(&id_s).unwrap_or_else(|_| Uuid::nil()),
                mailbox_id: Uuid::parse_str(&mb_s).unwrap_or_else(|_| Uuid::nil()),
                uidvalidity: row.get(2)?,
                imap_uid: row.get(3)?,
                message_id: row.get(4)?,
                in_reply_to: row.get(5)?,
                from_address: row.get(6)?,
                to_address: row.get(7)?,
                subject: row.get(8)?,
                body_text: row.get(9)?,
                raw_eml: row.get(10)?,
                matched_request_id: matched_id.and_then(|s| Uuid::parse_str(&s).ok()),
                matched_reference_code: row.get(12)?,
                matched_broker_id: row.get(13)?,
                classification: row.get(14)?,
                confidence: row.get(15)?,
                classifier_name: row.get(16)?,
                extracted_links,
                summary: row.get(18)?,
                received_at: parse_dt(&rec_s),
                processed_at: parse_dt(&proc_s),
            })
        };

        if let Some(clf) = classification_filter {
            let mut stmt = self.conn.prepare(
                "SELECT id, mailbox_id, uidvalidity, imap_uid, message_id, in_reply_to, from_address,
                        to_address, subject, body_text, raw_eml, matched_request_id,
                        matched_reference_code, matched_broker_id, classification, confidence,
                        classifier_name, extracted_links_json, summary, received_at, processed_at
                 FROM received_replies
                 WHERE classification = ?1
                 ORDER BY received_at DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![clf, limit as i64], map_row)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(VaultError::Db)
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, mailbox_id, uidvalidity, imap_uid, message_id, in_reply_to, from_address,
                        to_address, subject, body_text, raw_eml, matched_request_id,
                        matched_reference_code, matched_broker_id, classification, confidence,
                        classifier_name, extracted_links_json, summary, received_at, processed_at
                 FROM received_replies
                 ORDER BY received_at DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], map_row)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(VaultError::Db)
        }
    }

    // --- Web-Form Queue & Federal Opt-Out Checklist ---

    /// Mark a web-form request as submitted (`Sent`), set SLA follow-up date, and record audit event.
    pub fn mark_web_form_submitted(
        &self,
        reference_code: &str,
        sla_days: u16,
        note: Option<String>,
    ) -> Result<RemovalRequest, VaultError> {
        let mut req = self
            .find_request_by_reference(reference_code)?
            .ok_or_else(|| VaultError::RecordNotFound(reference_code.to_string()))?;

        let prev = req.status;
        let final_note = note
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "Submitted via guided web-form queue".to_string());
        req.transition(RequestStatus::Sent, Some(final_note))?;
        let now = Utc::now();
        req.next_action_at = Some(now + chrono::Duration::days(i64::from(sla_days)));

        self.conn.execute(
            "UPDATE removal_requests
             SET status = ?1, attempt_count = ?2, last_sent_at = ?3,
                 next_action_at = ?4, notes = ?5, updated_at = ?6
             WHERE id = ?7",
            params![
                req.status.to_string(),
                req.attempt_count,
                req.last_sent_at.map(|d| d.to_rfc3339()),
                req.next_action_at.map(|d| d.to_rfc3339()),
                req.notes,
                req.updated_at.to_rfc3339(),
                req.id.to_string(),
            ],
        )?;

        self.log_audit(
            "web_form_submitted",
            Some(&req.reference_code),
            &format!("{} -> sent (broker={}, sla={}d)", prev, req.broker_id, sla_days),
        )?;
        Ok(req)
    }

    pub fn set_checklist_item(
        &self,
        profile_id: Uuid,
        item_id: &str,
        completed: bool,
        notes: Option<&str>,
    ) -> Result<(), VaultError> {
        if completed {
            self.conn.execute(
                "INSERT INTO checklist_completions (profile_id, item_id, completed_at, notes)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(profile_id, item_id) DO UPDATE SET
                   completed_at = excluded.completed_at,
                   notes = excluded.notes",
                params![
                    profile_id.to_string(),
                    item_id,
                    Utc::now().to_rfc3339(),
                    notes,
                ],
            )?;
        } else {
            self.conn.execute(
                "DELETE FROM checklist_completions WHERE profile_id = ?1 AND item_id = ?2",
                params![profile_id.to_string(), item_id],
            )?;
        }
        self.log_audit(
            "checklist_updated",
            Some(&profile_id.to_string()),
            &format!("item=`{item_id}` completed={completed}"),
        )?;
        Ok(())
    }

    pub fn list_checklist_completions(
        &self,
        profile_id: Uuid,
    ) -> Result<BTreeMap<String, DateTime<Utc>>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_id, completed_at FROM checklist_completions WHERE profile_id = ?1",
        )?;
        let rows = stmt.query_map(params![profile_id.to_string()], |r| {
            let item_id: String = r.get(0)?;
            let ts: String = r.get(1)?;
            let dt = DateTime::parse_from_rfc3339(&ts)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok((item_id, dt))
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (id, dt) = row?;
            out.insert(id, dt);
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<VaultStats, VaultError> {
        let profile_count: usize = self
            .conn
            .query_row("SELECT COUNT(*) FROM profiles", [], |r| r.get(0))?;
        let mailbox_count: usize = self
            .conn
            .query_row("SELECT COUNT(*) FROM mailboxes", [], |r| r.get(0))?;
        let broker_count: usize = self
            .conn
            .query_row("SELECT COUNT(*) FROM brokers", [], |r| r.get(0))?;
        let sent_message_count: usize = self
            .conn
            .query_row("SELECT COUNT(*) FROM sent_messages", [], |r| r.get(0))?;
        let received_reply_count: usize = self
            .conn
            .query_row("SELECT COUNT(*) FROM received_replies", [], |r| r.get(0))?;

        let mut stmt = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM removal_requests GROUP BY status")?;
        let mut by_status = BTreeMap::new();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, usize>(1)?)))?;
        for row in rows {
            let (st, cnt) = row?;
            by_status.insert(st, cnt);
        }

        Ok(VaultStats {
            profile_count,
            mailbox_count,
            broker_count,
            sent_message_count,
            received_reply_count,
            request_counts_by_status: by_status,
        })
    }

    fn row_to_request(row: &rusqlite::Row<'_>) -> rusqlite::Result<RemovalRequest> {
        let id_str: String = row.get(0)?;
        let pid_str: String = row.get(1)?;
        let status_str: String = row.get(4)?;
        let last_sent: Option<String> = row.get(6)?;
        let next_action: Option<String> = row.get(7)?;
        let created_str: String = row.get(9)?;
        let updated_str: String = row.get(10)?;

        let parse_dt = |s: &str| {
            DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now())
        };

        Ok(RemovalRequest {
            id: Uuid::parse_str(&id_str).unwrap_or_else(|_| Uuid::nil()),
            profile_id: Uuid::parse_str(&pid_str).unwrap_or_else(|_| Uuid::nil()),
            broker_id: row.get(2)?,
            reference_code: row.get(3)?,
            status: RequestStatus::parse_str(&status_str).unwrap_or(RequestStatus::Queued),
            attempt_count: row.get(5)?,
            last_sent_at: last_sent.as_deref().map(parse_dt),
            next_action_at: next_action.as_deref().map(parse_dt),
            notes: row.get(8)?,
            created_at: parse_dt(&created_str),
            updated_at: parse_dt(&updated_str),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enkryptos_core::{
        Address, BrokerCategory, BrokerChannel, Jurisdiction, PiiField, RequiredFields,
    };
    use tempfile::tempdir;

    #[test]
    fn sqlcipher_encrypts_vault_and_rejects_wrong_passphrase() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");

        let vault = Vault::init(&db_path, "strong-family-passphrase").unwrap();
        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Alice Newyorker".into(),
            aliases: vec![],
            emails: vec!["alice.privacy@gmail.com".into()],
            phones: vec!["212-555-0100".into()],
            addresses: vec![Address {
                street: Some("123 Broadway".into()),
                city: "New York".into(),
                state: "NY".into(),
                postal_code: "10001".into(),
                country: "US".into(),
                is_current: true,
            }],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();
        drop(vault);

        // Verify raw database bytes on disk do NOT contain plaintext PII or SQLite header!
        let raw = fs::read(&db_path).unwrap();
        assert!(
            !raw.starts_with(b"SQLite format 3"),
            "vault must be encrypted by SQLCipher"
        );
        let raw_lossy = String::from_utf8_lossy(&raw);
        assert!(!raw_lossy.contains("Alice Newyorker"));
        assert!(!raw_lossy.contains("alice.privacy@gmail.com"));

        // Wrong passphrase must fail cleanly.
        assert!(matches!(
            Vault::open(&db_path, "wrong-passphrase"),
            Err(VaultError::InvalidPassphrase)
        ));

        // Correct passphrase unlocks and restores profile.
        let reopened = Vault::open(&db_path, "strong-family-passphrase").unwrap();
        let profiles = reopened.list_profiles().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].full_name, "Alice Newyorker");
    }

    #[test]
    fn queue_and_transition_requests_end_to_end() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut vault = Vault::init(&db_path, "test-pass").unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Bob NY".into(),
            aliases: vec![],
            emails: vec!["bob@gmail.com".into()],
            phones: vec![],
            addresses: vec![],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: true,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();

        let mailbox =
            MailboxConfig::gmail_app_password("Family Gmail", "family@gmail.com", "abcd-efgh", 20);
        vault.upsert_mailbox(&mailbox).unwrap();

        let broker = Broker {
            id: "acxiom".into(),
            name: "Acxiom LLC".into(),
            domain: "acxiom.com".into(),
            tier: Tier::Tier2RegisteredMinimal,
            category: BrokerCategory::MarketingAggregator,
            channels: vec![BrokerChannel::Email {
                address: "privacy@acxiom.com".into(),
            }],
            required_fields: RequiredFields {
                initial: vec![PiiField::FullName, PiiField::Email, PiiField::State],
                verification: vec![],
            },
            verification_methods: vec![],
            honors_non_statutory_us: true,
            expected_sla_days: 45,
            recheck_days: 180,
            sources: vec!["starter".into()],
            notes: None,
        };
        vault.upsert_brokers(&[broker]).unwrap();

        let queued = vault
            .queue_requests_for_tier(profile.id, Tier::Tier2RegisteredMinimal)
            .unwrap();
        assert_eq!(queued, 1);

        // Idempotent re-queueing does not duplicate.
        let queued_again = vault
            .queue_requests_for_tier(profile.id, Tier::Tier2RegisteredMinimal)
            .unwrap();
        assert_eq!(queued_again, 0);

        let reqs = vault.list_requests(Some(profile.id), None).unwrap();
        let ref_code = reqs[0].reference_code.clone();

        let updated = vault
            .transition_request_by_ref(&ref_code, RequestStatus::Sent, Some("sent via gmail".into()))
            .unwrap();
        assert_eq!(updated.status, RequestStatus::Sent);
        assert_eq!(updated.attempt_count, 1);

        let stats = vault.stats().unwrap();
        assert_eq!(stats.profile_count, 1);
        assert_eq!(stats.mailbox_count, 1);
        assert_eq!(stats.broker_count, 1);
        assert_eq!(stats.request_counts_by_status.get("sent"), Some(&1));
    }

    #[test]
    fn web_form_submitted_and_checklist_toggles_work() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut vault = Vault::init(&db_path, "test-pass").unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Casey NY".into(),
            aliases: vec![],
            emails: vec!["casey@gmail.com".into()],
            phones: vec![],
            addresses: vec![],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();

        let broker = Broker {
            id: "spokeo".into(),
            name: "Spokeo".into(),
            domain: "spokeo.com".into(),
            tier: Tier::Tier1PeopleSearch,
            category: BrokerCategory::PeopleSearch,
            channels: vec![BrokerChannel::WebForm {
                url: "https://www.spokeo.com/optout".into(),
                notes: None,
            }],
            required_fields: RequiredFields {
                initial: vec![PiiField::FullName, PiiField::Email],
                verification: vec![],
            },
            verification_methods: vec![],
            honors_non_statutory_us: true,
            expected_sla_days: 7,
            recheck_days: 90,
            sources: vec!["starter".into()],
            notes: None,
        };
        vault.upsert_brokers(&[broker]).unwrap();
        vault
            .queue_requests_for_tier(profile.id, Tier::Tier1PeopleSearch)
            .unwrap();

        let reqs = vault.list_requests(Some(profile.id), None).unwrap();
        let ref_code = reqs[0].reference_code.clone();

        let before = Utc::now();
        let updated = vault
            .mark_web_form_submitted(&ref_code, 7, None)
            .unwrap();
        assert_eq!(updated.status, RequestStatus::Sent);
        assert_eq!(updated.attempt_count, 1);
        assert!(updated.last_sent_at.is_some());
        let next = updated.next_action_at.expect("next_action_at must be set");
        assert!(next >= before + chrono::Duration::days(6));

        vault
            .set_checklist_item(profile.id, "optoutprescreen", true, Some("5-year online"))
            .unwrap();
        let done = vault.list_checklist_completions(profile.id).unwrap();
        assert!(done.contains_key("optoutprescreen"));

        vault
            .set_checklist_item(profile.id, "optoutprescreen", false, None)
            .unwrap();
        let done_after = vault.list_checklist_completions(profile.id).unwrap();
        assert!(done_after.is_empty());
    }

    #[test]
    fn duplicate_imap_uid_does_not_reapply_transition() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut vault = Vault::init(&db_path, "test-pass").unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Dana NY".into(),
            aliases: vec![],
            emails: vec!["dana@gmail.com".into()],
            phones: vec![],
            addresses: vec![],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();

        let mailbox =
            MailboxConfig::gmail_app_password("Dana Gmail", "dana@gmail.com", "abcd-efgh", 20);
        vault.upsert_mailbox(&mailbox).unwrap();

        let broker = Broker {
            id: "acxiom".into(),
            name: "Acxiom LLC".into(),
            domain: "acxiom.com".into(),
            tier: Tier::Tier2RegisteredMinimal,
            category: BrokerCategory::MarketingAggregator,
            channels: vec![BrokerChannel::Email {
                address: "privacy@acxiom.com".into(),
            }],
            required_fields: RequiredFields {
                initial: vec![PiiField::FullName, PiiField::Email],
                verification: vec![],
            },
            verification_methods: vec![],
            honors_non_statutory_us: true,
            expected_sla_days: 45,
            recheck_days: 180,
            sources: vec!["starter".into()],
            notes: None,
        };
        vault.upsert_brokers(&[broker]).unwrap();
        vault
            .queue_requests_for_tier(profile.id, Tier::Tier2RegisteredMinimal)
            .unwrap();

        let req = vault.list_requests(Some(profile.id), None).unwrap().remove(0);
        let req = vault
            .transition_request_by_ref(&req.reference_code, RequestStatus::Sent, None)
            .unwrap();

        let now = Utc::now();
        let reply = ReceivedReply {
            id: Uuid::new_v4(),
            mailbox_id: mailbox.id,
            uidvalidity: 1,
            imap_uid: 42,
            message_id: Some("<reply-42@acxiom.com>".into()),
            in_reply_to: None,
            from_address: "privacy@acxiom.com".into(),
            to_address: Some("dana+enk-acxiom@gmail.com".into()),
            subject: "Re: Deletion Request".into(),
            body_text: "Your data has been deleted.".into(),
            raw_eml: "Subject: Re: Deletion Request\r\n\r\nDeleted.".into(),
            matched_request_id: Some(req.id),
            matched_reference_code: Some(req.reference_code.clone()),
            matched_broker_id: Some("acxiom".into()),
            classification: "removed".into(),
            confidence: 0.95,
            classifier_name: "rule_based".into(),
            extracted_links: vec![],
            summary: "Confirmed removal".into(),
            received_at: now,
            processed_at: now,
        };

        let first = vault
            .record_received_reply(&reply, Some(RequestStatus::Removed))
            .unwrap();
        assert!(first);
        let audit_after_first = vault
            .recent_audit_events(50)
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type == "reply_auto_transition")
            .count();
        assert_eq!(audit_after_first, 1);

        // Move request to recheck_due -> queued -> sent so a replayed transition would otherwise be valid.
        vault
            .transition_request_by_ref(&req.reference_code, RequestStatus::RecheckDue, None)
            .unwrap();
        vault
            .transition_request_by_ref(&req.reference_code, RequestStatus::Queued, None)
            .unwrap();
        vault
            .transition_request_by_ref(&req.reference_code, RequestStatus::Sent, None)
            .unwrap();

        let mut replay = reply.clone();
        replay.id = Uuid::new_v4();
        let second = vault
            .record_received_reply(&replay, Some(RequestStatus::Removed))
            .unwrap();
        assert!(!second, "duplicate (mailbox_id, imap_uid) must not re-apply transition");

        let req_after = vault
            .find_request_by_reference(&req.reference_code)
            .unwrap()
            .unwrap();
        assert_eq!(req_after.status, RequestStatus::Sent);

        let audit_after_second = vault
            .recent_audit_events(50)
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type == "reply_auto_transition")
            .count();
        assert_eq!(audit_after_second, 1);
    }

    #[test]
    fn lifecycle_maintenance_enforces_overdue_non_compliant_and_rechecks() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut vault = Vault::init(&db_path, "test-pass").unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Eve NY".into(),
            aliases: vec![],
            emails: vec!["eve@gmail.com".into()],
            phones: vec![],
            addresses: vec![],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();

        let broker_a = Broker {
            id: "alpha".into(),
            name: "Alpha Broker".into(),
            domain: "alpha.example".into(),
            tier: Tier::Tier2RegisteredMinimal,
            category: BrokerCategory::MarketingAggregator,
            channels: vec![BrokerChannel::Email {
                address: "privacy@alpha.example".into(),
            }],
            required_fields: RequiredFields {
                initial: vec![PiiField::FullName, PiiField::Email],
                verification: vec![],
            },
            verification_methods: vec![],
            honors_non_statutory_us: true,
            expected_sla_days: 15,
            recheck_days: 90,
            sources: vec!["test".into()],
            notes: None,
        };
        let mut broker_b = broker_a.clone();
        broker_b.id = "beta".into();
        broker_b.name = "Beta Broker".into();
        broker_b.domain = "beta.example".into();
        vault.upsert_brokers(&[broker_a, broker_b]).unwrap();
        vault
            .queue_requests_for_tier(profile.id, Tier::Tier2RegisteredMinimal)
            .unwrap();

        let reqs = vault.list_requests(Some(profile.id), None).unwrap();
        let ref_a = reqs
            .iter()
            .find(|r| r.broker_id == "alpha")
            .unwrap()
            .reference_code
            .clone();
        let ref_b = reqs
            .iter()
            .find(|r| r.broker_id == "beta")
            .unwrap()
            .reference_code
            .clone();

        // Alpha: sent with 1 attempt; becomes overdue after SLA, then non_compliant after max attempts.
        vault
            .transition_request_by_ref(&ref_a, RequestStatus::Sent, None)
            .unwrap();
        // Beta: sent then confirmed removed; next_action_at set to +90 days.
        vault
            .transition_request_by_ref(&ref_b, RequestStatus::Sent, None)
            .unwrap();
        let removed_b = vault
            .transition_request_by_ref(&ref_b, RequestStatus::Removed, None)
            .unwrap();
        assert!(removed_b.next_action_at.is_some());

        let policy_no_requeue = MaintenancePolicy {
            max_attempts: 2,
            follow_up_interval_days: Some(15),
            auto_requeue_rechecks: false,
        };

        // At +20 days: Alpha is overdue (attempt 1 < 2); Beta is still within 90-day recheck window.
        let t20 = Utc::now() + chrono::Duration::days(20);
        let r1 = vault
            .run_lifecycle_maintenance(t20, &policy_no_requeue)
            .unwrap();
        assert_eq!(r1.marked_overdue, vec![ref_a.clone()]);
        assert!(r1.marked_non_compliant.is_empty());
        assert!(r1.marked_recheck_due.is_empty());
        assert_eq!(r1.due_followups, 1);

        // Send a second attempt on Alpha (attempt_count = 2), then advance past SLA again -> NonCompliant.
        vault
            .transition_request_by_ref(&ref_a, RequestStatus::Sent, Some("follow-up".into()))
            .unwrap();
        let t40 = Utc::now() + chrono::Duration::days(40);
        let r2 = vault
            .run_lifecycle_maintenance(t40, &policy_no_requeue)
            .unwrap();
        assert_eq!(r2.marked_overdue, vec![ref_a.clone()]);
        assert_eq!(r2.marked_non_compliant, vec![ref_a.clone()]);
        assert_eq!(
            vault
                .find_request_by_reference(&ref_a)
                .unwrap()
                .unwrap()
                .status,
            RequestStatus::NonCompliant
        );

        // At +95 days with auto_requeue_rechecks = false: Beta enters RecheckDue and stays there.
        let t95 = Utc::now() + chrono::Duration::days(95);
        let r3 = vault
            .run_lifecycle_maintenance(t95, &policy_no_requeue)
            .unwrap();
        assert_eq!(r3.marked_recheck_due, vec![ref_b.clone()]);
        assert!(r3.requeued_from_recheck.is_empty());
        assert_eq!(
            vault
                .find_request_by_reference(&ref_b)
                .unwrap()
                .unwrap()
                .status,
            RequestStatus::RecheckDue
        );

        // Running again with auto_requeue_rechecks = true moves Beta from RecheckDue -> Queued.
        let policy_requeue = MaintenancePolicy {
            auto_requeue_rechecks: true,
            ..policy_no_requeue
        };
        let r4 = vault
            .run_lifecycle_maintenance(t95, &policy_requeue)
            .unwrap();
        assert_eq!(r4.requeued_from_recheck, vec![ref_b.clone()]);
        assert_eq!(r4.due_queued, 1);
        assert_eq!(
            vault
                .find_request_by_reference(&ref_b)
                .unwrap()
                .unwrap()
                .status,
            RequestStatus::Queued
        );
    }

    #[test]
    fn uidvalidity_reset_allows_reused_imap_uids_without_collision() {
        let dir = tempdir().unwrap();
        let mut vault = Vault::init(&dir.path().join("vault.db"), "test-pass").unwrap();
        let mailbox =
            MailboxConfig::gmail_app_password("Gmail", "uid@gmail.com", "abcd-efgh", 20);
        vault.upsert_mailbox(&mailbox).unwrap();

        let now = Utc::now();
        let make_reply = |uidvalidity: u32, subj: &str| ReceivedReply {
            id: Uuid::new_v4(),
            mailbox_id: mailbox.id,
            uidvalidity,
            imap_uid: 7,
            message_id: Some(format!("<msg-{uidvalidity}-7@broker.example>")),
            in_reply_to: None,
            from_address: "privacy@broker.example".into(),
            to_address: Some("uid@gmail.com".into()),
            subject: subj.into(),
            body_text: "body".into(),
            raw_eml: "raw".into(),
            matched_request_id: None,
            matched_reference_code: None,
            matched_broker_id: None,
            classification: "in_progress".into(),
            confidence: 0.9,
            classifier_name: "rule_based".into(),
            extracted_links: vec![],
            summary: subj.into(),
            received_at: now,
            processed_at: now,
        };

        vault
            .record_received_reply(&make_reply(100, "epoch 1"), None)
            .unwrap();
        assert!(vault.has_received_reply_uid(mailbox.id, 100, 7).unwrap());
        assert!(!vault.has_received_reply_uid(mailbox.id, 200, 7).unwrap());

        vault
            .record_received_reply(&make_reply(200, "epoch 2"), None)
            .unwrap();
        assert!(vault.has_received_reply_uid(mailbox.id, 200, 7).unwrap());
        assert_eq!(vault.list_received_replies(None, 10).unwrap().len(), 2);
    }

    #[test]
    fn v4_to_v5_migration_preserves_existing_replies() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy_v4.db");
        let salt = crypto::create_salt_file(&db_path).unwrap();
        let hex_key = crypto::derive_sqlcipher_hex_key(b"legacy-pass-123", &salt).unwrap();
        let mailbox =
            MailboxConfig::gmail_app_password("Legacy", "legacy@gmail.com", "abcd-efgh", 20);
        let now = Utc::now().to_rfc3339();

        {
            let conn = Connection::open(&db_path).unwrap();
            Vault::apply_key_and_pragmas(&conn, &hex_key).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO meta (key, value) VALUES ('schema_version', '4');
                CREATE TABLE mailboxes (
                    id TEXT PRIMARY KEY, label TEXT NOT NULL, email_address TEXT NOT NULL UNIQUE,
                    payload_json TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE removal_requests (
                    id TEXT PRIMARY KEY, profile_id TEXT NOT NULL, broker_id TEXT NOT NULL,
                    reference_code TEXT NOT NULL UNIQUE, status TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0, last_sent_at TEXT, next_action_at TEXT,
                    notes TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE imap_cursors (
                    mailbox_id TEXT NOT NULL, folder TEXT NOT NULL, uidvalidity INTEGER NOT NULL,
                    last_uid INTEGER NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(mailbox_id, folder)
                );
                CREATE TABLE received_replies (
                    id TEXT PRIMARY KEY, mailbox_id TEXT NOT NULL, imap_uid INTEGER NOT NULL,
                    message_id TEXT, in_reply_to TEXT, from_address TEXT NOT NULL, to_address TEXT,
                    subject TEXT NOT NULL, body_text TEXT NOT NULL, raw_eml TEXT NOT NULL,
                    matched_request_id TEXT, matched_reference_code TEXT, matched_broker_id TEXT,
                    classification TEXT NOT NULL, confidence REAL NOT NULL, classifier_name TEXT NOT NULL,
                    extracted_links_json TEXT NOT NULL, summary TEXT NOT NULL,
                    received_at TEXT NOT NULL, processed_at TEXT NOT NULL,
                    UNIQUE(mailbox_id, imap_uid)
                );
                "#,
            )
            .unwrap();
            let mb_json = serde_json::to_string(&mailbox).unwrap();
            conn.execute(
                "INSERT INTO mailboxes VALUES (?1, ?2, ?3, ?4, ?5)",
                params![mailbox.id.to_string(), mailbox.label, mailbox.email_address, mb_json, now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO imap_cursors VALUES (?1, 'INBOX', 555, 9, ?2)",
                params![mailbox.id.to_string(), now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO received_replies VALUES (?1, ?2, 9, '<m9@x.com>', NULL, 'a@x.com', NULL, 'Subj', 'Body', 'Raw', NULL, NULL, NULL, 'removed', 0.9, 'rule_based', '[]', 'Sum', ?3, ?3)",
                params![Uuid::new_v4().to_string(), mailbox.id.to_string(), now],
            )
            .unwrap();
        }

        let upgraded = Vault::open(&db_path, "legacy-pass-123").unwrap();
        let ver: String = upgraded
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, "5");
        let replies = upgraded.list_received_replies(None, 10).unwrap();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].uidvalidity, 555);
        assert_eq!(replies[0].imap_uid, 9);
    }

    #[test]
    fn backup_and_rekey_round_trip() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let backup_path = dir.path().join("backups/vault-backup.db");
        let mut vault = Vault::init(&db_path, "old-strong-passphrase").unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Backup Test".into(),
            aliases: vec![],
            emails: vec!["backup@gmail.com".into()],
            phones: vec![],
            addresses: vec![],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();

        // Encrypted online backup opens with original passphrase and preserves data.
        vault.backup_to(&backup_path).unwrap();
        let backup_vault = Vault::open(&backup_path, "old-strong-passphrase").unwrap();
        assert_eq!(backup_vault.list_profiles().unwrap().len(), 1);
        assert_eq!(backup_vault.list_profiles().unwrap()[0].full_name, "Backup Test");
        drop(backup_vault);

        // Refuses to overwrite existing backup.
        assert!(matches!(
            vault.backup_to(&backup_path),
            Err(VaultError::AlreadyExists(_))
        ));

        // Rekey rejects short passphrase, then succeeds and invalidates old passphrase.
        assert!(matches!(
            vault.rekey("short"),
            Err(VaultError::InvalidArgument(_))
        ));
        vault.rekey("new-strong-passphrase-2026").unwrap();
        drop(vault);

        assert!(matches!(
            Vault::open(&db_path, "old-strong-passphrase"),
            Err(VaultError::InvalidPassphrase)
        ));
        let reopened = Vault::open(&db_path, "new-strong-passphrase-2026").unwrap();
        assert_eq!(reopened.list_profiles().unwrap()[0].full_name, "Backup Test");
    }

    #[test]
    fn delete_mailbox_clears_profile_default_and_delete_profile_cascades() {
        let dir = tempdir().unwrap();
        let mut vault = Vault::init(&dir.path().join("vault.db"), "test-pass").unwrap();

        let mailbox =
            MailboxConfig::gmail_app_password("Shared", "shared@gmail.com", "secret-pw", 20);
        vault.upsert_mailbox(&mailbox).unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Casey Delete".into(),
            aliases: vec![],
            emails: vec!["casey@gmail.com".into()],
            phones: vec![],
            addresses: vec![],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: Some(mailbox.id),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();

        let broker = Broker {
            id: "acxiom".into(),
            name: "Acxiom".into(),
            domain: "acxiom.com".into(),
            tier: Tier::Tier2RegisteredMinimal,
            category: BrokerCategory::MarketingAggregator,
            channels: vec![BrokerChannel::Email {
                address: "privacy@acxiom.com".into(),
            }],
            required_fields: RequiredFields {
                initial: vec![PiiField::FullName, PiiField::Email],
                verification: vec![],
            },
            verification_methods: vec![],
            honors_non_statutory_us: true,
            expected_sla_days: 45,
            recheck_days: 180,
            sources: vec!["test".into()],
            notes: None,
        };
        vault.upsert_brokers(&[broker]).unwrap();
        vault
            .queue_requests_for_tier(profile.id, Tier::Tier2RegisteredMinimal)
            .unwrap();

        assert!(vault.delete_mailbox(mailbox.id).unwrap());
        assert!(!vault.delete_mailbox(mailbox.id).unwrap());
        let p_after = vault.get_profile(profile.id).unwrap().unwrap();
        assert!(p_after.default_mailbox_id.is_none());

        assert!(vault.delete_profile(profile.id).unwrap());
        assert!(vault.get_profile(profile.id).unwrap().is_none());
        assert!(vault.list_requests(Some(profile.id), None).unwrap().is_empty());
    }
}
