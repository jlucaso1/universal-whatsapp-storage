use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use tracing::{info, warn};

use crate::model::*;
use crate::{Result, StorageError};

pub struct Database {
    conn: Connection,
}

fn device_from_row(row: &rusqlite::Row) -> rusqlite::Result<Device> {
    Ok(Device {
        id: Some(row.get("id")?),
        jid: row.get("jid")?,
        lid: row.get("lid")?,
        phone_number: row.get("phone_number")?,
        registration_id: row.get("registration_id")?,
        noise_key_public: row.get("noise_key_public")?,
        noise_key_private: row.get("noise_key_private")?,
        identity_key_public: row.get("identity_key_public")?,
        identity_key_private: row.get("identity_key_private")?,
        signed_pre_key: row.get("signed_pre_key")?,
        signed_pre_key_id: row.get("signed_pre_key_id")?,
        signed_pre_key_signature: row.get("signed_pre_key_signature")?,
        signed_pre_key_private: row.get("signed_pre_key_private")?,
        pre_key_id_offset: row.get("pre_key_id_offset")?,
        next_pre_key_id: row.get("next_pre_key_id")?,
        adv_secret_key: row.get("adv_secret_key")?,
        adv_account_sig_key: row.get("adv_account_sig_key")?,
        adv_account_sig: row.get("adv_account_sig")?,
        adv_device_sig: row.get("adv_device_sig")?,
        account_bytes: row.get("account_bytes")?,
        platform: row.get("platform")?,
        business_name: row.get("business_name")?,
        push_name: row.get("push_name")?,
        edge_routing_info: row.get("edge_routing_info")?,
        props_hash: row.get("props_hash")?,
        created_at: row.get("created_at")?,
        updated_at: row.get("updated_at")?,
    })
}

const DEVICE_COLUMNS: &str = "id, jid, lid, phone_number, registration_id,
    noise_key_public, noise_key_private,
    identity_key_public, identity_key_private,
    signed_pre_key, signed_pre_key_id, signed_pre_key_signature, signed_pre_key_private,
    pre_key_id_offset, next_pre_key_id,
    adv_secret_key, adv_account_sig_key, adv_account_sig, adv_device_sig,
    account_bytes,
    platform, business_name, push_name,
    edge_routing_info, props_hash,
    created_at, updated_at";

const DEVICE_INSERT_SQL: &str = "INSERT INTO device (
    jid, lid, phone_number, registration_id,
    noise_key_public, noise_key_private,
    identity_key_public, identity_key_private,
    signed_pre_key, signed_pre_key_id, signed_pre_key_signature, signed_pre_key_private,
    pre_key_id_offset, next_pre_key_id,
    adv_secret_key, adv_account_sig_key, adv_account_sig, adv_device_sig,
    account_bytes,
    platform, business_name, push_name,
    edge_routing_info, props_hash,
    created_at, updated_at
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)";

macro_rules! device_params {
    ($d:expr) => {
        params![
            $d.jid,
            $d.lid,
            $d.phone_number,
            $d.registration_id,
            $d.noise_key_public,
            $d.noise_key_private,
            $d.identity_key_public,
            $d.identity_key_private,
            $d.signed_pre_key,
            $d.signed_pre_key_id,
            $d.signed_pre_key_signature,
            $d.signed_pre_key_private,
            $d.pre_key_id_offset,
            $d.next_pre_key_id,
            $d.adv_secret_key,
            $d.adv_account_sig_key,
            $d.adv_account_sig,
            $d.adv_device_sig,
            $d.account_bytes,
            $d.platform,
            $d.business_name,
            $d.push_name,
            $d.edge_routing_info,
            $d.props_hash,
            $d.created_at,
            $d.updated_at,
        ]
    };
}

impl Database {
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;

        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;

        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        let schema = include_str!("../../../schema/universal.sql");
        self.conn.execute_batch(schema)?;
        info!("Database schema initialized");
        Ok(())
    }

    pub fn insert_device(&self, device: &Device) -> Result<i64> {
        self.conn
            .execute(DEVICE_INSERT_SQL, device_params!(device))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_device(&self, jid: &str) -> Result<Option<Device>> {
        let query = format!("SELECT {} FROM device WHERE jid = ?1", DEVICE_COLUMNS);
        let mut stmt = self.conn.prepare(&query)?;
        let device = stmt.query_row([jid], device_from_row).optional()?;
        Ok(device)
    }

    pub fn insert_identity_key(&self, key: &IdentityKey) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO identity_keys (device_id, their_jid, their_lid, identity_key, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                key.device_id,
                key.their_jid,
                key.their_lid,
                key.identity_key,
                key.created_at
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_pre_key(&self, key: &PreKey) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO pre_keys (device_id, key_id, key_data, uploaded, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                key.device_id,
                key.key_id,
                key.key_data,
                key.uploaded,
                key.created_at
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_session(&self, session: &Session) -> Result<i64> {
        self.conn.execute(
            "INSERT OR REPLACE INTO sessions (device_id, their_jid, their_device_id, session_data, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![session.device_id, session.their_jid, session.their_device_id, session.session_data, session.created_at, session.updated_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_sender_key(&self, key: &SenderKey) -> Result<i64> {
        self.conn.execute(
            "INSERT OR REPLACE INTO sender_keys (device_id, group_jid, participant_jid, sender_key_data, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![key.device_id, key.group_jid, key.participant_jid, key.sender_key_data, key.created_at, key.updated_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_app_state_key(&self, key: &AppStateKey) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO app_state_keys (device_id, key_id, key_data, timestamp, fingerprint, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![key.device_id, key.key_id, key.key_data, key.timestamp, key.fingerprint, key.created_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_lid_mapping(&self, mapping: &LidMapping) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO lid_mapping (lid, phone_number, learning_source, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                mapping.lid,
                mapping.phone_number,
                mapping.learning_source,
                mapping.created_at,
                mapping.updated_at
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_privacy_token(&self, token: &PrivacyToken) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO privacy_tokens (device_id, their_jid, token_data, timestamp, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                token.device_id,
                token.their_jid,
                token.token_data,
                token.timestamp,
                token.created_at
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_contact(&self, contact: &Contact) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO contacts (device_id, their_jid, first_name, full_name, push_name, business_name, redacted_phone, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![contact.device_id, contact.their_jid, contact.first_name, contact.full_name, contact.push_name, contact.business_name, contact.redacted_phone, contact.created_at, contact.updated_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_migration_source(&self, source: &MigrationSource) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO migration_source (device_id, source_library, source_version, original_jid, migrated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![source.device_id, source.source_library, source.source_version, source.original_jid, source.migrated_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    // Uses unchecked_transaction because import_canonical_session takes &self (not &mut self),
    // which is required for ergonomic use from callers that hold shared references.
    // This is safe as long as transactions are not nested — which they are not in this codebase.
    pub fn import_canonical_session(&self, session: &CanonicalSession) -> Result<i64> {
        let tx = self.conn.unchecked_transaction()?;

        let device_id = {
            let d = &session.device;
            tx.execute(DEVICE_INSERT_SQL, device_params!(d))?;
            tx.last_insert_rowid()
        };

        for key in &session.identity_keys {
            tx.execute(
                "INSERT INTO identity_keys (device_id, their_jid, their_lid, identity_key, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![device_id, key.their_jid, key.their_lid, key.identity_key, key.created_at],
            )?;
        }

        for key in &session.pre_keys {
            tx.execute(
                "INSERT INTO pre_keys (device_id, key_id, key_data, uploaded, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    device_id,
                    key.key_id,
                    key.key_data,
                    key.uploaded,
                    key.created_at
                ],
            )?;
        }

        for s in &session.sessions {
            tx.execute(
                "INSERT OR REPLACE INTO sessions (device_id, their_jid, their_device_id, session_data, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![device_id, s.their_jid, s.their_device_id, s.session_data, s.created_at, s.updated_at],
            )?;
        }

        for key in &session.sender_keys {
            tx.execute(
                "INSERT OR REPLACE INTO sender_keys (device_id, group_jid, participant_jid, sender_key_data, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![device_id, key.group_jid, key.participant_jid, key.sender_key_data, key.created_at, key.updated_at],
            )?;
        }

        for key in &session.app_state_keys {
            tx.execute(
                "INSERT INTO app_state_keys (device_id, key_id, key_data, timestamp, fingerprint, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![device_id, key.key_id, key.key_data, key.timestamp, key.fingerprint, key.created_at],
            )?;
        }

        for mapping in &session.lid_mappings {
            tx.execute(
                "INSERT INTO lid_mapping (lid, phone_number, learning_source, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![mapping.lid, mapping.phone_number, mapping.learning_source, mapping.created_at, mapping.updated_at],
            )?;
        }

        for token in &session.privacy_tokens {
            tx.execute(
                "INSERT INTO privacy_tokens (device_id, their_jid, token_data, timestamp, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![device_id, token.their_jid, token.token_data, token.timestamp, token.created_at],
            )?;
        }

        for secret in &session.message_secrets {
            tx.execute(
                "INSERT INTO message_secrets (device_id, chat_jid, sender_jid, message_id, key_data, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![device_id, secret.chat_jid, secret.sender_jid, secret.message_id, secret.key_data, secret.created_at],
            )?;
        }

        for token in &session.tc_tokens {
            tx.execute(
                "INSERT INTO tc_tokens (device_id, jid, token_data, token_timestamp, sender_timestamp, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![device_id, token.jid, token.token_data, token.token_timestamp, token.sender_timestamp, token.updated_at],
            )?;
        }

        for contact in &session.contacts {
            tx.execute(
                "INSERT INTO contacts (device_id, their_jid, first_name, full_name, push_name, business_name, redacted_phone, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![device_id, contact.their_jid, contact.first_name, contact.full_name, contact.push_name, contact.business_name, contact.redacted_phone, contact.created_at, contact.updated_at],
            )?;
        }

        for settings in &session.chat_settings {
            tx.execute(
                "INSERT INTO chat_settings (device_id, chat_jid, muted_until, pinned, archived, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![device_id, settings.chat_jid, settings.muted_until, settings.pinned, settings.archived, settings.created_at, settings.updated_at],
            )?;
        }

        for pd in &session.paired_devices {
            tx.execute(
                "INSERT INTO paired_devices (device_id, device_jid, device_name, is_primary, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![device_id, pd.device_jid, pd.device_name, pd.is_primary, pd.created_at],
            )?;
        }

        tx.commit()?;

        info!(
            "Imported canonical session for device: {}",
            session.device.jid
        );
        Ok(device_id)
    }

    pub fn export_canonical_session(&self, jid: &str) -> Result<CanonicalSession> {
        let device = self
            .get_device(jid)?
            .ok_or_else(|| StorageError::NotFound(format!("Device not found: {}", jid)))?;

        let device_id = device.id;

        let pre_keys = self.load_collection(
            "SELECT id, device_id, key_id, key_data, uploaded, created_at FROM pre_keys WHERE device_id = ?1",
            device_id,
            |row| Ok(PreKey {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                key_id: row.get("key_id")?,
                key_data: row.get("key_data")?,
                uploaded: row.get("uploaded")?,
                created_at: row.get("created_at")?,
            }),
            "pre_keys",
        )?;

        let sessions = self.load_collection(
            "SELECT id, device_id, their_jid, their_device_id, session_data, created_at, updated_at FROM sessions WHERE device_id = ?1",
            device_id,
            |row| Ok(Session {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                their_jid: row.get("their_jid")?,
                their_device_id: row.get("their_device_id")?,
                session_data: row.get("session_data")?,
                created_at: row.get("created_at")?,
                updated_at: row.get("updated_at")?,
            }),
            "sessions",
        )?;

        let identity_keys = self.load_collection(
            "SELECT id, device_id, their_jid, their_lid, identity_key, created_at FROM identity_keys WHERE device_id = ?1",
            device_id,
            |row| Ok(IdentityKey {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                their_jid: row.get("their_jid")?,
                their_lid: row.get("their_lid")?,
                identity_key: row.get("identity_key")?,
                created_at: row.get("created_at")?,
            }),
            "identity_keys",
        )?;

        let sender_keys = self.load_collection(
            "SELECT id, device_id, group_jid, participant_jid, sender_key_data, created_at, updated_at FROM sender_keys WHERE device_id = ?1",
            device_id,
            |row| Ok(SenderKey {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                group_jid: row.get("group_jid")?,
                participant_jid: row.get("participant_jid")?,
                sender_key_data: row.get("sender_key_data")?,
                created_at: row.get("created_at")?,
                updated_at: row.get("updated_at")?,
            }),
            "sender_keys",
        )?;

        let app_state_keys = self.load_collection(
            "SELECT id, device_id, key_id, key_data, timestamp, fingerprint, created_at FROM app_state_keys WHERE device_id = ?1",
            device_id,
            |row| Ok(AppStateKey {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                key_id: row.get("key_id")?,
                key_data: row.get("key_data")?,
                timestamp: row.get("timestamp")?,
                fingerprint: row.get("fingerprint")?,
                created_at: row.get("created_at")?,
            }),
            "app_state_keys",
        )?;

        let app_state_versions = self.load_collection(
            "SELECT id, device_id, name, version, hash, state_data, created_at, updated_at FROM app_state_versions WHERE device_id = ?1",
            device_id,
            |row| Ok(AppStateVersion {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                name: row.get("name")?,
                version: row.get("version")?,
                hash: row.get("hash")?,
                state_data: row.get("state_data")?,
                created_at: row.get("created_at")?,
                updated_at: row.get("updated_at")?,
            }),
            "app_state_versions",
        )?;

        let privacy_tokens = self.load_collection(
            "SELECT id, device_id, their_jid, token_data, timestamp, created_at FROM privacy_tokens WHERE device_id = ?1",
            device_id,
            |row| Ok(PrivacyToken {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                their_jid: row.get("their_jid")?,
                token_data: row.get("token_data")?,
                timestamp: row.get("timestamp")?,
                created_at: row.get("created_at")?,
            }),
            "privacy_tokens",
        )?;

        let message_secrets = self.load_collection(
            "SELECT id, device_id, chat_jid, sender_jid, message_id, key_data, created_at FROM message_secrets WHERE device_id = ?1",
            device_id,
            |row| Ok(MessageSecret {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                chat_jid: row.get("chat_jid")?,
                sender_jid: row.get("sender_jid")?,
                message_id: row.get("message_id")?,
                key_data: row.get("key_data")?,
                created_at: row.get("created_at")?,
            }),
            "message_secrets",
        )?;

        let tc_tokens = self.load_collection(
            "SELECT id, device_id, jid, token_data, token_timestamp, sender_timestamp, updated_at FROM tc_tokens WHERE device_id = ?1",
            device_id,
            |row| Ok(TcToken {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                jid: row.get("jid")?,
                token_data: row.get("token_data")?,
                token_timestamp: row.get("token_timestamp")?,
                sender_timestamp: row.get("sender_timestamp")?,
                updated_at: row.get("updated_at")?,
            }),
            "tc_tokens",
        )?;

        let contacts = self.load_collection(
            "SELECT id, device_id, their_jid, first_name, full_name, push_name, business_name, redacted_phone, created_at, updated_at FROM contacts WHERE device_id = ?1",
            device_id,
            |row| Ok(Contact {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                their_jid: row.get("their_jid")?,
                first_name: row.get("first_name")?,
                full_name: row.get("full_name")?,
                push_name: row.get("push_name")?,
                business_name: row.get("business_name")?,
                redacted_phone: row.get("redacted_phone")?,
                created_at: row.get("created_at")?,
                updated_at: row.get("updated_at")?,
            }),
            "contacts",
        )?;

        let chat_settings = self.load_collection(
            "SELECT id, device_id, chat_jid, muted_until, pinned, archived, created_at, updated_at FROM chat_settings WHERE device_id = ?1",
            device_id,
            |row| Ok(ChatSettings {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                chat_jid: row.get("chat_jid")?,
                muted_until: row.get("muted_until")?,
                pinned: row.get("pinned")?,
                archived: row.get("archived")?,
                created_at: row.get("created_at")?,
                updated_at: row.get("updated_at")?,
            }),
            "chat_settings",
        )?;

        let paired_devices = self.load_collection(
            "SELECT id, device_id, device_jid, device_name, is_primary, created_at FROM paired_devices WHERE device_id = ?1",
            device_id,
            |row| Ok(PairedDevice {
                id: row.get("id")?,
                device_id: row.get("device_id")?,
                device_jid: row.get("device_jid")?,
                device_name: row.get("device_name")?,
                is_primary: row.get("is_primary")?,
                created_at: row.get("created_at")?,
            }),
            "paired_devices",
        )?;

        // lid_mapping is not device-scoped, load all
        let lid_mappings = {
            let mut stmt = self.conn.prepare(
                "SELECT id, lid, phone_number, learning_source, created_at, updated_at FROM lid_mapping"
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(LidMapping {
                    id: row.get("id")?,
                    lid: row.get("lid")?,
                    phone_number: row.get("phone_number")?,
                    learning_source: row.get("learning_source")?,
                    created_at: row.get("created_at")?,
                    updated_at: row.get("updated_at")?,
                })
            })?;
            let mut items = Vec::new();
            for row_result in rows {
                match row_result {
                    Ok(item) => items.push(item),
                    Err(e) => warn!("Failed to read lid_mapping row: {}", e),
                }
            }
            items
        };

        Ok(CanonicalSession {
            device,
            identity_keys,
            pre_keys,
            sessions,
            sender_keys,
            app_state_keys,
            app_state_versions,
            lid_mappings,
            privacy_tokens,
            message_secrets,
            tc_tokens,
            contacts,
            chat_settings,
            paired_devices,
        })
    }

    /// Helper to load a device-scoped collection from the database.
    /// Propagates prepare/query errors; logs and skips individual row errors.
    fn load_collection<T, F>(
        &self,
        sql: &str,
        device_id: Option<i64>,
        map_fn: F,
        table_name: &str,
    ) -> Result<Vec<T>>
    where
        F: FnMut(&rusqlite::Row) -> rusqlite::Result<T>,
    {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([device_id], map_fn)?;
        let mut items = Vec::new();
        for row_result in rows {
            match row_result {
                Ok(item) => items.push(item),
                Err(e) => warn!("Failed to read {} row: {}", table_name, e),
            }
        }
        Ok(items)
    }

    pub fn list_devices(&self) -> Result<Vec<Device>> {
        let query = format!(
            "SELECT {} FROM device ORDER BY created_at DESC",
            DEVICE_COLUMNS
        );
        let mut stmt = self.conn.prepare(&query)?;
        let devices = stmt
            .query_map([], device_from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(devices)
    }

    pub fn delete_device(&self, jid: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM device WHERE jid = ?1", [jid])?;
        info!("Deleted device: {}", jid);
        Ok(())
    }
}
