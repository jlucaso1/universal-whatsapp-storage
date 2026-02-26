use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use tracing::info;

use crate::model::*;
use crate::{Result, StorageError};

pub struct Database {
    conn: Connection,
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
        self.conn.execute(
            "INSERT INTO device (
                jid, lid, phone_number, registration_id,
                noise_key_public, noise_key_private,
                identity_key_public,
                signed_pre_key, signed_pre_key_id, signed_pre_key_signature,
                pre_key_id_offset, next_pre_key_id,
                adv_secret_key, adv_account_sig_key, adv_account_sig, adv_device_sig,
                account_bytes,
                platform, business_name, push_name,
                edge_routing_info, props_hash,
                created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
            params![
                device.jid,
                device.lid,
                device.phone_number,
                device.registration_id,
                device.noise_key_public,
                device.noise_key_private,
                device.identity_key_public,
                device.signed_pre_key,
                device.signed_pre_key_id,
                device.signed_pre_key_signature,
                device.pre_key_id_offset,
                device.next_pre_key_id,
                device.adv_secret_key,
                device.adv_account_sig_key,
                device.adv_account_sig,
                device.adv_device_sig,
                device.account_bytes,
                device.platform,
                device.business_name,
                device.push_name,
                device.edge_routing_info,
                device.props_hash,
                device.created_at,
                device.updated_at,
            ],
        )?;

        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_device(&self, jid: &str) -> Result<Option<Device>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, jid, lid, phone_number, registration_id,
                noise_key_public, noise_key_private,
                identity_key_public,
                signed_pre_key, signed_pre_key_id, signed_pre_key_signature,
                pre_key_id_offset, next_pre_key_id,
                adv_secret_key, adv_account_sig_key, adv_account_sig, adv_device_sig,
                account_bytes,
                platform, business_name, push_name,
                edge_routing_info, props_hash,
                created_at, updated_at
            FROM device WHERE jid = ?1",
        )?;

        let device = stmt
            .query_row([jid], |row| {
                Ok(Device {
                    id: Some(row.get(0)?),
                    jid: row.get(1)?,
                    lid: row.get(2)?,
                    phone_number: row.get(3)?,
                    registration_id: row.get(4)?,
                    noise_key_public: row.get(5)?,
                    noise_key_private: row.get(6)?,
                    identity_key_public: row.get(7)?,
                    signed_pre_key: row.get(8)?,
                    signed_pre_key_id: row.get(9)?,
                    signed_pre_key_signature: row.get(10)?,
                    pre_key_id_offset: row.get(11)?,
                    next_pre_key_id: row.get(12)?,
                    adv_secret_key: row.get(13)?,
                    adv_account_sig_key: row.get(14)?,
                    adv_account_sig: row.get(15)?,
                    adv_device_sig: row.get(16)?,
                    account_bytes: row.get(17)?,
                    platform: row.get(18)?,
                    business_name: row.get(19)?,
                    push_name: row.get(20)?,
                    edge_routing_info: row.get(21)?,
                    props_hash: row.get(22)?,
                    created_at: row.get(23)?,
                    updated_at: row.get(24)?,
                })
            })
            .optional()?;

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
                key.created_at,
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
                key.created_at,
            ],
        )?;

        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_session(&self, session: &Session) -> Result<i64> {
        self.conn.execute(
            "INSERT OR REPLACE INTO sessions (device_id, their_jid, their_device_id, session_data, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                session.device_id,
                session.their_jid,
                session.their_device_id,
                session.session_data,
                session.created_at,
                session.updated_at,
            ],
        )?;

        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_sender_key(&self, key: &SenderKey) -> Result<i64> {
        self.conn.execute(
            "INSERT OR REPLACE INTO sender_keys (device_id, group_jid, participant_jid, sender_key_data, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                key.device_id,
                key.group_jid,
                key.participant_jid,
                key.sender_key_data,
                key.created_at,
                key.updated_at,
            ],
        )?;

        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_app_state_key(&self, key: &AppStateKey) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO app_state_keys (device_id, key_id, key_data, timestamp, fingerprint, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                key.device_id,
                key.key_id,
                key.key_data,
                key.timestamp,
                key.fingerprint,
                key.created_at,
            ],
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
                mapping.updated_at,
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
                token.created_at,
            ],
        )?;

        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_contact(&self, contact: &Contact) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO contacts (device_id, their_jid, first_name, full_name, push_name, business_name, redacted_phone, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                contact.device_id,
                contact.their_jid,
                contact.first_name,
                contact.full_name,
                contact.push_name,
                contact.business_name,
                contact.redacted_phone,
                contact.created_at,
                contact.updated_at,
            ],
        )?;

        Ok(self.conn.last_insert_rowid())
    }

    pub fn insert_migration_source(&self, source: &MigrationSource) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO migration_source (device_id, source_library, source_version, original_jid, migrated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                source.device_id,
                source.source_library,
                source.source_version,
                source.original_jid,
                source.migrated_at,
            ],
        )?;

        Ok(self.conn.last_insert_rowid())
    }

    pub fn import_canonical_session(&self, session: &CanonicalSession) -> Result<i64> {
        let tx = self.conn.unchecked_transaction()?;

        let device_id = {
            let d = &session.device;
            tx.execute(
                "INSERT INTO device (
                    jid, lid, phone_number, registration_id,
                    noise_key_public, noise_key_private,
                    identity_key_public,
                    signed_pre_key, signed_pre_key_id, signed_pre_key_signature,
                    pre_key_id_offset, next_pre_key_id,
                    adv_secret_key, adv_account_sig_key, adv_account_sig, adv_device_sig,
                    account_bytes,
                    platform, business_name, push_name,
                    edge_routing_info, props_hash,
                    created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
                params![
                    d.jid, d.lid, d.phone_number, d.registration_id,
                    d.noise_key_public, d.noise_key_private, d.identity_key_public,
                    d.signed_pre_key, d.signed_pre_key_id, d.signed_pre_key_signature,
                    d.pre_key_id_offset, d.next_pre_key_id,
                    d.adv_secret_key, d.adv_account_sig_key, d.adv_account_sig, d.adv_device_sig,
                    d.account_bytes,
                    d.platform, d.business_name, d.push_name,
                    d.edge_routing_info, d.props_hash,
                    d.created_at, d.updated_at,
                ],
            )?;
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

        for session in &session.sessions {
            tx.execute(
                "INSERT OR REPLACE INTO sessions (device_id, their_jid, their_device_id, session_data, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![device_id, session.their_jid, session.their_device_id, session.session_data, session.created_at, session.updated_at],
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

        for contact in &session.contacts {
            tx.execute(
                "INSERT INTO contacts (device_id, their_jid, first_name, full_name, push_name, business_name, redacted_phone, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![device_id, contact.their_jid, contact.first_name, contact.full_name, contact.push_name, contact.business_name, contact.redacted_phone, contact.created_at, contact.updated_at],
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

        Ok(CanonicalSession {
            device,
            identity_keys: vec![],
            pre_keys: vec![],
            sessions: vec![],
            sender_keys: vec![],
            app_state_keys: vec![],
            app_state_versions: vec![],
            lid_mappings: vec![],
            privacy_tokens: vec![],
            message_secrets: vec![],
            tc_tokens: vec![],
            contacts: vec![],
            chat_settings: vec![],
            paired_devices: vec![],
        })
    }

    pub fn list_devices(&self) -> Result<Vec<Device>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, jid, lid, phone_number, registration_id,
                noise_key_public, noise_key_private,
                identity_key_public,
                signed_pre_key, signed_pre_key_id, signed_pre_key_signature,
                pre_key_id_offset, next_pre_key_id,
                adv_secret_key, adv_account_sig_key, adv_account_sig, adv_device_sig,
                account_bytes,
                platform, business_name, push_name,
                edge_routing_info, props_hash,
                created_at, updated_at
            FROM device ORDER BY created_at DESC",
        )?;

        let devices = stmt
            .query_map([], |row| {
                Ok(Device {
                    id: Some(row.get(0)?),
                    jid: row.get(1)?,
                    lid: row.get(2)?,
                    phone_number: row.get(3)?,
                    registration_id: row.get(4)?,
                    noise_key_public: row.get(5)?,
                    noise_key_private: row.get(6)?,
                    identity_key_public: row.get(7)?,
                    signed_pre_key: row.get(8)?,
                    signed_pre_key_id: row.get(9)?,
                    signed_pre_key_signature: row.get(10)?,
                    pre_key_id_offset: row.get(11)?,
                    next_pre_key_id: row.get(12)?,
                    adv_secret_key: row.get(13)?,
                    adv_account_sig_key: row.get(14)?,
                    adv_account_sig: row.get(15)?,
                    adv_device_sig: row.get(16)?,
                    account_bytes: row.get(17)?,
                    platform: row.get(18)?,
                    business_name: row.get(19)?,
                    push_name: row.get(20)?,
                    edge_routing_info: row.get(21)?,
                    props_hash: row.get(22)?,
                    created_at: row.get(23)?,
                    updated_at: row.get(24)?,
                })
            })?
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
