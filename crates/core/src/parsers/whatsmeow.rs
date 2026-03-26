use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rusqlite::Connection;
use std::path::Path;
use tracing::info;

use super::sql_helpers::{load_collection, load_collection_no_param, write_collection};
use crate::model::*;
use crate::validators::CryptoValidator;
use crate::{Result, StorageError};

/// Import a whatsmeow SQLite database into a CanonicalSession.
///
/// Whatsmeow stores key pairs as single 32-byte BLOBs (private key only).
/// The public key is normally derived at runtime from the private key via Curve25519.
/// Since we cannot derive public keys without the crypto library, this importer
/// stores the private key in both the public and private fields when the public
/// key is not separately available. When cross-format migrating, the destination
/// format's export will use whichever key material is available.
pub fn import_whatsmeow_db<P: AsRef<Path>>(path: P) -> Result<CanonicalSession> {
    let conn = Connection::open(path.as_ref())?;
    info!("Importing whatsmeow database from {:?}", path.as_ref());

    import_whatsmeow_connection(&conn)
}

pub fn import_whatsmeow_connection(conn: &Connection) -> Result<CanonicalSession> {
    let jid = find_device_jid(conn)?;
    let device = load_device(conn, &jid)?;

    let now = crate::parsers::now();

    let identity_keys = load_identity_keys(conn, &jid, now);
    let pre_keys = load_pre_keys(conn, &jid, now);
    let sessions = load_sessions(conn, &jid, now);
    let sender_keys = load_sender_keys(conn, &jid, now);
    let app_state_keys = load_app_state_sync_keys(conn, &jid, now);
    let app_state_versions = load_app_state_versions(conn, &jid, now);
    let contacts = load_contacts(conn, &jid, now);
    let chat_settings = load_chat_settings(conn, &jid, now);
    let message_secrets = load_message_secrets(conn, &jid, now);
    let privacy_tokens = load_privacy_tokens(conn, &jid, now);
    let lid_mappings = load_lid_mappings(conn);

    info!(
        "Imported whatsmeow: device={}, identities={}, pre_keys={}, sessions={}, sender_keys={}, \
         app_state_keys={}, app_state_versions={}, contacts={}, chat_settings={}, \
         message_secrets={}, privacy_tokens={}, lid_mappings={}",
        device.jid,
        identity_keys.len(),
        pre_keys.len(),
        sessions.len(),
        sender_keys.len(),
        app_state_keys.len(),
        app_state_versions.len(),
        contacts.len(),
        chat_settings.len(),
        message_secrets.len(),
        privacy_tokens.len(),
        lid_mappings.len(),
    );

    let mut s = CanonicalSession::new(device);
    s.identity_keys = identity_keys;
    s.pre_keys = pre_keys;
    s.sessions = sessions;
    s.sender_keys = sender_keys;
    s.app_state_keys = app_state_keys;
    s.app_state_versions = app_state_versions;
    s.lid_mappings = lid_mappings;
    s.privacy_tokens = privacy_tokens;
    s.message_secrets = message_secrets;
    s.contacts = contacts;
    s.chat_settings = chat_settings;
    Ok(s)
}

/// Export a CanonicalSession to a whatsmeow SQLite database.
pub fn export_to_whatsmeow(session: &CanonicalSession, path: &Path) -> Result<()> {
    info!("Exporting to whatsmeow database at {:?}", path);

    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;",
    )?;
    create_schema(&conn)?;

    let jid = &session.device.jid;
    write_device(&conn, &session.device)?;

    write_identity_keys(&conn, jid, &session.identity_keys)?;
    write_pre_keys(&conn, jid, &session.pre_keys)?;
    write_sessions(&conn, jid, &session.sessions)?;
    write_sender_keys(&conn, jid, &session.sender_keys)?;
    write_app_state_sync_keys(&conn, jid, &session.app_state_keys)?;
    write_app_state_versions(&conn, jid, &session.app_state_versions)?;
    write_contacts(&conn, jid, &session.contacts)?;
    write_chat_settings(&conn, jid, &session.chat_settings)?;
    write_message_secrets(&conn, jid, &session.message_secrets)?;
    write_privacy_tokens(&conn, jid, &session.privacy_tokens)?;
    write_lid_mappings(&conn, &session.lid_mappings)?;

    info!("Exported whatsmeow database");
    Ok(())
}

// ---- Schema ----

fn create_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS whatsmeow_device (
            jid TEXT PRIMARY KEY,
            lid TEXT,
            facebook_uuid TEXT,
            registration_id BIGINT NOT NULL,
            noise_key BLOB NOT NULL,
            identity_key BLOB NOT NULL,
            signed_pre_key BLOB NOT NULL,
            signed_pre_key_id INTEGER NOT NULL,
            signed_pre_key_sig BLOB NOT NULL,
            adv_key BLOB NOT NULL DEFAULT X'',
            adv_details BLOB NOT NULL DEFAULT X'',
            adv_account_sig BLOB NOT NULL DEFAULT X'',
            adv_account_sig_key BLOB NOT NULL DEFAULT X'',
            adv_device_sig BLOB NOT NULL DEFAULT X'',
            platform TEXT NOT NULL DEFAULT '',
            business_name TEXT NOT NULL DEFAULT '',
            push_name TEXT NOT NULL DEFAULT '',
            lid_migration_ts BIGINT NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_identity_keys (
            our_jid TEXT,
            their_id TEXT,
            identity BLOB NOT NULL,
            PRIMARY KEY (our_jid, their_id),
            FOREIGN KEY (our_jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_pre_keys (
            jid TEXT,
            key_id INTEGER,
            key BLOB NOT NULL,
            uploaded BOOLEAN NOT NULL,
            PRIMARY KEY (jid, key_id),
            FOREIGN KEY (jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_sessions (
            our_jid TEXT,
            their_id TEXT,
            session BLOB,
            PRIMARY KEY (our_jid, their_id),
            FOREIGN KEY (our_jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_sender_keys (
            our_jid TEXT,
            chat_id TEXT,
            sender_id TEXT,
            sender_key BLOB NOT NULL,
            PRIMARY KEY (our_jid, chat_id, sender_id),
            FOREIGN KEY (our_jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_app_state_sync_keys (
            jid TEXT,
            key_id BLOB,
            key_data BLOB NOT NULL,
            timestamp BIGINT NOT NULL,
            fingerprint BLOB NOT NULL,
            PRIMARY KEY (jid, key_id),
            FOREIGN KEY (jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_app_state_version (
            jid TEXT,
            name TEXT,
            version BIGINT NOT NULL,
            hash BLOB NOT NULL,
            PRIMARY KEY (jid, name),
            FOREIGN KEY (jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_app_state_mutation_macs (
            jid TEXT,
            name TEXT,
            version BIGINT,
            index_mac BLOB,
            value_mac BLOB NOT NULL,
            PRIMARY KEY (jid, name, version, index_mac),
            FOREIGN KEY (jid, name) REFERENCES whatsmeow_app_state_version(jid, name) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_contacts (
            our_jid TEXT,
            their_jid TEXT,
            first_name TEXT,
            full_name TEXT,
            push_name TEXT,
            business_name TEXT,
            redacted_phone TEXT,
            PRIMARY KEY (our_jid, their_jid),
            FOREIGN KEY (our_jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_chat_settings (
            our_jid TEXT,
            chat_jid TEXT,
            muted_until BIGINT NOT NULL DEFAULT 0,
            pinned BOOLEAN NOT NULL DEFAULT 0,
            archived BOOLEAN NOT NULL DEFAULT 0,
            PRIMARY KEY (our_jid, chat_jid),
            FOREIGN KEY (our_jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_message_secrets (
            our_jid TEXT,
            chat_jid TEXT,
            sender_jid TEXT,
            message_id TEXT,
            key BLOB NOT NULL,
            PRIMARY KEY (our_jid, chat_jid, sender_jid, message_id),
            FOREIGN KEY (our_jid) REFERENCES whatsmeow_device(jid) ON DELETE CASCADE ON UPDATE CASCADE
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_privacy_tokens (
            our_jid TEXT,
            their_jid TEXT,
            token BLOB NOT NULL,
            timestamp BIGINT NOT NULL,
            sender_timestamp BIGINT,
            PRIMARY KEY (our_jid, their_jid)
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_lid_map (
            lid TEXT PRIMARY KEY,
            pn TEXT UNIQUE NOT NULL
        );

        CREATE TABLE IF NOT EXISTS whatsmeow_version (
            version INTEGER
        );"
    )?;
    Ok(())
}

// ---- Import helpers ----

fn find_device_jid(conn: &Connection) -> Result<String> {
    conn.query_row("SELECT jid FROM whatsmeow_device LIMIT 1", [], |row| {
        row.get(0)
    })
    .map_err(|_| StorageError::NotFound("No device found in whatsmeow database".into()))
}

fn load_device(conn: &Connection, jid: &str) -> Result<Device> {
    let mut stmt = conn.prepare(
        "SELECT jid, lid, registration_id, noise_key, identity_key,
                signed_pre_key, signed_pre_key_id, signed_pre_key_sig,
                adv_key, adv_details, adv_account_sig, adv_account_sig_key, adv_device_sig,
                platform, business_name, push_name
         FROM whatsmeow_device WHERE jid = ?1",
    )?;

    stmt.query_row([jid], |row| {
        let jid_val: String = row.get("jid")?;
        let lid: Option<String> = row.get("lid")?;
        let registration_id: i64 = row.get("registration_id")?;
        let noise_key: Vec<u8> = row.get("noise_key")?;
        let identity_key: Vec<u8> = row.get("identity_key")?;
        let signed_pre_key: Vec<u8> = row.get("signed_pre_key")?;
        let signed_pre_key_id: i32 = row.get("signed_pre_key_id")?;
        let signed_pre_key_sig: Vec<u8> = row.get("signed_pre_key_sig")?;
        let adv_key: Vec<u8> = row.get("adv_key")?;
        let adv_details: Vec<u8> = row.get("adv_details")?;
        let adv_account_sig: Vec<u8> = row.get("adv_account_sig")?;
        let adv_account_sig_key: Vec<u8> = row.get("adv_account_sig_key")?;
        let adv_device_sig: Vec<u8> = row.get("adv_device_sig")?;
        let platform: String = row.get("platform")?;
        let business_name: String = row.get("business_name")?;
        let push_name: String = row.get("push_name")?;

        Ok((
            jid_val,
            lid,
            registration_id,
            noise_key,
            identity_key,
            signed_pre_key,
            signed_pre_key_id,
            signed_pre_key_sig,
            adv_key,
            adv_details,
            adv_account_sig,
            adv_account_sig_key,
            adv_device_sig,
            platform,
            business_name,
            push_name,
        ))
    })
    .map_err(StorageError::Database)
    .and_then(
        |(
            jid_val,
            lid,
            registration_id,
            noise_key,
            identity_key,
            signed_pre_key,
            signed_pre_key_id,
            signed_pre_key_sig,
            adv_key,
            adv_details,
            adv_account_sig,
            adv_account_sig_key,
            adv_device_sig,
            platform,
            business_name,
            push_name,
        )| {
            // Whatsmeow stores only the 32-byte private key.
            // We cannot derive the public key without Curve25519, so we store
            // the private key and set public to the private key bytes as a placeholder.
            // When the session is used by a real library, it will derive the public key.
            let noise_priv = CryptoValidator::validate_noise_key_private(&noise_key)?;
            let identity_priv = CryptoValidator::validate_identity_key(&identity_key)?;
            let spk_priv = CryptoValidator::validate_signed_pre_key(&signed_pre_key)?;
            let spk_sig = CryptoValidator::validate_signature(&signed_pre_key_sig)?;

            // Extract phone number from JID
            let phone_number = jid_val
                .split('@')
                .next()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());

            // adv_key is stored as raw bytes, encode as base64 for canonical model
            let adv_secret_key = if !adv_key.is_empty() {
                Some(BASE64.encode(&adv_key))
            } else {
                None
            };

            let adv_account_sig_key_opt = non_empty_blob(adv_account_sig_key);
            let adv_account_sig_opt = non_empty_blob(adv_account_sig);
            let adv_device_sig_opt = non_empty_blob(adv_device_sig);
            let account_bytes = non_empty_blob(adv_details);

            let now = crate::parsers::now();

            Ok(Device {
                id: None,
                jid: jid_val,
                lid,
                phone_number,
                registration_id: registration_id as u32,
                // Whatsmeow only stores private keys; derive public via Curve25519
                noise_key_public: CryptoValidator::derive_public_key(&noise_priv)
                    .unwrap_or_else(|| noise_priv.clone()),
                noise_key_private: noise_priv,
                identity_key_public: CryptoValidator::derive_public_key(&identity_priv)
                    .unwrap_or_else(|| identity_priv.clone()),
                identity_key_private: Some(identity_priv),
                signed_pre_key: CryptoValidator::derive_public_key(&spk_priv)
                    .unwrap_or_else(|| spk_priv.clone()),
                signed_pre_key_id: signed_pre_key_id as u32,
                signed_pre_key_signature: spk_sig,
                signed_pre_key_private: Some(spk_priv),
                pre_key_id_offset: 0,
                next_pre_key_id: 0,
                adv_secret_key,
                adv_account_sig_key: adv_account_sig_key_opt,
                adv_account_sig: adv_account_sig_opt,
                adv_device_sig: adv_device_sig_opt,
                account_bytes,
                platform,
                business_name,
                push_name,
                edge_routing_info: None,
                props_hash: None,
                created_at: now,
                updated_at: now,
            })
        },
    )
}

fn load_identity_keys(conn: &Connection, our_jid: &str, now: i64) -> Vec<IdentityKey> {
    load_collection(
        conn,
        "SELECT their_id, identity FROM whatsmeow_identity_keys WHERE our_jid = ?1",
        our_jid,
        |row| {
            let their_id: String = row.get(0)?;
            let identity: Vec<u8> = row.get(1)?;
            let identity = CryptoValidator::strip_signal_prefix(&identity);
            Ok(CryptoValidator::validate_identity_key(&identity)
                .ok()
                .map(|identity| IdentityKey {
                    id: None,
                    device_id: 0,
                    their_jid: their_id,
                    their_lid: None,
                    identity_key: identity,
                    created_at: now,
                }))
        },
        "identity_keys",
    )
}

fn load_pre_keys(conn: &Connection, jid: &str, now: i64) -> Vec<PreKey> {
    load_collection(
        conn,
        "SELECT key_id, key, uploaded FROM whatsmeow_pre_keys WHERE jid = ?1",
        jid,
        |row| {
            let key: Vec<u8> = row.get(1)?;
            if key.len() != 32 {
                return Ok(None);
            }
            Ok(Some(PreKey {
                id: None,
                device_id: 0,
                key_id: row.get::<_, i32>(0)? as u32,
                key_data: key,
                uploaded: row.get(2)?,
                created_at: now,
            }))
        },
        "pre_keys",
    )
}

fn load_sessions(conn: &Connection, our_jid: &str, now: i64) -> Vec<Session> {
    load_collection(
        conn,
        "SELECT their_id, session FROM whatsmeow_sessions WHERE our_jid = ?1",
        our_jid,
        |row| {
            let their_id: String = row.get(0)?;
            let session_data: Vec<u8> = row.get(1)?;
            if session_data.is_empty() {
                return Ok(None);
            }
            let (their_jid, their_device_id) = parse_signal_address(&their_id);
            Ok(Some(Session {
                id: None,
                device_id: 0,
                their_jid,
                their_device_id,
                session_data,
                created_at: now,
                updated_at: now,
            }))
        },
        "sessions",
    )
}

fn load_sender_keys(conn: &Connection, our_jid: &str, now: i64) -> Vec<SenderKey> {
    load_collection(
        conn,
        "SELECT chat_id, sender_id, sender_key FROM whatsmeow_sender_keys WHERE our_jid = ?1",
        our_jid,
        |row| {
            let sender_key: Vec<u8> = row.get(2)?;
            if sender_key.is_empty() {
                return Ok(None);
            }
            Ok(Some(SenderKey {
                id: None,
                device_id: 0,
                group_jid: row.get(0)?,
                participant_jid: row.get(1)?,
                sender_key_data: sender_key,
                created_at: now,
                updated_at: now,
            }))
        },
        "sender_keys",
    )
}

fn load_app_state_sync_keys(conn: &Connection, jid: &str, now: i64) -> Vec<AppStateKey> {
    load_collection(conn,
        "SELECT key_id, key_data, timestamp, fingerprint FROM whatsmeow_app_state_sync_keys WHERE jid = ?1",
        jid,
        |row| Ok(Some(AppStateKey {
            id: None, device_id: 0,
            key_id: row.get(0)?, key_data: row.get(1)?,
            timestamp: row.get(2)?, fingerprint: row.get(3)?, created_at: now,
        })),
        "app_state_sync_keys",
    )
}

fn load_app_state_versions(conn: &Connection, jid: &str, now: i64) -> Vec<AppStateVersion> {
    load_collection(
        conn,
        "SELECT name, version, hash FROM whatsmeow_app_state_version WHERE jid = ?1",
        jid,
        |row| {
            Ok(Some(AppStateVersion {
                id: None,
                device_id: 0,
                name: row.get(0)?,
                version: row.get(1)?,
                hash: row.get(2)?,
                state_data: None,
                created_at: now,
                updated_at: now,
            }))
        },
        "app_state_versions",
    )
}

fn load_contacts(conn: &Connection, our_jid: &str, now: i64) -> Vec<Contact> {
    load_collection(conn,
        "SELECT their_jid, first_name, full_name, push_name, business_name, redacted_phone FROM whatsmeow_contacts WHERE our_jid = ?1",
        our_jid,
        |row| Ok(Some(Contact {
            id: None, device_id: 0,
            their_jid: row.get(0)?,
            first_name: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
            full_name: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            push_name: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
            business_name: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
            redacted_phone: row.get(5)?,
            created_at: now, updated_at: now,
        })),
        "contacts",
    )
}

fn load_chat_settings(conn: &Connection, our_jid: &str, now: i64) -> Vec<ChatSettings> {
    load_collection(conn,
        "SELECT chat_jid, muted_until, pinned, archived FROM whatsmeow_chat_settings WHERE our_jid = ?1",
        our_jid,
        |row| Ok(Some(ChatSettings {
            id: None, device_id: 0,
            chat_jid: row.get(0)?, muted_until: row.get(1)?,
            pinned: row.get(2)?, archived: row.get(3)?,
            created_at: now, updated_at: now,
        })),
        "chat_settings",
    )
}

fn load_message_secrets(conn: &Connection, our_jid: &str, now: i64) -> Vec<MessageSecret> {
    load_collection(conn,
        "SELECT chat_jid, sender_jid, message_id, key FROM whatsmeow_message_secrets WHERE our_jid = ?1",
        our_jid,
        |row| Ok(Some(MessageSecret {
            id: None, device_id: 0,
            chat_jid: row.get(0)?, sender_jid: row.get(1)?,
            message_id: row.get(2)?, key_data: row.get(3)?, created_at: now,
        })),
        "message_secrets",
    )
}

fn load_privacy_tokens(conn: &Connection, our_jid: &str, now: i64) -> Vec<PrivacyToken> {
    load_collection(
        conn,
        "SELECT their_jid, token, timestamp FROM whatsmeow_privacy_tokens WHERE our_jid = ?1",
        our_jid,
        |row| {
            Ok(Some(PrivacyToken {
                id: None,
                device_id: 0,
                their_jid: row.get(0)?,
                token_data: row.get(1)?,
                timestamp: row.get(2)?,
                created_at: now,
            }))
        },
        "privacy_tokens",
    )
}

fn load_lid_mappings(conn: &Connection) -> Vec<LidMapping> {
    let now = crate::parsers::now();
    load_collection_no_param(
        conn,
        "SELECT lid, pn FROM whatsmeow_lid_map",
        |row| {
            Ok(Some(LidMapping {
                id: None,
                lid: row.get(0)?,
                phone_number: row.get(1)?,
                learning_source: "whatsmeow".to_string(),
                created_at: now,
                updated_at: now,
            }))
        },
        "lid_mappings",
    )
}

// ---- Export helpers ----

fn write_device(conn: &Connection, device: &Device) -> Result<()> {
    // Whatsmeow stores only the 32-byte private key for noise, identity, and signed pre-key.
    // Use the private key if available, otherwise fall back to public key.
    let noise_key = &device.noise_key_private;
    let identity_key = device
        .identity_key_private
        .as_ref()
        .unwrap_or(&device.identity_key_public);
    let signed_pre_key = device
        .signed_pre_key_private
        .as_ref()
        .unwrap_or(&device.signed_pre_key);

    // Decode adv_secret_key from base64 string to raw bytes
    let adv_key = device
        .adv_secret_key
        .as_ref()
        .and_then(|s| BASE64.decode(s).ok())
        .unwrap_or_default();

    let adv_details = device.account_bytes.as_deref().unwrap_or(&[]);
    let adv_account_sig = device.adv_account_sig.as_deref().unwrap_or(&[]);
    let adv_account_sig_key = device.adv_account_sig_key.as_deref().unwrap_or(&[]);
    let adv_device_sig = device.adv_device_sig.as_deref().unwrap_or(&[]);

    conn.execute(
        "INSERT OR REPLACE INTO whatsmeow_device (
            jid, lid, registration_id, noise_key, identity_key,
            signed_pre_key, signed_pre_key_id, signed_pre_key_sig,
            adv_key, adv_details, adv_account_sig, adv_account_sig_key, adv_device_sig,
            platform, business_name, push_name
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        rusqlite::params![
            device.jid,
            device.lid,
            device.registration_id,
            noise_key,
            identity_key,
            signed_pre_key,
            device.signed_pre_key_id,
            device.signed_pre_key_signature,
            adv_key,
            adv_details,
            adv_account_sig,
            adv_account_sig_key,
            adv_device_sig,
            device.platform,
            device.business_name,
            device.push_name,
        ],
    )?;

    Ok(())
}

fn write_identity_keys(conn: &Connection, our_jid: &str, keys: &[IdentityKey]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_identity_keys (our_jid, their_id, identity) VALUES (?1, ?2, ?3)",
        keys, |stmt, k| stmt.execute(rusqlite::params![our_jid, k.their_jid, k.identity_key]))
}

fn write_pre_keys(conn: &Connection, jid: &str, keys: &[PreKey]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_pre_keys (jid, key_id, key, uploaded) VALUES (?1, ?2, ?3, ?4)",
        keys, |stmt, k| stmt.execute(rusqlite::params![jid, k.key_id, k.key_data, k.uploaded]))
}

fn write_sessions(conn: &Connection, our_jid: &str, sessions: &[Session]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_sessions (our_jid, their_id, session) VALUES (?1, ?2, ?3)",
        sessions, |stmt, s| {
            let their_id = format_signal_address(&s.their_jid, s.their_device_id);
            stmt.execute(rusqlite::params![our_jid, their_id, s.session_data])
        })
}

fn write_sender_keys(conn: &Connection, our_jid: &str, keys: &[SenderKey]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_sender_keys (our_jid, chat_id, sender_id, sender_key) VALUES (?1, ?2, ?3, ?4)",
        keys, |stmt, k| stmt.execute(rusqlite::params![our_jid, k.group_jid, k.participant_jid, k.sender_key_data]))
}

fn write_app_state_sync_keys(conn: &Connection, jid: &str, keys: &[AppStateKey]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_app_state_sync_keys (jid, key_id, key_data, timestamp, fingerprint) VALUES (?1, ?2, ?3, ?4, ?5)",
        keys, |stmt, k| stmt.execute(rusqlite::params![jid, k.key_id, k.key_data, k.timestamp, k.fingerprint]))
}

fn write_app_state_versions(
    conn: &Connection,
    jid: &str,
    versions: &[AppStateVersion],
) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_app_state_version (jid, name, version, hash) VALUES (?1, ?2, ?3, ?4)",
        versions, |stmt, v| {
            // Whatsmeow requires hash to be 128 bytes; pad if needed
            let mut hash = v.hash.clone();
            hash.resize(128, 0);
            stmt.execute(rusqlite::params![jid, v.name, v.version, hash])
        })
}

fn write_contacts(conn: &Connection, our_jid: &str, contacts: &[Contact]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_contacts (our_jid, their_jid, first_name, full_name, push_name, business_name, redacted_phone) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        contacts, |stmt, c| stmt.execute(rusqlite::params![our_jid, c.their_jid, c.first_name, c.full_name, c.push_name, c.business_name, c.redacted_phone]))
}

fn write_chat_settings(conn: &Connection, our_jid: &str, settings: &[ChatSettings]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_chat_settings (our_jid, chat_jid, muted_until, pinned, archived) VALUES (?1, ?2, ?3, ?4, ?5)",
        settings, |stmt, s| stmt.execute(rusqlite::params![our_jid, s.chat_jid, s.muted_until, s.pinned, s.archived]))
}

fn write_message_secrets(
    conn: &Connection,
    our_jid: &str,
    secrets: &[MessageSecret],
) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_message_secrets (our_jid, chat_jid, sender_jid, message_id, key) VALUES (?1, ?2, ?3, ?4, ?5)",
        secrets, |stmt, s| stmt.execute(rusqlite::params![our_jid, s.chat_jid, s.sender_jid, s.message_id, s.key_data]))
}

fn write_privacy_tokens(conn: &Connection, our_jid: &str, tokens: &[PrivacyToken]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO whatsmeow_privacy_tokens (our_jid, their_jid, token, timestamp) VALUES (?1, ?2, ?3, ?4)",
        tokens, |stmt, t| stmt.execute(rusqlite::params![our_jid, t.their_jid, t.token_data, t.timestamp]))
}

fn write_lid_mappings(conn: &Connection, mappings: &[LidMapping]) -> Result<()> {
    write_collection(
        conn,
        "INSERT OR REPLACE INTO whatsmeow_lid_map (lid, pn) VALUES (?1, ?2)",
        mappings,
        |stmt, m| stmt.execute(rusqlite::params![m.lid, m.phone_number]),
    )
}

// ---- Utility functions ----

/// Parse a Signal protocol address like "user@server:device_id"
fn parse_signal_address(address: &str) -> (String, u32) {
    if let Some(idx) = address.rfind(':') {
        let jid = address[..idx].to_string();
        let device_id = address[idx + 1..].parse().unwrap_or(0);
        (jid, device_id)
    } else {
        (address.to_string(), 0)
    }
}

/// Format a Signal protocol address from jid + device_id
fn format_signal_address(jid: &str, device_id: u32) -> String {
    if device_id > 0 {
        format!("{}:{}", jid, device_id)
    } else {
        jid.to_string()
    }
}

/// Return Some(blob) if non-empty, None otherwise
fn non_empty_blob(blob: Vec<u8>) -> Option<Vec<u8>> {
    if blob.is_empty() {
        None
    } else {
        Some(blob)
    }
}
