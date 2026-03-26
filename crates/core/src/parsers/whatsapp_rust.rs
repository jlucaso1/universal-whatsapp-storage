use rusqlite::Connection;
use std::path::Path;
use tracing::info;

use super::sql_helpers::{load_collection, write_collection};
use crate::model::*;
use crate::validators::CryptoValidator;
use crate::{Result, StorageError};

/// Import a whatsapp-rust SQLite database into a CanonicalSession.
///
/// whatsapp-rust stores key pairs as 64-byte BLOBs: [32 private | 32 public].
/// Multi-account support uses a `device_id` column; we import the first device found.
pub fn import_whatsapp_rust_db<P: AsRef<Path>>(path: P) -> Result<CanonicalSession> {
    let conn = Connection::open(path.as_ref())?;
    info!("Importing whatsapp-rust database from {:?}", path.as_ref());

    let device_id = find_device_id(&conn)?;
    let device = load_device(&conn, device_id)?;

    let now = crate::parsers::now();

    let identity_keys = load_identities(&conn, device_id, now);
    let pre_keys = load_prekeys(&conn, device_id, now);
    let sessions = load_sessions(&conn, device_id, now);
    let sender_keys = load_sender_keys(&conn, device_id, now);
    let app_state_keys = load_app_state_keys(&conn, device_id, now);
    let app_state_versions = load_app_state_versions(&conn, device_id, now);
    let lid_mappings = load_lid_mappings(&conn, device_id);
    let tc_tokens = load_tc_tokens(&conn, device_id);

    info!(
        "Imported whatsapp-rust: device={}, identities={}, pre_keys={}, sessions={}, sender_keys={}, app_state_keys={}, lid_mappings={}, tc_tokens={}",
        device.jid,
        identity_keys.len(), pre_keys.len(), sessions.len(), sender_keys.len(),
        app_state_keys.len(), lid_mappings.len(), tc_tokens.len()
    );

    let mut session = CanonicalSession::new(device);
    session.identity_keys = identity_keys;
    session.pre_keys = pre_keys;
    session.sessions = sessions;
    session.sender_keys = sender_keys;
    session.app_state_keys = app_state_keys;
    session.app_state_versions = app_state_versions;
    session.lid_mappings = lid_mappings;
    session.tc_tokens = tc_tokens;
    Ok(session)
}

/// Export a CanonicalSession to a whatsapp-rust SQLite database.
pub fn export_to_whatsapp_rust<P: AsRef<Path>>(session: &CanonicalSession, path: P) -> Result<()> {
    let path = path.as_ref();
    info!("Exporting to whatsapp-rust database at {:?}", path);

    let conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
    create_schema(&conn)?;

    let device_id = write_device(&conn, &session.device)?;

    write_identities(&conn, device_id, &session.identity_keys)?;
    write_prekeys(&conn, device_id, &session.pre_keys)?;
    write_sessions(&conn, device_id, &session.sessions)?;
    write_sender_keys(&conn, device_id, &session.sender_keys)?;
    write_app_state_keys(&conn, device_id, &session.app_state_keys)?;
    write_app_state_versions(&conn, device_id, &session.app_state_versions)?;
    write_lid_mappings(&conn, device_id, &session.lid_mappings)?;
    write_tc_tokens(&conn, device_id, &session.tc_tokens)?;

    info!("Exported whatsapp-rust database");
    Ok(())
}

// ---- Schema ----

fn create_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            lid TEXT NOT NULL,
            pn TEXT NOT NULL,
            registration_id INTEGER NOT NULL,
            noise_key BLOB NOT NULL,
            identity_key BLOB NOT NULL,
            signed_pre_key BLOB NOT NULL,
            signed_pre_key_id INTEGER NOT NULL,
            signed_pre_key_signature BLOB NOT NULL,
            adv_secret_key BLOB NOT NULL,
            account BLOB,
            push_name TEXT NOT NULL DEFAULT '',
            app_version_primary INTEGER NOT NULL DEFAULT 0,
            app_version_secondary INTEGER NOT NULL DEFAULT 0,
            app_version_tertiary BIGINT NOT NULL DEFAULT 0,
            app_version_last_fetched_ms BIGINT NOT NULL DEFAULT 0,
            edge_routing_info BLOB,
            props_hash TEXT,
            next_pre_key_id INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS identities (
            address TEXT NOT NULL,
            key BLOB NOT NULL,
            device_id INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (address, device_id)
        );
        CREATE TABLE IF NOT EXISTS prekeys (
            id INTEGER NOT NULL,
            key BLOB NOT NULL,
            uploaded BOOLEAN NOT NULL DEFAULT FALSE,
            device_id INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (id, device_id)
        );
        CREATE TABLE IF NOT EXISTS sessions (
            address TEXT NOT NULL,
            record BLOB NOT NULL,
            device_id INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (address, device_id)
        );
        CREATE TABLE IF NOT EXISTS sender_keys (
            address TEXT NOT NULL,
            record BLOB NOT NULL,
            device_id INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (address, device_id)
        );
        CREATE TABLE IF NOT EXISTS signed_prekeys (
            id INTEGER NOT NULL,
            record BLOB NOT NULL,
            device_id INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (id, device_id)
        );
        CREATE TABLE IF NOT EXISTS app_state_keys (
            key_id BLOB NOT NULL,
            key_data BLOB NOT NULL,
            device_id INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (key_id, device_id)
        );
        CREATE TABLE IF NOT EXISTS app_state_versions (
            name TEXT NOT NULL,
            state_data BLOB NOT NULL,
            device_id INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (name, device_id)
        );
        CREATE TABLE IF NOT EXISTS lid_pn_mapping (
            lid TEXT NOT NULL,
            phone_number TEXT NOT NULL,
            created_at BIGINT NOT NULL,
            learning_source TEXT NOT NULL,
            updated_at BIGINT NOT NULL,
            device_id INTEGER NOT NULL,
            PRIMARY KEY (lid, device_id)
        );
        CREATE TABLE IF NOT EXISTS tc_tokens (
            jid TEXT NOT NULL,
            token BLOB NOT NULL,
            token_timestamp BIGINT NOT NULL,
            sender_timestamp BIGINT,
            device_id INTEGER NOT NULL DEFAULT 1,
            updated_at BIGINT NOT NULL DEFAULT (strftime('%s', 'now')),
            PRIMARY KEY (jid, device_id)
        );",
    )?;
    Ok(())
}

// ---- Import helpers ----

fn find_device_id(conn: &Connection) -> Result<i32> {
    conn.query_row("SELECT id FROM device LIMIT 1", [], |row| row.get(0))
        .map_err(|_| StorageError::NotFound("No device found in whatsapp-rust database".into()))
}

/// Deserialize a 64-byte keypair BLOB into (private[32], public[32]).
fn split_keypair(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if blob.len() != 64 {
        return Err(StorageError::Parse(format!(
            "Invalid KeyPair BLOB length: {} (expected 64)",
            blob.len()
        )));
    }
    Ok((blob[0..32].to_vec(), blob[32..64].to_vec()))
}

/// Serialize (private[32], public[32]) into a 64-byte BLOB.
fn merge_keypair(private: &[u8], public: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(if private.len() == 32 {
        private
    } else {
        &[0u8; 32]
    });
    out.extend_from_slice(if public.len() == 32 {
        public
    } else {
        &[0u8; 32]
    });
    out
}

fn load_device(conn: &Connection, device_id: i32) -> Result<Device> {
    let mut stmt = conn.prepare(
        "SELECT id, lid, pn, registration_id, noise_key, identity_key,
                signed_pre_key, signed_pre_key_id, signed_pre_key_signature,
                adv_secret_key, account, push_name,
                edge_routing_info, props_hash, next_pre_key_id
         FROM device WHERE id = ?1",
    )?;

    stmt.query_row([device_id], |row| {
        let _id: i32 = row.get("id")?;
        let lid_str: String = row.get("lid")?;
        let pn_str: String = row.get("pn")?;
        let registration_id: i32 = row.get("registration_id")?;
        let noise_key_blob: Vec<u8> = row.get("noise_key")?;
        let identity_key_blob: Vec<u8> = row.get("identity_key")?;
        let signed_pre_key_blob: Vec<u8> = row.get("signed_pre_key")?;
        let signed_pre_key_id: i32 = row.get("signed_pre_key_id")?;
        let signed_pre_key_signature: Vec<u8> = row.get("signed_pre_key_signature")?;
        let adv_secret_key_blob: Vec<u8> = row.get("adv_secret_key")?;
        let account_bytes: Option<Vec<u8>> = row.get("account")?;
        let push_name: String = row.get("push_name")?;
        let edge_routing_info: Option<Vec<u8>> = row.get("edge_routing_info")?;
        let props_hash: Option<String> = row.get("props_hash")?;
        let next_pre_key_id: i32 = row.get("next_pre_key_id")?;

        Ok((
            lid_str,
            pn_str,
            registration_id,
            noise_key_blob,
            identity_key_blob,
            signed_pre_key_blob,
            signed_pre_key_id,
            signed_pre_key_signature,
            adv_secret_key_blob,
            account_bytes,
            push_name,
            edge_routing_info,
            props_hash,
            next_pre_key_id,
        ))
    })
    .map_err(StorageError::Database)
    .and_then(
        |(
            lid_str,
            pn_str,
            registration_id,
            noise_key_blob,
            identity_key_blob,
            signed_pre_key_blob,
            signed_pre_key_id,
            signed_pre_key_signature,
            adv_secret_key_blob,
            account_bytes,
            push_name,
            edge_routing_info,
            props_hash,
            next_pre_key_id,
        )| {
            let (noise_priv, noise_pub) = split_keypair(&noise_key_blob)?;
            let (identity_priv, identity_pub) = split_keypair(&identity_key_blob)?;
            let (spk_priv, spk_pub) = split_keypair(&signed_pre_key_blob)?;

            // Build JID: prefer pn (phone number JID), fallback to lid
            let jid = if !pn_str.is_empty() {
                pn_str.clone()
            } else if !lid_str.is_empty() {
                lid_str.clone()
            } else {
                format!("{}@s.whatsapp.net", registration_id)
            };

            let lid = if !lid_str.is_empty() {
                Some(lid_str)
            } else {
                None
            };
            let phone_number = if !pn_str.is_empty() {
                // pn is stored as a full JID like "5511999@s.whatsapp.net"
                // Extract just the user part for phone_number field
                Some(pn_str.split('@').next().unwrap_or(&pn_str).to_string())
            } else {
                None
            };

            // adv_secret_key is stored as raw 32 bytes, encode as base64 for canonical model
            let adv_secret_key = if adv_secret_key_blob.len() == 32 {
                use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
                Some(BASE64.encode(&adv_secret_key_blob))
            } else {
                None
            };

            // Parse AdvSignedDeviceIdentity protobuf fields from account blob
            // Proto fields: 1=details, 2=accountSignatureKey, 3=accountSignature, 4=deviceSignature
            let (account_details, adv_account_sig_key, adv_account_sig, adv_device_sig) =
                match &account_bytes {
                    Some(blob) => parse_adv_identity_proto(blob),
                    None => (None, None, None, None),
                };

            let now = crate::parsers::now();

            Ok(Device {
                id: None,
                jid,
                lid,
                phone_number,
                registration_id: registration_id as u32,
                noise_key_public: noise_pub,
                noise_key_private: noise_priv,
                identity_key_public: identity_pub,
                identity_key_private: Some(identity_priv),
                signed_pre_key: spk_pub,
                signed_pre_key_id: signed_pre_key_id as u32,
                signed_pre_key_signature,
                signed_pre_key_private: Some(spk_priv),
                pre_key_id_offset: 0,
                next_pre_key_id: next_pre_key_id as u32,
                adv_secret_key,
                adv_account_sig_key,
                adv_account_sig,
                adv_device_sig,
                account_bytes: account_details.or(account_bytes),
                platform: "rust".to_string(),
                business_name: String::new(),
                push_name,
                edge_routing_info,
                props_hash,
                created_at: now,
                updated_at: now,
            })
        },
    )
}

fn load_identities(conn: &Connection, device_id: i32, now: i64) -> Vec<IdentityKey> {
    load_collection(
        conn,
        "SELECT address, key FROM identities WHERE device_id = ?1",
        device_id,
        |row| {
            let address: String = row.get(0)?;
            let key: Vec<u8> = row.get(1)?;
            let key = CryptoValidator::strip_signal_prefix(&key);
            Ok(CryptoValidator::validate_identity_key(&key)
                .ok()
                .map(|key| IdentityKey {
                    id: None,
                    device_id: 0,
                    their_jid: address,
                    their_lid: None,
                    identity_key: key,
                    created_at: now,
                }))
        },
        "identity_keys",
    )
}

fn load_prekeys(conn: &Connection, device_id: i32, now: i64) -> Vec<PreKey> {
    load_collection(
        conn,
        "SELECT id, key, uploaded FROM prekeys WHERE device_id = ?1",
        device_id,
        |row| {
            Ok(Some(PreKey {
                id: None,
                device_id: 0,
                key_id: row.get::<_, i32>(0)? as u32,
                key_data: row.get(1)?,
                uploaded: row.get(2)?,
                created_at: now,
            }))
        },
        "pre_keys",
    )
}

fn load_sessions(conn: &Connection, device_id: i32, now: i64) -> Vec<Session> {
    load_collection(
        conn,
        "SELECT address, record FROM sessions WHERE device_id = ?1",
        device_id,
        |row| {
            let address: String = row.get(0)?;
            let (their_jid, their_device_id) = parse_signal_address(&address);
            Ok(Some(Session {
                id: None,
                device_id: 0,
                their_jid,
                their_device_id,
                session_data: row.get(1)?,
                created_at: now,
                updated_at: now,
            }))
        },
        "sessions",
    )
}

fn load_sender_keys(conn: &Connection, device_id: i32, now: i64) -> Vec<SenderKey> {
    load_collection(
        conn,
        "SELECT address, record FROM sender_keys WHERE device_id = ?1",
        device_id,
        |row| {
            let address: String = row.get(0)?;
            let (group_jid, participant_jid) = split_sender_key_address(&address);
            Ok(Some(SenderKey {
                id: None,
                device_id: 0,
                group_jid,
                participant_jid,
                sender_key_data: row.get(1)?,
                created_at: now,
                updated_at: now,
            }))
        },
        "sender_keys",
    )
}

fn load_app_state_keys(conn: &Connection, device_id: i32, now: i64) -> Vec<AppStateKey> {
    load_collection(
        conn,
        "SELECT key_id, key_data FROM app_state_keys WHERE device_id = ?1",
        device_id,
        |row| {
            Ok(Some(AppStateKey {
                id: None,
                device_id: 0,
                key_id: row.get(0)?,
                key_data: row.get(1)?,
                timestamp: now,
                fingerprint: vec![],
                created_at: now,
            }))
        },
        "app_state_keys",
    )
}

fn load_app_state_versions(conn: &Connection, device_id: i32, now: i64) -> Vec<AppStateVersion> {
    load_collection(
        conn,
        "SELECT name, state_data FROM app_state_versions WHERE device_id = ?1",
        device_id,
        |row| {
            Ok(Some(AppStateVersion {
                id: None,
                device_id: 0,
                name: row.get(0)?,
                version: 0,
                hash: vec![],
                state_data: Some(row.get(1)?),
                created_at: now,
                updated_at: now,
            }))
        },
        "app_state_versions",
    )
}

fn load_lid_mappings(conn: &Connection, device_id: i32) -> Vec<LidMapping> {
    load_collection(conn,
        "SELECT lid, phone_number, learning_source, created_at, updated_at FROM lid_pn_mapping WHERE device_id = ?1",
        device_id,
        |row| Ok(Some(LidMapping {
            id: None, lid: row.get(0)?, phone_number: row.get(1)?,
            learning_source: row.get(2)?, created_at: row.get(3)?, updated_at: row.get(4)?,
        })),
        "lid_mappings",
    )
}

fn load_tc_tokens(conn: &Connection, device_id: i32) -> Vec<TcToken> {
    load_collection(conn,
        "SELECT jid, token, token_timestamp, sender_timestamp, updated_at FROM tc_tokens WHERE device_id = ?1",
        device_id,
        |row| Ok(Some(TcToken {
            id: None, device_id: 0,
            jid: row.get(0)?, token_data: row.get(1)?,
            token_timestamp: row.get(2)?, sender_timestamp: row.get(3)?, updated_at: row.get(4)?,
        })),
        "tc_tokens",
    )
}

type AdvIdentityFields = (
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

/// Minimal protobuf parser for AdvSignedDeviceIdentity.
/// Extracts field 1 (details), 2 (accountSignatureKey), 3 (accountSignature), 4 (deviceSignature).
fn parse_adv_identity_proto(data: &[u8]) -> AdvIdentityFields {
    let mut details = None;
    let mut sig_key = None;
    let mut sig = None;
    let mut device_sig = None;

    let mut pos = 0;
    while pos < data.len() {
        // Read varint tag
        let (tag, new_pos) = match read_varint(data, pos) {
            Some(v) => v,
            None => break,
        };
        pos = new_pos;

        let field_number = tag >> 3;
        let wire_type = tag & 0x07;

        if wire_type == 2 {
            // Length-delimited
            let (len, new_pos) = match read_varint(data, pos) {
                Some(v) => v,
                None => break,
            };
            pos = new_pos;
            let len = len as usize;
            if pos + len > data.len() {
                break;
            }
            let value = data[pos..pos + len].to_vec();
            pos += len;

            match field_number {
                1 => details = Some(value),
                2 => sig_key = Some(value),
                3 => sig = Some(value),
                4 => device_sig = Some(value),
                _ => {} // skip unknown fields
            }
        } else if wire_type == 0 {
            // Varint — skip
            let (_, new_pos) = match read_varint(data, pos) {
                Some(v) => v,
                None => break,
            };
            pos = new_pos;
        } else {
            break; // unsupported wire type
        }
    }

    (details, sig_key, sig, device_sig)
}

/// Encode AdvSignedDeviceIdentity back to protobuf.
fn encode_adv_identity_proto(
    details: Option<&[u8]>,
    sig_key: Option<&[u8]>,
    sig: Option<&[u8]>,
    device_sig: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(d) = details {
        write_proto_bytes(&mut out, 1, d);
    }
    if let Some(k) = sig_key {
        write_proto_bytes(&mut out, 2, k);
    }
    if let Some(s) = sig {
        write_proto_bytes(&mut out, 3, s);
    }
    if let Some(d) = device_sig {
        write_proto_bytes(&mut out, 4, d);
    }
    out
}

fn write_proto_bytes(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    write_varint(out, (field << 3) | 2);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn read_varint(data: &[u8], start: usize) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift = 0;
    let mut pos = start;
    loop {
        if pos >= data.len() {
            return None;
        }
        let byte = data[pos];
        pos += 1;
        result |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some((result, pos));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        } else {
            out.push(byte | 0x80);
        }
    }
}

/// Parse a Signal protocol address like "user:device@server.ad"
/// e.g. "156535032389744:7@lid.0" → ("156535032389744@lid", 7)
///      "236395184570386@lid.0"   → ("236395184570386@lid", 0)
fn parse_signal_address(address: &str) -> (String, u32) {
    // The address stores the full Signal address as-is.
    // For canonical model, store it unchanged to preserve fidelity.
    // Only split if we need jid + device_id separately.
    //
    // Format: "user_part:device_id@server.agent_device"
    // The colon is only the device separator if it appears before the @
    if let Some(at_pos) = address.find('@') {
        let before_at = &address[..at_pos];
        if let Some(colon_pos) = before_at.rfind(':') {
            let user = &before_at[..colon_pos];
            let device_str = &before_at[colon_pos + 1..];
            let server = &address[at_pos..]; // includes @
                                             // Strip agent device suffix (.0, .1, etc.) from server for the JID
            let jid_server = server.split('.').next().unwrap_or(server);
            let device_id = device_str.parse().unwrap_or(0);
            return (format!("{}{}", user, jid_server), device_id);
        }
        // No colon before @ — device 0
        let jid_server = address.split('.').next().unwrap_or(address);
        return (jid_server.to_string(), 0);
    }
    // No @ at all — store as-is
    (address.to_string(), 0)
}

/// Format a Signal protocol address from jid + device_id
fn format_signal_address(jid: &str, device_id: u32) -> String {
    // Reconstruct the Signal address format: "user:device@server.0"
    if let Some(at_pos) = jid.find('@') {
        let user = &jid[..at_pos];
        let server = &jid[at_pos + 1..];
        if device_id > 0 {
            format!("{}:{}@{}.0", user, device_id, server)
        } else {
            format!("{}@{}.0", user, server)
        }
    } else if device_id > 0 {
        format!("{}:{}", jid, device_id)
    } else {
        jid.to_string()
    }
}

/// Split a sender key address: "group_jid:participant_address"
/// e.g. "120363422440423956@g.us:156535032389744:7@lid.0"
///   → ("120363422440423956@g.us", "156535032389744:7@lid.0")
fn split_sender_key_address(address: &str) -> (String, String) {
    // Find the end of the group JID (after @g.us or @s.whatsapp.net)
    for suffix in &["@g.us:", "@s.whatsapp.net:", "@lid:"] {
        if let Some(idx) = address.find(suffix) {
            let split_at = idx + suffix.len() - 1; // position of the ':'
            return (
                address[..split_at].to_string(),
                address[split_at + 1..].to_string(),
            );
        }
    }
    // Fallback: try :: separator (our export format)
    if let Some(idx) = address.find("::") {
        return (address[..idx].to_string(), address[idx + 2..].to_string());
    }
    (address.to_string(), String::new())
}

// ---- Export helpers ----

fn write_device(conn: &Connection, device: &Device) -> Result<i32> {
    let noise_key = merge_keypair(&device.noise_key_private, &device.noise_key_public);
    let identity_key = merge_keypair(
        device.identity_key_private.as_deref().unwrap_or(&[0u8; 32]),
        &device.identity_key_public,
    );
    let signed_pre_key = merge_keypair(
        device
            .signed_pre_key_private
            .as_deref()
            .unwrap_or(&[0u8; 32]),
        &device.signed_pre_key,
    );

    // Decode adv_secret_key from base64 string to raw bytes
    let adv_secret_key = device
        .adv_secret_key
        .as_ref()
        .and_then(|s| {
            use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
            BASE64.decode(s).ok()
        })
        .unwrap_or_else(|| vec![0u8; 32]);

    // Re-encode account protobuf from individual fields
    let account_blob: Option<Vec<u8>> = if device.account_bytes.is_some()
        || device.adv_account_sig_key.is_some()
        || device.adv_account_sig.is_some()
        || device.adv_device_sig.is_some()
    {
        Some(encode_adv_identity_proto(
            device.account_bytes.as_deref(),
            device.adv_account_sig_key.as_deref(),
            device.adv_account_sig.as_deref(),
            device.adv_device_sig.as_deref(),
        ))
    } else {
        None
    };

    // pn: phone-number JID (prefer phone_number field, fallback to device.jid)
    let pn = device
        .phone_number
        .as_ref()
        .filter(|p| !p.is_empty())
        .map(|p| {
            if p.contains('@') {
                p.clone()
            } else {
                format!("{}@s.whatsapp.net", p)
            }
        })
        .unwrap_or_else(|| device.jid.clone());
    let lid = device.lid.as_deref().unwrap_or("");

    conn.execute(
        "INSERT INTO device (lid, pn, registration_id, noise_key, identity_key,
            signed_pre_key, signed_pre_key_id, signed_pre_key_signature,
            adv_secret_key, account, push_name, edge_routing_info, props_hash, next_pre_key_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        rusqlite::params![
            lid,
            pn,
            device.registration_id,
            noise_key,
            identity_key,
            signed_pre_key,
            device.signed_pre_key_id,
            device.signed_pre_key_signature,
            adv_secret_key,
            account_blob,
            device.push_name,
            device.edge_routing_info,
            device.props_hash,
            device.next_pre_key_id,
        ],
    )?;

    Ok(conn.last_insert_rowid() as i32)
}

fn write_identities(conn: &Connection, device_id: i32, keys: &[IdentityKey]) -> Result<()> {
    write_collection(
        conn,
        "INSERT OR REPLACE INTO identities (address, key, device_id) VALUES (?1, ?2, ?3)",
        keys,
        |stmt, k| stmt.execute(rusqlite::params![k.their_jid, k.identity_key, device_id]),
    )
}

fn write_prekeys(conn: &Connection, device_id: i32, keys: &[PreKey]) -> Result<()> {
    write_collection(
        conn,
        "INSERT OR REPLACE INTO prekeys (id, key, uploaded, device_id) VALUES (?1, ?2, ?3, ?4)",
        keys,
        |stmt, k| {
            stmt.execute(rusqlite::params![
                k.key_id, k.key_data, k.uploaded, device_id
            ])
        },
    )
}

fn write_sessions(conn: &Connection, device_id: i32, sessions: &[Session]) -> Result<()> {
    write_collection(
        conn,
        "INSERT OR REPLACE INTO sessions (address, record, device_id) VALUES (?1, ?2, ?3)",
        sessions,
        |stmt, s| {
            let address = format_signal_address(&s.their_jid, s.their_device_id);
            stmt.execute(rusqlite::params![address, s.session_data, device_id])
        },
    )
}

fn write_sender_keys(conn: &Connection, device_id: i32, keys: &[SenderKey]) -> Result<()> {
    write_collection(
        conn,
        "INSERT OR REPLACE INTO sender_keys (address, record, device_id) VALUES (?1, ?2, ?3)",
        keys,
        |stmt, k| {
            let address = if k.participant_jid.is_empty() {
                k.group_jid.clone()
            } else {
                format!("{}:{}", k.group_jid, k.participant_jid)
            };
            stmt.execute(rusqlite::params![address, k.sender_key_data, device_id])
        },
    )
}

fn write_app_state_keys(conn: &Connection, device_id: i32, keys: &[AppStateKey]) -> Result<()> {
    write_collection(
        conn,
        "INSERT OR REPLACE INTO app_state_keys (key_id, key_data, device_id) VALUES (?1, ?2, ?3)",
        keys,
        |stmt, k| stmt.execute(rusqlite::params![k.key_id, k.key_data, device_id]),
    )
}

fn write_app_state_versions(
    conn: &Connection,
    device_id: i32,
    versions: &[AppStateVersion],
) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO app_state_versions (name, state_data, device_id) VALUES (?1, ?2, ?3)",
        versions, |stmt, v| {
            let state_data = v.state_data.as_deref().unwrap_or(&[]);
            stmt.execute(rusqlite::params![v.name, state_data, device_id])
        })
}

fn write_lid_mappings(conn: &Connection, device_id: i32, mappings: &[LidMapping]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO lid_pn_mapping (lid, phone_number, created_at, learning_source, updated_at, device_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        mappings, |stmt, m| stmt.execute(rusqlite::params![m.lid, m.phone_number, m.created_at, m.learning_source, m.updated_at, device_id]))
}

fn write_tc_tokens(conn: &Connection, device_id: i32, tokens: &[TcToken]) -> Result<()> {
    write_collection(conn,
        "INSERT OR REPLACE INTO tc_tokens (jid, token, token_timestamp, sender_timestamp, device_id, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        tokens, |stmt, t| stmt.execute(rusqlite::params![t.jid, t.token_data, t.token_timestamp, t.sender_timestamp, device_id, t.updated_at]))
}
