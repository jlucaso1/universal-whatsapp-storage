use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::Value;
use std::path::Path;
use tracing::debug;

use crate::model::*;
use crate::validators::CryptoValidator;
use crate::{Result, StorageError};

fn extract_buffer_from_value(value: &Value) -> Option<Vec<u8>> {
    if let Some(t) = value.get("t").and_then(|v| v.as_str()) {
        match t {
            "buf" => {
                if let Some(v) = value.get("v").and_then(|v| v.as_str()) {
                    return BASE64.decode(v).ok();
                }
            }
            "ck" => {
                if let Some(v) = value.get("v").and_then(|v| v.as_str()) {
                    return BASE64.decode(v).ok();
                }
            }
            _ => {}
        }
    }
    None
}

fn get_object_field<'a>(obj: &'a Value, key: &str) -> Option<&'a Value> {
    if let Some(t) = obj.get("t").and_then(|v| v.as_str()) {
        if t == "obj" {
            return obj.get("v").and_then(|v| v.get(key));
        }
    }
    obj.get(key)
}

fn get_string_field_value(obj: &Value) -> Option<String> {
    if let Some(t) = obj.get("t").and_then(|v| v.as_str()) {
        match t {
            "s" => return obj.get("v").and_then(|v| v.as_str()).map(|s| s.to_string()),
            _ => {}
        }
    }
    None
}

fn get_number_field_value(obj: &Value) -> Option<f64> {
    if let Some(t) = obj.get("t").and_then(|v| v.as_str()) {
        match t {
            "n" => return obj.get("v").and_then(|v| v.as_f64()),
            _ => {}
        }
    }
    None
}

fn get_nested_field<'a>(obj: &'a Value, key_path: &[&str]) -> Option<&'a Value> {
    let mut current = obj;
    for key in key_path {
        current = get_object_field(current, key)?;
    }
    Some(current)
}

pub fn import_sigilo_session<P: AsRef<Path>>(session_dir: P) -> Result<CanonicalSession> {
    let session_dir = session_dir.as_ref();
    tracing::info!("Importing sigilo session from {:?}", session_dir);

    let signal_storage_path = session_dir.join("signal-storage.json");
    if !signal_storage_path.exists() {
        return Err(StorageError::NotFound(
            "signal-storage.json not found".to_string(),
        ));
    }

    let signal_content = std::fs::read_to_string(&signal_storage_path)?;
    let signal_json: Value = serde_json::from_str(&signal_content)
        .map_err(|e| StorageError::Parse(format!("Failed to parse signal-storage.json: {}", e)))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let device = parse_device_from_signal_storage(&signal_json, session_dir, now)?;
    let pre_keys = parse_pre_keys_from_signal_storage(&signal_json, now)?;
    let sessions = parse_sessions_from_signal_storage(&signal_json, now)?;
    let sender_keys = parse_sender_keys_from_signal_storage(&signal_json, now)?;
    let app_state_keys = parse_app_state_keys_from_signal_storage(&signal_json, now)?;
    let identity_keys = parse_identity_keys_from_signal_storage(&signal_json, now)?;

    tracing::info!(
        "Imported sigilo session: device={}, pre_keys={}, sessions={}, sender_keys={}",
        device.jid,
        pre_keys.len(),
        sessions.len(),
        sender_keys.len()
    );

    Ok(CanonicalSession {
        device,
        identity_keys,
        pre_keys,
        sessions,
        sender_keys,
        app_state_keys,
        app_state_versions: Vec::new(),
        lid_mappings: Vec::new(),
        privacy_tokens: Vec::new(),
        message_secrets: Vec::new(),
        tc_tokens: Vec::new(),
        contacts: Vec::new(),
        chat_settings: Vec::new(),
        paired_devices: Vec::new(),
    })
}

fn parse_jid_from_session_dir(
    session_dir: &Path,
    fallback_registration_id: u32,
) -> (String, Option<String>) {
    let localstorage_path = session_dir.join("localstorage.json");
    let model_storage_path = session_dir.join("model-storage.json");

    let mut lid: Option<String> = None;
    let mut phone_number: Option<String> = None;

    // Try to read from localStorage
    if localstorage_path.exists() {
        if let Ok(content) = std::fs::read_to_string(&localstorage_path) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) {
                // Check for LID
                if let Some(lid_val) = value.get("WALID").or_else(|| value.get("lid")) {
                    if let Some(s) = lid_val.as_str() {
                        let clean = s.trim_matches('"');
                        if !clean.is_empty() {
                            lid = Some(clean.to_string());
                        }
                    }
                }
                // Check for phone number
                if let Some(phone_val) = value.get("phone").or_else(|| value.get("WAPhone")) {
                    if let Some(s) = phone_val.as_str() {
                        let clean = s.trim_matches('"');
                        if !clean.is_empty() {
                            phone_number = Some(clean.to_string());
                        }
                    }
                }
            }
        }
    }

    // Try to read from model-storage (lid-pn-mapping)
    if model_storage_path.exists() && lid.is_none() && phone_number.is_none() {
        if let Ok(content) = std::fs::read_to_string(&model_storage_path) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(stores) = value.get("stores") {
                    if let Some(mappings) = stores.get("lid-pn-mapping").and_then(|v| v.as_array())
                    {
                        if let Some(first) = mappings.first() {
                            if let Some(v) = first.get("v") {
                                if let Some(obj) = v.get("v") {
                                    // Try to get LID first
                                    if let Some(lid_val) = obj.get("lid") {
                                        if let Some(s) = lid_val.as_str() {
                                            lid = Some(s.to_string());
                                        }
                                    }
                                    // Try to get phone number
                                    if let Some(pn_val) = obj.get("pn") {
                                        if let Some(s) = pn_val.as_str() {
                                            phone_number = Some(s.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Determine JID format
    // Modern WhatsApp uses LID format: {lid}@lid
    // Older accounts use phone: {phone}@s.whatsapp.net
    let jid = if let Some(ref lid_val) = lid {
        format!("{}@lid", lid_val)
    } else if let Some(ref pn) = phone_number {
        format!("{}@s.whatsapp.net", pn)
    } else {
        // Fallback using registration ID
        format!("{}@s.whatsapp.net", fallback_registration_id)
    };

    (jid, lid)
}

fn parse_device_from_signal_storage(root: &Value, session_dir: &Path, now: i64) -> Result<Device> {
    let mut noise_public = vec![0u8; 32];
    let mut noise_private = vec![0u8; 32];
    let mut identity_public = vec![0u8; 32];
    let mut signed_pre_key_data = vec![0u8; 32];
    let mut signed_pre_key_signature = vec![0u8; 64];
    let mut signed_pre_key_id = 0u32;
    let mut registration_id = 0u32;

    let stores = root.get("stores");

    if let Some(stores) = stores {
        if let Some(signal_meta) = stores.get("signal-meta-store").and_then(|v| v.as_array()) {
            for entry in signal_meta {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    let key_name = get_string_field_value(k);
                    if let Some(key_str) = key_name {
                        match key_str.as_str() {
                            "signal_reg_id" => {
                                if let Some(inner_obj) = v.get("v") {
                                    if let Some(value_obj) = inner_obj.get("value") {
                                        if let Some(n) = value_obj.get("v").and_then(|v| v.as_f64())
                                        {
                                            registration_id = n as u32;
                                        }
                                    }
                                }
                            }
                            "signal_static_pubkey" => {
                                if let Some(inner_obj) = v.get("v") {
                                    if let Some(value_obj) = inner_obj.get("value") {
                                        if let Some(enc_obj) = value_obj.get("v") {
                                            if let Some(data) = enc_obj
                                                .get("value")
                                                .and_then(|v| v.get("v"))
                                                .and_then(|v| v.as_str())
                                            {
                                                if let Ok(decoded) = BASE64.decode(data) {
                                                    identity_public =
                                                        CryptoValidator::strip_signal_prefix(
                                                            &decoded,
                                                        );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            "signal_static_privkey" => {
                                if let Some(inner_obj) = v.get("v") {
                                    if let Some(value_obj) = inner_obj.get("value") {
                                        if let Some(enc_obj) = value_obj.get("v") {
                                            if let Some(data) = enc_obj
                                                .get("value")
                                                .and_then(|v| v.get("v"))
                                                .and_then(|v| v.as_str())
                                            {
                                                if let Ok(decoded) = BASE64.decode(data) {
                                                    noise_private =
                                                        CryptoValidator::strip_signal_prefix(
                                                            &decoded,
                                                        );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        if let Some(signed_prekeys) = stores.get("signed-prekey-store").and_then(|v| v.as_array()) {
            for entry in signed_prekeys {
                if let Some(v) = entry.get("v") {
                    if let Some(obj) = get_object_field(v, "keyPair") {
                        if let Some(pub_key) = get_object_field(obj, "pubKey") {
                            if let Some(data) = extract_buffer_from_value(pub_key) {
                                signed_pre_key_data = CryptoValidator::strip_signal_prefix(&data);
                            }
                        }
                        if let Some(priv_key) = get_object_field(obj, "privKey") {
                            if let Some(data) = extract_buffer_from_value(priv_key) {
                                noise_private = CryptoValidator::strip_signal_prefix(&data);
                            }
                        }
                    }
                    if let Some(key_id) = get_object_field(v, "keyId") {
                        if let Some(n) = get_number_field_value(key_id) {
                            signed_pre_key_id = n as u32;
                        }
                    }
                    if let Some(sig) = get_object_field(v, "signature") {
                        if let Some(data) = extract_buffer_from_value(sig) {
                            signed_pre_key_signature = data;
                        }
                    }
                }
            }
        }

        if let Some(noise_info) = stores.get("signal-meta-store").and_then(|v| v.as_array()) {
            for entry in noise_info {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    let key_name = get_string_field_value(k);
                    if let Some(key_str) = key_name {
                        if key_str == "WANoiseInfo" {
                            if let Some(obj) = get_object_field(v, "value") {
                                if let Some(pub_key) = get_object_field(obj, "pubKey") {
                                    if let Some(data) = pub_key.as_str() {
                                        if let Ok(decoded) = BASE64.decode(data) {
                                            if decoded.len() >= 32 {
                                                noise_public = decoded[..32].to_vec();
                                            }
                                        }
                                    }
                                }
                                if let Some(priv_key) = get_object_field(obj, "privKey") {
                                    if let Some(data) = priv_key.as_str() {
                                        if let Ok(decoded) = BASE64.decode(data) {
                                            if decoded.len() >= 32 {
                                                noise_private = decoded[..32].to_vec();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Err(e) = CryptoValidator::validate_noise_key_public(&noise_public) {
        tracing::warn!("noise_key_public validation failed: {}", e);
    }
    if let Err(e) = CryptoValidator::validate_noise_key_private(&noise_private) {
        tracing::warn!("noise_key_private validation failed: {}", e);
    }
    if let Err(e) = CryptoValidator::validate_identity_key(&identity_public) {
        tracing::warn!("identity_key validation failed: {}", e);
    }
    if let Err(e) = CryptoValidator::validate_signed_pre_key(&signed_pre_key_data) {
        tracing::warn!("signed_pre_key validation failed: {}", e);
    }

    let (jid, lid) = parse_jid_from_session_dir(session_dir, registration_id);

    let platform = "web".to_string();

    Ok(Device {
        id: None,
        jid: jid.clone(),
        lid,
        phone_number: None,
        registration_id,
        noise_key_public: noise_public,
        noise_key_private: noise_private,
        identity_key_public: identity_public,
        signed_pre_key: signed_pre_key_data,
        signed_pre_key_id,
        signed_pre_key_signature,
        pre_key_id_offset: 0,
        next_pre_key_id: 100,
        adv_secret_key: None,
        adv_account_sig_key: None,
        adv_account_sig: None,
        adv_device_sig: None,
        account_bytes: None,
        platform,
        business_name: String::new(),
        push_name: String::new(),
        edge_routing_info: None,
        props_hash: None,
        created_at: now,
        updated_at: now,
    })
}

fn parse_pre_keys_from_signal_storage(root: &Value, now: i64) -> Result<Vec<PreKey>> {
    let mut pre_keys = Vec::new();

    if let Some(stores) = root.get("stores") {
        if let Some(prekey_store) = stores.get("prekey-store").and_then(|v| v.as_array()) {
            for entry in prekey_store {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    if let Some(key_id) = get_number_field_value(k) {
                        if let Some(data) = extract_buffer_from_value(v) {
                            if CryptoValidator::validate_pre_key(&data).is_ok() {
                                pre_keys.push(PreKey {
                                    id: None,
                                    device_id: 0,
                                    key_id: key_id as u32,
                                    key_data: data,
                                    uploaded: true,
                                    created_at: now,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    debug!("Parsed {} pre-keys from sigilo", pre_keys.len());
    Ok(pre_keys)
}

fn parse_sessions_from_signal_storage(root: &Value, now: i64) -> Result<Vec<Session>> {
    let mut sessions = Vec::new();

    if let Some(stores) = root.get("stores") {
        if let Some(session_store) = stores.get("session-store").and_then(|v| v.as_array()) {
            for entry in session_store {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    let jid = get_string_field_value(k).unwrap_or_default();
                    if let Some(data) = extract_buffer_from_value(v) {
                        if CryptoValidator::validate_session_data(&data).is_ok() {
                            let (their_jid, their_device_id) = if let Some(idx) = jid.rfind(':') {
                                (jid[..idx].to_string(), jid[idx + 1..].parse().unwrap_or(0))
                            } else {
                                (jid, 0)
                            };

                            sessions.push(Session {
                                id: None,
                                device_id: 0,
                                their_jid,
                                their_device_id,
                                session_data: data,
                                created_at: now,
                                updated_at: now,
                            });
                        }
                    }
                }
            }
        }
    }

    debug!("Parsed {} sessions from sigilo", sessions.len());
    Ok(sessions)
}

fn parse_sender_keys_from_signal_storage(root: &Value, now: i64) -> Result<Vec<SenderKey>> {
    let mut sender_keys = Vec::new();

    if let Some(stores) = root.get("stores") {
        if let Some(senderkey_store) = stores.get("senderkey-store").and_then(|v| v.as_array()) {
            for entry in senderkey_store {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    let group_jid = get_string_field_value(k).unwrap_or_default();
                    if let Some(data) = extract_buffer_from_value(v) {
                        if CryptoValidator::validate_sender_key_data(&data).is_ok() {
                            sender_keys.push(SenderKey {
                                id: None,
                                device_id: 0,
                                group_jid: group_jid.clone(),
                                participant_jid: "".to_string(),
                                sender_key_data: data,
                                created_at: now,
                                updated_at: now,
                            });
                        }
                    }
                }
            }
        }
    }

    debug!("Parsed {} sender keys from sigilo", sender_keys.len());
    Ok(sender_keys)
}

fn parse_app_state_keys_from_signal_storage(root: &Value, now: i64) -> Result<Vec<AppStateKey>> {
    let mut keys = Vec::new();

    if let Some(stores) = root.get("stores") {
        if let Some(sync_keys) = stores.get("sync-keys").and_then(|v| v.as_array()) {
            for entry in sync_keys {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    let key_name = get_string_field_value(k).unwrap_or_default();
                    if let Some(data) = extract_buffer_from_value(v) {
                        keys.push(AppStateKey {
                            id: None,
                            device_id: 0,
                            key_id: key_name.as_bytes().to_vec(),
                            key_data: data,
                            timestamp: now,
                            fingerprint: Vec::new(),
                            created_at: now,
                        });
                    }
                }
            }
        }
    }

    debug!("Parsed {} app state keys from sigilo", keys.len());
    Ok(keys)
}

fn parse_identity_keys_from_signal_storage(root: &Value, now: i64) -> Result<Vec<IdentityKey>> {
    let mut identity_keys = Vec::new();

    if let Some(stores) = root.get("stores") {
        if let Some(identity_store) = stores.get("identity-store").and_then(|v| v.as_array()) {
            for entry in identity_store {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    let jid = get_string_field_value(k).unwrap_or_default();
                    if let Some(data) = extract_buffer_from_value(v) {
                        if let Ok(validated) = CryptoValidator::validate_identity_key(&data) {
                            identity_keys.push(IdentityKey {
                                id: None,
                                device_id: 0,
                                their_jid: jid,
                                their_lid: None,
                                identity_key: validated,
                                created_at: now,
                            });
                        }
                    }
                }
            }
        }
    }

    debug!("Parsed {} identity keys from sigilo", identity_keys.len());
    Ok(identity_keys)
}

pub fn export_to_sigilo<P: AsRef<Path>>(session: &CanonicalSession, session_dir: P) -> Result<()> {
    let session_dir = session_dir.as_ref();
    tracing::info!("Exporting to sigilo format at {:?}", session_dir);

    std::fs::create_dir_all(session_dir)?;

    write_signal_storage(session, session_dir)?;
    write_localstorage(session, session_dir)?;

    tracing::info!("Exported session to sigilo format");
    Ok(())
}

fn write_signal_storage(session: &CanonicalSession, session_dir: &Path) -> Result<()> {
    let device = &session.device;

    let mut stores = serde_json::Map::new();

    let mut signal_meta = Vec::new();
    signal_meta.push(serde_json::json!({
        "k": { "t": "s", "v": "signal_reg_id" },
        "v": { "t": "n", "v": device.registration_id },
        "kp": "key"
    }));
    signal_meta.push(serde_json::json!({
        "k": { "t": "s", "v": "signal_static_pubkey" },
        "v": {
            "t": "obj",
            "v": {
                "value": { "t": "buf", "v": BASE64.encode(&device.identity_key_public) },
                "encKey": { "t": "obj", "v": {} }
            }
        },
        "kp": "key"
    }));
    stores.insert(
        "signal-meta-store".to_string(),
        serde_json::Value::Array(signal_meta),
    );

    let mut signed_prekeys = Vec::new();
    signed_prekeys.push(serde_json::json!({
        "k": { "t": "n", "v": device.signed_pre_key_id },
        "v": {
            "t": "obj",
            "v": {
                "keyId": { "t": "n", "v": device.signed_pre_key_id },
                "keyPair": {
                    "t": "obj",
                    "v": {
                        "pubKey": { "t": "buf", "v": BASE64.encode(&device.signed_pre_key) },
                        "privKey": { "t": "buf", "v": BASE64.encode(vec![0u8; 32]) }
                    }
                },
                "signature": { "t": "buf", "v": BASE64.encode(&device.signed_pre_key_signature) }
            }
        },
        "kp": "keyId"
    }));
    stores.insert(
        "signed-prekey-store".to_string(),
        serde_json::Value::Array(signed_prekeys),
    );

    let mut prekey_store = Vec::new();
    for pk in &session.pre_keys {
        prekey_store.push(serde_json::json!({
            "k": { "t": "n", "v": pk.key_id },
            "v": { "t": "buf", "v": BASE64.encode(&pk.key_data) },
            "kp": "keyId"
        }));
    }
    stores.insert(
        "prekey-store".to_string(),
        serde_json::Value::Array(prekey_store),
    );

    let mut session_store = Vec::new();
    for sess in &session.sessions {
        let key = format!("{}:{}", sess.their_jid, sess.their_device_id);
        session_store.push(serde_json::json!({
            "k": { "t": "s", "v": key },
            "v": { "t": "buf", "v": BASE64.encode(&sess.session_data) },
            "kp": "key"
        }));
    }
    stores.insert(
        "session-store".to_string(),
        serde_json::Value::Array(session_store),
    );

    let signal_path = session_dir.join("signal-storage.json");
    let content = serde_json::to_string_pretty(&serde_json::json!({ "stores": stores }))
        .map_err(StorageError::Serialization)?;
    std::fs::write(signal_path, content)?;

    debug!("Wrote signal-storage.json");
    Ok(())
}

fn write_localstorage(session: &CanonicalSession, session_dir: &Path) -> Result<()> {
    let device = &session.device;

    let mut localstorage = serde_json::Map::new();

    localstorage.insert(
        "platform".to_string(),
        serde_json::Value::String(device.platform.clone()),
    );
    localstorage.insert(
        "jid".to_string(),
        serde_json::Value::String(device.jid.clone()),
    );

    let localstorage_path = session_dir.join("localstorage.json");
    let content = serde_json::to_string_pretty(&Value::Object(localstorage))
        .map_err(StorageError::Serialization)?;
    std::fs::write(localstorage_path, content)?;

    debug!("Wrote localstorage.json");
    Ok(())
}
