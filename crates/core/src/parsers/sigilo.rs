use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes128;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ctr::Ctr128BE;
use serde_json::Value;
use std::path::Path;
use tracing::debug;

use crate::model::*;
use crate::validators::CryptoValidator;
use crate::{Result, StorageError};

type Aes128Ctr = Ctr128BE<Aes128>;

fn decrypt_aes_ctr_value(encrypted_data: &str, key: &str) -> Result<Vec<u8>> {
    let key_bytes = BASE64
        .decode(key)
        .map_err(|e| StorageError::Parse(format!("Failed to decode AES-CTR key: {}", e)))?;

    let encrypted_bytes = BASE64
        .decode(encrypted_data)
        .map_err(|e| StorageError::Parse(format!("Failed to decode encrypted data: {}", e)))?;

    // AES-CTR uses a 128-bit key and 128-bit IV
    if key_bytes.len() < 32 {
        return Err(StorageError::Parse(format!(
            "AES-CTR key too short: {} bytes",
            key_bytes.len()
        )));
    }

    // First 16 bytes are the key, next 16 bytes are the IV
    let cipher_key = &key_bytes[0..16];
    let nonce = &key_bytes[16..32];

    let mut cipher = Aes128Ctr::new(cipher_key.into(), nonce.into());
    let mut decrypted = encrypted_bytes.clone();
    cipher.apply_keystream(&mut decrypted);

    Ok(decrypted)
}

fn extract_buffer_from_value(value: &Value) -> Option<Vec<u8>> {
    // Typed format: {t: "buf", v: "base64..."} or {t: "ck", v: "base64..."}
    if let Some(t) = value.get("t").and_then(|v| v.as_str()) {
        if t == "buf" || t == "ck" {
            if let Some(v) = value.get("v").and_then(|v| v.as_str()) {
                return BASE64.decode(v).ok();
            }
        }
    }
    // Real WhatsApp Web format: {_b: "base64..."} for buffers
    if let Some(b) = value.get("_b").and_then(|v| v.as_str()) {
        return BASE64.decode(b).ok();
    }
    // Real WhatsApp Web format: {_ck: "base64..."} for cipher keys
    if let Some(ck) = value.get("_ck").and_then(|v| v.as_str()) {
        return BASE64.decode(ck).ok();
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
    if obj.get("t").and_then(|v| v.as_str()) == Some("s") {
        return obj.get("v").and_then(|v| v.as_str()).map(|s| s.to_string());
    }
    None
}

fn get_number_field_value(obj: &Value) -> Option<f64> {
    if obj.get("t").and_then(|v| v.as_str()) == Some("n") {
        return obj.get("v").and_then(|v| v.as_f64());
    }
    None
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

    let hkdf_keys_path = session_dir.join("hkdf-keys.json");
    let hkdf_keys_content = std::fs::read_to_string(&hkdf_keys_path)?;
    let hkdf_keys: Vec<String> = serde_json::from_str(&hkdf_keys_content)
        .map_err(|e| StorageError::Parse(format!("Failed to parse hkdf-keys.json: {}", e)))?;

    if hkdf_keys.len() < 2 {
        return Err(StorageError::Parse(
            "hkdf-keys.json must contain at least 2 keys".to_string(),
        ));
    }

    let signal_content = std::fs::read_to_string(&signal_storage_path)?;
    let signal_json: Value = serde_json::from_str(&signal_content)
        .map_err(|e| StorageError::Parse(format!("Failed to parse signal-storage.json: {}", e)))?;

    let now = crate::parsers::now();

    let device = parse_device_from_signal_storage(&signal_json, &hkdf_keys, session_dir, now)?;
    let pre_keys = parse_pre_keys_from_signal_storage(&signal_json, now)?;
    let sessions = parse_sessions_from_signal_storage(&signal_json, now)?;
    let sender_keys = parse_sender_keys_from_signal_storage(&signal_json, now)?;
    let app_state_keys = parse_app_state_keys_from_signal_storage(&signal_json, now)?;
    let identity_keys = parse_identity_keys_from_signal_storage(&signal_json, now)?;

    // Parse model-storage.json for contacts, lid mappings, app_state_versions, paired_devices
    let model_data = parse_model_storage_full(session_dir, now);

    // Enrich device from localstorage + model-storage user-prefs
    let mut device = device;
    enrich_device_from_storage(session_dir, &mut device);

    // Derive next_pre_key_id from max pre-key ID
    if !pre_keys.is_empty() {
        let max_id = pre_keys.iter().map(|pk| pk.key_id).max().unwrap_or(0);
        device.next_pre_key_id = max_id + 1;
    }

    tracing::info!(
        "Imported sigilo session: device={}, pre_keys={}, sessions={}, sender_keys={}, contacts={}, lid_mappings={}, app_state_versions={}, paired_devices={}",
        device.jid, pre_keys.len(), sessions.len(), sender_keys.len(),
        model_data.contacts.len(), model_data.lid_mappings.len(),
        model_data.app_state_versions.len(), model_data.paired_devices.len()
    );

    let mut session = CanonicalSession::new(device);
    session.identity_keys = identity_keys;
    session.pre_keys = pre_keys;
    session.sessions = sessions;
    session.sender_keys = sender_keys;
    session.app_state_keys = app_state_keys;
    session.lid_mappings = model_data.lid_mappings;
    session.contacts = model_data.contacts;
    session.app_state_versions = model_data.app_state_versions;
    session.paired_devices = model_data.paired_devices;
    Ok(session)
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

fn parse_device_from_signal_storage(
    root: &Value,
    hkdf_keys: &[String],
    session_dir: &Path,
    now: i64,
) -> Result<Device> {
    let mut noise_public = vec![0u8; 32];
    let mut noise_private = vec![0u8; 32];
    let mut identity_public = vec![0u8; 32];
    let mut identity_private: Option<Vec<u8>> = None;
    let mut signed_pre_key_data = vec![0u8; 32];
    let mut signed_pre_key_private: Option<Vec<u8>> = None;
    let mut signed_pre_key_signature = vec![0u8; 64];
    let mut signed_pre_key_id = 0u32;
    let mut registration_id = 0u32;
    let mut adv_account_sig_key: Option<Vec<u8>> = None;
    let mut adv_account_sig: Option<Vec<u8>> = None;
    let mut adv_device_sig: Option<Vec<u8>> = None;
    let mut account_bytes: Option<Vec<u8>> = None;
    let mut next_pre_key_id = 0u32;
    let mut pre_key_id_offset = 0u32;

    let stores = root.get("stores");

    // Determine JID early so we can match our own identity-store entry dynamically.
    // We need registration_id first, so do a quick pass to extract it.
    // The data may use either typed format ({t: "s", v: "..."}) or plain values.
    if let Some(stores) = stores {
        if let Some(signal_meta) = stores.get("signal-meta-store").and_then(|v| v.as_array()) {
            for entry in signal_meta {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    let key_str =
                        get_string_field_value(k).or_else(|| k.as_str().map(|s| s.to_string()));
                    if key_str.as_deref() == Some("signal_reg_id") {
                        // Try typed format: v.v.value.v
                        if let Some(inner_obj) = v.get("v") {
                            if let Some(value_obj) = inner_obj.get("value") {
                                if let Some(n) = value_obj.get("v").and_then(|v| v.as_f64()) {
                                    registration_id = n as u32;
                                }
                            }
                        }
                        // Try plain format: v.value (direct number)
                        if registration_id == 0 {
                            if let Some(n) = v.get("value").and_then(|v| v.as_f64()) {
                                registration_id = n as u32;
                            }
                        }
                    }
                }
            }
        }
    }

    let (jid, lid) = parse_jid_from_session_dir(session_dir, registration_id);
    // Build a prefix to match our device's identity-store entry.
    // Entries look like "{phone_or_lid}:{device_id}@lid.0" or similar.
    // We extract the user part from the JID to match against identity-store keys.
    let jid_user_prefix = jid.split('@').next().unwrap_or("");

    if let Some(stores) = stores {
        if let Some(signal_meta) = stores.get("signal-meta-store").and_then(|v| v.as_array()) {
            for entry in signal_meta {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    let key_name =
                        get_string_field_value(k).or_else(|| k.as_str().map(|s| s.to_string()));
                    if let Some(key_str) = key_name {
                        match key_str.as_str() {
                            "signal_reg_id" => {} // Already extracted above
                            "signal_static_pubkey" => {
                                // Try encrypted format: v.v.value.v.{encKey, value}
                                let mut found = false;
                                if let Some(inner_obj) = v.get("v") {
                                    if let Some(value_obj) = inner_obj.get("value") {
                                        if let Some(enc_obj) =
                                            value_obj.get("v").and_then(|v| v.as_object())
                                        {
                                            if let Some(_enc_key) =
                                                enc_obj.get("encKey").and_then(|v| v.as_str())
                                            {
                                                if let Some(data) =
                                                    enc_obj.get("value").and_then(|v| v.as_str())
                                                {
                                                    match decrypt_aes_ctr_value(data, &hkdf_keys[1])
                                                    {
                                                        Ok(decrypted) => {
                                                            identity_public = CryptoValidator::strip_signal_prefix(&decrypted);
                                                            found = true;
                                                        }
                                                        Err(e) => {
                                                            tracing::debug!("Failed to decrypt signal_static_pubkey: {}", e);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                // Try plain format: v.value (base64 string)
                                if !found {
                                    if let Some(data) = v.get("value").and_then(|v| v.as_str()) {
                                        if let Ok(decoded) = BASE64.decode(data) {
                                            identity_public =
                                                CryptoValidator::strip_signal_prefix(&decoded);
                                        }
                                    }
                                }
                            }
                            "signal_static_privkey" => {
                                // This is the identity private key, NOT noise private key
                                // Try encrypted format
                                let mut found = false;
                                if let Some(inner_obj) = v.get("v") {
                                    if let Some(value_obj) = inner_obj.get("value") {
                                        if let Some(enc_obj) =
                                            value_obj.get("v").and_then(|v| v.as_object())
                                        {
                                            if let Some(_enc_key) =
                                                enc_obj.get("encKey").and_then(|v| v.as_str())
                                            {
                                                if let Some(data) =
                                                    enc_obj.get("value").and_then(|v| v.as_str())
                                                {
                                                    match decrypt_aes_ctr_value(data, &hkdf_keys[0])
                                                    {
                                                        Ok(decrypted) => {
                                                            let key = CryptoValidator::strip_signal_prefix(&decrypted);
                                                            if key.len() == 32 {
                                                                identity_private = Some(key);
                                                                found = true;
                                                            }
                                                        }
                                                        Err(e) => {
                                                            tracing::debug!("Failed to decrypt signal_static_privkey: {}", e);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                // Try plain format: v.value (base64 string)
                                if !found {
                                    if let Some(data) = v.get("value").and_then(|v| v.as_str()) {
                                        if let Ok(decoded) = BASE64.decode(data) {
                                            let key =
                                                CryptoValidator::strip_signal_prefix(&decoded);
                                            if key.len() == 32 {
                                                identity_private = Some(key);
                                            }
                                        }
                                    }
                                }
                            }
                            "adv_signed_identity" => {
                                // Extract ADV signed identity fields
                                // Format: v.value.{details, accountSignatureKey, accountSignature, deviceSignature}
                                // Each field is {_b: "base64..."} or plain base64
                                let inner = v.get("value").unwrap_or(v);
                                if let Some(d) = inner.get("details") {
                                    if let Some(data) = extract_buffer_from_value(d) {
                                        account_bytes = Some(data);
                                    }
                                }
                                if let Some(d) = inner.get("accountSignatureKey") {
                                    if let Some(data) = extract_buffer_from_value(d) {
                                        adv_account_sig_key = Some(data);
                                    }
                                }
                                if let Some(d) = inner.get("accountSignature") {
                                    if let Some(data) = extract_buffer_from_value(d) {
                                        adv_account_sig = Some(data);
                                    }
                                }
                                if let Some(d) = inner.get("deviceSignature") {
                                    if let Some(data) = extract_buffer_from_value(d) {
                                        adv_device_sig = Some(data);
                                    }
                                }
                            }
                            "signal_next_pk_id" => {
                                if let Some(n) = v.get("value").and_then(|v| v.as_f64()) {
                                    next_pre_key_id = n as u32;
                                }
                            }
                            "signal_first_unupload_pk_id" => {
                                if let Some(n) = v.get("value").and_then(|v| v.as_f64()) {
                                    pre_key_id_offset = n as u32;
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
                                let key = CryptoValidator::strip_signal_prefix(&data);
                                if key.len() == 32 {
                                    signed_pre_key_private = Some(key);
                                }
                            }
                        }
                    }
                    if let Some(key_id) = get_object_field(v, "keyId") {
                        if let Some(n) = get_number_field_value(key_id).or_else(|| key_id.as_f64())
                        {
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

        // Extract noise keys from WANoiseInfo
        if let Some(noise_info) = stores.get("signal-meta-store").and_then(|v| v.as_array()) {
            for entry in noise_info {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    if let Some(key_str) =
                        get_string_field_value(k).or_else(|| k.as_str().map(|s| s.to_string()))
                    {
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

        // Extract our own device's identity key from identity-store
        // Match dynamically using the JID prefix derived from session_dir
        if let Some(identity_store) = stores.get("identity-store") {
            if let Some(identity_store_arr) = identity_store.as_array() {
                for entry in identity_store_arr {
                    if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                        if let Some(key_id) =
                            get_string_field_value(k).or_else(|| k.as_str().map(|s| s.to_string()))
                        {
                            // Match our device: key starts with our JID user prefix
                            let key_user_part = key_id.split(':').next().unwrap_or("");
                            if !jid_user_prefix.is_empty() && key_user_part == jid_user_prefix {
                                if let Some(inner_value) = v.get("v") {
                                    if let Some(inner_obj) = inner_value.as_object() {
                                        if let Some(identity_key_wrapper) =
                                            inner_obj.get("identityKey")
                                        {
                                            if let Some(identity_key_str) = identity_key_wrapper
                                                .get("v")
                                                .and_then(|v| v.as_str())
                                            {
                                                // latin-1 encoded: code points map 1:1 to bytes
                                                let identity_bytes: Vec<u8> = identity_key_str
                                                    .chars()
                                                    .map(|c| c as u8)
                                                    .collect();
                                                // Identity key format: 0x05 prefix + 32-byte key
                                                if identity_bytes.len() >= 33 {
                                                    identity_public =
                                                        identity_bytes[1..33].to_vec();
                                                    tracing::debug!(
                                                        "Extracted own identity key from identity-store for {}",
                                                        key_id
                                                    );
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

    Ok(Device {
        id: None,
        jid,
        lid,
        phone_number: None,
        registration_id,
        noise_key_public: noise_public,
        noise_key_private: noise_private,
        identity_key_public: identity_public,
        identity_key_private: identity_private,
        signed_pre_key: signed_pre_key_data,
        signed_pre_key_id,
        signed_pre_key_signature,
        signed_pre_key_private,
        pre_key_id_offset,
        next_pre_key_id,
        adv_secret_key: None,
        adv_account_sig_key,
        adv_account_sig,
        adv_device_sig,
        account_bytes,
        platform: "web".to_string(),
        business_name: String::new(),
        push_name: String::new(),
        edge_routing_info: None,
        props_hash: None,
        created_at: now,
        updated_at: now,
    })
}

struct ModelStorageData {
    contacts: Vec<Contact>,
    lid_mappings: Vec<LidMapping>,
    app_state_versions: Vec<AppStateVersion>,
    paired_devices: Vec<PairedDevice>,
}

/// Parse model-storage.json for contacts, LID mappings, app_state_versions, paired_devices.
fn parse_model_storage_full(session_dir: &Path, now: i64) -> ModelStorageData {
    let model_path = session_dir.join("model-storage.json");
    let mut data = ModelStorageData {
        contacts: Vec::new(),
        lid_mappings: Vec::new(),
        app_state_versions: Vec::new(),
        paired_devices: Vec::new(),
    };
    let contacts = &mut data.contacts;
    let lid_mappings = &mut data.lid_mappings;

    let content = match std::fs::read_to_string(&model_path) {
        Ok(c) => c,
        Err(_) => return data,
    };
    let parsed: Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => return data,
    };

    let stores = match parsed.get("stores") {
        Some(s) => s,
        None => return data,
    };

    // Parse contacts from "contact" store
    if let Some(contact_store) = stores.get("contact").and_then(|v| v.as_array()) {
        for entry in contact_store {
            if let Some(v) = entry.get("v") {
                let jid = v
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let phone = v.get("phoneNumber").and_then(|v| v.as_str()).unwrap_or("");
                if !jid.is_empty() {
                    contacts.push(Contact {
                        id: None,
                        device_id: 0,
                        their_jid: jid,
                        first_name: String::new(),
                        full_name: String::new(),
                        push_name: String::new(),
                        business_name: String::new(),
                        redacted_phone: if phone.is_empty() {
                            None
                        } else {
                            Some(phone.split('@').next().unwrap_or(phone).to_string())
                        },
                        created_at: now,
                        updated_at: now,
                    });
                }
            }
        }
    }

    // Parse LID-PN mappings from "lid-pn-mapping" store
    if let Some(lid_store) = stores.get("lid-pn-mapping").and_then(|v| v.as_array()) {
        for entry in lid_store {
            if let Some(v) = entry.get("v") {
                // Can be nested: v.v.{lid, pn} or flat: v.{lid, pn}
                let inner = v.get("v").unwrap_or(v);
                let lid = inner
                    .get("lid")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let pn = inner
                    .get("pn")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if !lid.is_empty() && !pn.is_empty() {
                    lid_mappings.push(LidMapping {
                        id: None,
                        lid,
                        phone_number: pn,
                        learning_source: "sigilo".to_string(),
                        created_at: now,
                        updated_at: now,
                    });
                }
            }
        }
    }

    // Also extract LID mappings from contacts (they contain phoneNumber field)
    if let Some(contact_store) = stores.get("contact").and_then(|v| v.as_array()) {
        let existing_lids: std::collections::HashSet<String> =
            lid_mappings.iter().map(|m| m.lid.clone()).collect();
        for entry in contact_store {
            if let Some(v) = entry.get("v") {
                let jid = v.get("id").and_then(|v| v.as_str()).unwrap_or("");
                let phone = v.get("phoneNumber").and_then(|v| v.as_str()).unwrap_or("");
                // Extract LID user part and phone number user part
                if jid.contains("@lid") && !phone.is_empty() {
                    let lid_user = jid.split('@').next().unwrap_or("").to_string();
                    let pn_user = phone.split('@').next().unwrap_or("").to_string();
                    if !lid_user.is_empty()
                        && !pn_user.is_empty()
                        && !existing_lids.contains(&lid_user)
                    {
                        lid_mappings.push(LidMapping {
                            id: None,
                            lid: lid_user,
                            phone_number: pn_user,
                            learning_source: "sigilo_contact".to_string(),
                            created_at: now,
                            updated_at: now,
                        });
                    }
                }
            }
        }
    }

    // Parse collection-version → app_state_versions
    if let Some(cv_store) = stores.get("collection-version").and_then(|v| v.as_array()) {
        for entry in cv_store {
            if let Some(v) = entry.get("v") {
                let name = v
                    .get("collection")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let version = v.get("version").and_then(|v| v.as_i64()).unwrap_or(0);
                let hash = v
                    .get("ltHash")
                    .and_then(|h| {
                        h.get("_b")
                            .and_then(|b| b.as_str())
                            .and_then(|s| BASE64.decode(s).ok())
                    })
                    .unwrap_or_default();
                if !name.is_empty() {
                    data.app_state_versions.push(AppStateVersion {
                        id: None,
                        device_id: 0,
                        name,
                        version,
                        hash,
                        state_data: serde_json::to_vec(v).ok(),
                        created_at: now,
                        updated_at: now,
                    });
                }
            }
        }
    }

    // Parse device-list → paired_devices
    if let Some(dl_store) = stores.get("device-list").and_then(|v| v.as_array()) {
        for entry in dl_store {
            if let Some(v) = entry.get("v") {
                let id = v
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let deleted = v.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false);
                if !id.is_empty() && !deleted {
                    data.paired_devices.push(PairedDevice {
                        id: None,
                        device_id: 0,
                        device_jid: id,
                        device_name: None,
                        is_primary: false,
                        created_at: now,
                    });
                }
            }
        }
    }

    debug!("Parsed {} contacts, {} LID mappings, {} app_state_versions, {} paired_devices from model-storage.json",
        data.contacts.len(), data.lid_mappings.len(), data.app_state_versions.len(), data.paired_devices.len());
    data
}

/// Enrich device fields from localstorage.json and model-storage user-prefs.
fn enrich_device_from_storage(session_dir: &Path, device: &mut Device) {
    // Extract phone_number from localstorage "last-wid-md"
    let ls_path = session_dir.join("localstorage.json");
    if let Ok(content) = std::fs::read_to_string(&ls_path) {
        if let Ok(ls) = serde_json::from_str::<Value>(&content) {
            // phone_number from last-wid-md (e.g., "559984726662:56@c.us")
            if let Some(wid) = ls.get("last-wid-md").and_then(|v| v.as_str()) {
                let wid = wid.trim_matches('"');
                let user_part = wid.split(':').next().unwrap_or("");
                if !user_part.is_empty() && user_part.chars().all(|c| c.is_ascii_digit()) {
                    device.phone_number = Some(user_part.to_string());
                }
            }
        }
    }

    // Extract edge_routing_info and other fields from model-storage user-prefs
    let ms_path = session_dir.join("model-storage.json");
    if let Ok(content) = std::fs::read_to_string(&ms_path) {
        if let Ok(ms) = serde_json::from_str::<Value>(&content) {
            if let Some(prefs) = ms
                .get("stores")
                .and_then(|s| s.get("user-prefs"))
                .and_then(|v| v.as_array())
            {
                for entry in prefs {
                    let key = entry.get("k").and_then(|v| v.as_str()).unwrap_or("");
                    let val = entry.get("v").and_then(|v| v.get("value"));
                    if key == "WARoutingInfo" {
                        if let Some(er) = val
                            .and_then(|v| v.get("edgeRouting"))
                            .and_then(|v| v.as_str())
                        {
                            if let Ok(decoded) = BASE64.decode(er) {
                                device.edge_routing_info = Some(decoded);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn parse_pre_keys_from_signal_storage(root: &Value, now: i64) -> Result<Vec<PreKey>> {
    let mut pre_keys = Vec::new();

    if let Some(stores) = root.get("stores") {
        if let Some(prekey_store) = stores.get("prekey-store").and_then(|v| v.as_array()) {
            for entry in prekey_store {
                if let (Some(k), Some(v)) = (entry.get("k"), entry.get("v")) {
                    if let Some(key_id) = get_number_field_value(k).or_else(|| k.as_f64()) {
                        // Try buffer format, then JSON object (serialize whole value)
                        let data = extract_buffer_from_value(v).or_else(|| {
                            if v.is_object() {
                                serde_json::to_vec(v).ok()
                            } else {
                                None
                            }
                        });
                        if let Some(data) = data {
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
                    let jid = get_string_field_value(k)
                        .or_else(|| k.as_str().map(|s| s.to_string()))
                        .unwrap_or_default();

                    // Try buffer format, then JSON object format
                    let data = extract_buffer_from_value(v).or_else(|| {
                        // Real sigilo stores sessions as JSON objects
                        // Serialize the whole value as the session data
                        if v.is_object() {
                            serde_json::to_vec(v).ok()
                        } else {
                            None
                        }
                    });

                    if let Some(data) = data {
                        if CryptoValidator::validate_session_data(&data).is_ok() {
                            let (their_jid, their_device_id) = if let Some(idx) = jid.rfind(':') {
                                let before = &jid[..idx];
                                let after = &jid[idx + 1..];
                                // Only split if the part after ':' is purely numeric (before @)
                                let device_part = after.split('@').next().unwrap_or(after);
                                if device_part.chars().all(|c| c.is_ascii_digit())
                                    && !device_part.is_empty()
                                {
                                    (
                                        format!(
                                            "{}@{}",
                                            before,
                                            after
                                                .split('.')
                                                .next()
                                                .unwrap_or(after)
                                                .split('@')
                                                .nth(1)
                                                .unwrap_or("lid")
                                        ),
                                        device_part.parse().unwrap_or(0),
                                    )
                                } else {
                                    (jid, 0)
                                }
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
                    let key_str = get_string_field_value(k)
                        .or_else(|| k.as_str().map(|s| s.to_string()))
                        .unwrap_or_default();

                    let data = extract_buffer_from_value(v).or_else(|| {
                        if v.is_object() {
                            serde_json::to_vec(v).ok()
                        } else {
                            None
                        }
                    });

                    // Split sender key address: "group::participant" or "group:participant"
                    let (group_jid, participant_jid) = if let Some(idx) = key_str.find("::") {
                        (key_str[..idx].to_string(), key_str[idx + 2..].to_string())
                    } else {
                        (key_str, String::new())
                    };

                    if let Some(data) = data {
                        if CryptoValidator::validate_sender_key_data(&data).is_ok() {
                            sender_keys.push(SenderKey {
                                id: None,
                                device_id: 0,
                                group_jid: group_jid.clone(),
                                participant_jid: participant_jid.clone(),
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
                    let key_name = get_string_field_value(k)
                        .or_else(|| k.as_str().map(|s| s.to_string()))
                        .unwrap_or_default();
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
                    let jid = get_string_field_value(k)
                        .or_else(|| k.as_str().map(|s| s.to_string()))
                        .unwrap_or_default();

                    // Try buffer format first
                    let key_data = extract_buffer_from_value(v)
                        // Then try object format: {identityKey: "latin1 string", ...}
                        .or_else(|| {
                            v.get("identityKey").and_then(|ik| {
                                ik.as_str().map(|s| {
                                    // latin-1 encoded: each char maps 1:1 to bytes
                                    s.chars().map(|c| c as u8).collect::<Vec<u8>>()
                                })
                            })
                        });

                    if let Some(data) = key_data {
                        let data = CryptoValidator::strip_signal_prefix(&data);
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
    write_model_storage(session, session_dir)?;

    // Write hkdf-keys.json (empty keys for non-encrypted export)
    let hkdf_path = session_dir.join("hkdf-keys.json");
    std::fs::write(
        hkdf_path,
        serde_json::to_string_pretty(&serde_json::json!(["", ""]))
            .map_err(StorageError::Serialization)?,
    )?;

    tracing::info!("Exported session to sigilo format");
    Ok(())
}

fn write_signal_storage(session: &CanonicalSession, session_dir: &Path) -> Result<()> {
    let device = &session.device;

    let mut stores = serde_json::Map::new();

    let mut signal_meta = Vec::new();
    // Use plain format (matching WhatsApp Web's actual structure)
    signal_meta.push(serde_json::json!({
        "k": "signal_reg_id",
        "v": { "key": "signal_reg_id", "value": device.registration_id },
        "kp": "key"
    }));
    signal_meta.push(serde_json::json!({
        "k": "signal_static_pubkey",
        "v": {
            "key": "signal_static_pubkey",
            "value": BASE64.encode(&device.identity_key_public)
        },
        "kp": "key"
    }));
    if let Some(ref id_priv) = device.identity_key_private {
        signal_meta.push(serde_json::json!({
            "k": "signal_static_privkey",
            "v": {
                "key": "signal_static_privkey",
                "value": BASE64.encode(id_priv)
            },
            "kp": "key"
        }));
    }
    signal_meta.push(serde_json::json!({
        "k": "WANoiseInfo",
        "v": {
            "key": "WANoiseInfo",
            "value": {
                "pubKey": BASE64.encode(&device.noise_key_public),
                "privKey": BASE64.encode(&device.noise_key_private)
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
        "k": device.signed_pre_key_id,
        "v": {
            "keyId": device.signed_pre_key_id,
            "keyPair": {
                "pubKey": { "_b": BASE64.encode(&device.signed_pre_key) },
                "privKey": { "_b": BASE64.encode(device.signed_pre_key_private.as_deref().unwrap_or(&[0u8; 32])) }
            },
            "signature": { "_b": BASE64.encode(&device.signed_pre_key_signature) }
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
            "k": pk.key_id,
            "v": { "_b": BASE64.encode(&pk.key_data) },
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
            "k": key,
            "v": { "_b": BASE64.encode(&sess.session_data) },
            "kp": "key"
        }));
    }
    stores.insert(
        "session-store".to_string(),
        serde_json::Value::Array(session_store),
    );

    // Export sender keys
    let mut senderkey_store = Vec::new();
    for sk in &session.sender_keys {
        let key = if sk.participant_jid.is_empty() {
            sk.group_jid.clone()
        } else {
            format!("{}::{}", sk.group_jid, sk.participant_jid)
        };
        senderkey_store.push(serde_json::json!({
            "k": key,
            "v": { "_b": BASE64.encode(&sk.sender_key_data) },
            "kp": "key"
        }));
    }
    stores.insert(
        "senderkey-store".to_string(),
        serde_json::Value::Array(senderkey_store),
    );

    // Export identity keys
    let mut identity_store = Vec::new();
    for ik in &session.identity_keys {
        identity_store.push(serde_json::json!({
            "k": ik.their_jid,
            "v": { "_b": BASE64.encode(&ik.identity_key) },
            "kp": "key"
        }));
    }
    stores.insert(
        "identity-store".to_string(),
        serde_json::Value::Array(identity_store),
    );

    // Export app state sync keys
    let mut sync_keys = Vec::new();
    for ask in &session.app_state_keys {
        let key_name = std::str::from_utf8(&ask.key_id)
            .unwrap_or("unknown")
            .to_string();
        sync_keys.push(serde_json::json!({
            "k": key_name,
            "v": { "_b": BASE64.encode(&ask.key_data) },
            "kp": "key"
        }));
    }
    stores.insert("sync-keys".to_string(), serde_json::Value::Array(sync_keys));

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

fn write_model_storage(session: &CanonicalSession, session_dir: &Path) -> Result<()> {
    let mut stores = serde_json::Map::new();

    // Export contacts
    if !session.contacts.is_empty() {
        let contact_store: Vec<serde_json::Value> = session.contacts.iter().map(|c| {
            serde_json::json!({
                "k": c.their_jid,
                "v": {
                    "id": c.their_jid,
                    "phoneNumber": c.redacted_phone.as_deref().map(|p| format!("{}@c.us", p)).unwrap_or_default(),
                },
                "kp": "id"
            })
        }).collect();
        stores.insert(
            "contact".to_string(),
            serde_json::Value::Array(contact_store),
        );
    }

    // Export LID mappings
    if !session.lid_mappings.is_empty() {
        let lid_store: Vec<serde_json::Value> = session
            .lid_mappings
            .iter()
            .map(|m| {
                serde_json::json!({
                    "k": m.lid,
                    "v": { "lid": m.lid, "pn": m.phone_number },
                    "kp": "lid"
                })
            })
            .collect();
        stores.insert(
            "lid-pn-mapping".to_string(),
            serde_json::Value::Array(lid_store),
        );
    }

    if stores.is_empty() {
        return Ok(());
    }

    let model_path = session_dir.join("model-storage.json");
    let content = serde_json::to_string_pretty(&serde_json::json!({ "stores": stores }))
        .map_err(StorageError::Serialization)?;
    std::fs::write(model_path, content)?;
    debug!("Wrote model-storage.json");
    Ok(())
}
