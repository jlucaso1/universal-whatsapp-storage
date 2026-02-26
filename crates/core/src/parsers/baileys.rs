use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::Deserialize;
use tracing::{debug, warn};

use crate::model::*;
use crate::parsers::{decode_base64, decode_optional_base64};
use crate::validators::CryptoValidator;
use crate::{Result, StorageError};

use super::BaileysCredsJson;

pub fn parse_baileys_credentials(creds_json: &str) -> Result<CanonicalSession> {
    let creds: BaileysCredsJson = serde_json::from_str(creds_json)
        .map_err(|e| StorageError::Parse(format!("Failed to parse Baileys credentials: {}", e)))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let noise_key_public = decode_base64(&creds.noise_key.public.to_string())?;
    let noise_key_private = decode_base64(&creds.noise_key.private.to_string())?;
    let identity_key_public = decode_base64(&creds.signed_identity_key.public.to_string())?;
    let signed_pre_key = decode_base64(&creds.signed_pre_key.keyPair.public.to_string())?;
    let signed_pre_key_signature = decode_base64(&creds.signed_pre_key.signature.to_string())?;

    let noise_key_public = CryptoValidator::strip_signal_prefix(&noise_key_public);
    let identity_key_public = CryptoValidator::strip_signal_prefix(&identity_key_public);
    let signed_pre_key = CryptoValidator::strip_signal_prefix(&signed_pre_key);

    CryptoValidator::validate_noise_key_public(&noise_key_public)
        .map_err(StorageError::Validation)?;
    CryptoValidator::validate_noise_key_private(&noise_key_private)
        .map_err(StorageError::Validation)?;
    CryptoValidator::validate_identity_key(&identity_key_public)
        .map_err(StorageError::Validation)?;
    CryptoValidator::validate_signed_pre_key(&signed_pre_key).map_err(StorageError::Validation)?;
    CryptoValidator::validate_signature(&signed_pre_key_signature)
        .map_err(StorageError::Validation)?;

    let jid = creds
        .me
        .as_ref()
        .map(|m| m.id.clone())
        .unwrap_or_else(|| "unknown@s.whatsapp.net".to_string());

    let device = Device {
        id: None,
        jid: jid.clone(),
        lid: None,
        phone_number: None,
        registration_id: creds.registrationId,
        noise_key_public,
        noise_key_private,
        identity_key_public,
        signed_pre_key,
        signed_pre_key_id: creds.signed_pre_key.keyId,
        signed_pre_key_signature,
        pre_key_id_offset: creds.firstUnuploadedPreKeyId,
        next_pre_key_id: creds.nextPreKeyId,
        adv_secret_key: creds.advSecretKey,
        adv_account_sig_key: None,
        adv_account_sig: None,
        adv_device_sig: None,
        account_bytes: None,
        platform: creds.platform.unwrap_or_else(|| "web".to_string()),
        business_name: String::new(),
        push_name: String::new(),
        edge_routing_info: None,
        props_hash: creds.lastPropHash,
        created_at: now,
        updated_at: now,
    };

    let mut identity_keys = Vec::new();
    if let Some(identities) = creds.signalIdentities {
        for identity in identities {
            let key_data = decode_base64(&identity.identifier_key.to_string())?;
            let key_data = CryptoValidator::strip_signal_prefix(&key_data);

            if let Ok(validated) = CryptoValidator::validate_identity_key(&key_data) {
                identity_keys.push(IdentityKey {
                    id: None,
                    device_id: 0,
                    their_jid: identity.identifier.name,
                    their_lid: None,
                    identity_key: validated,
                    created_at: now,
                });
            } else {
                warn!(
                    "Skipping invalid identity key for {}",
                    identity.identifier.name
                );
            }
        }
    }

    let mut contacts = Vec::new();
    if let Some(contact) = creds.me {
        contacts.push(Contact {
            id: None,
            device_id: 0,
            their_jid: contact.id,
            first_name: String::new(),
            full_name: contact.name.unwrap_or_default(),
            push_name: contact.notify.unwrap_or_default(),
            business_name: contact.verifiedName.unwrap_or_default(),
            redacted_phone: None,
            created_at: now,
            updated_at: now,
        });
    }

    Ok(CanonicalSession {
        device,
        identity_keys,
        pre_keys: Vec::new(),
        sessions: Vec::new(),
        sender_keys: Vec::new(),
        app_state_keys: Vec::new(),
        app_state_versions: Vec::new(),
        lid_mappings: Vec::new(),
        privacy_tokens: Vec::new(),
        message_secrets: Vec::new(),
        tc_tokens: Vec::new(),
        contacts,
        chat_settings: Vec::new(),
        paired_devices: Vec::new(),
    })
}

pub fn parse_baileys_session_store(data: &str) -> Result<Vec<Session>> {
    #[derive(Deserialize)]
    struct SessionStore {
        #[serde(default)]
        sessions: std::collections::HashMap<String, serde_json::Value>,
    }

    let store: SessionStore = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse session store: {}", e)))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let mut sessions = Vec::new();

    for (key, value) in store.sessions {
        let parts: Vec<&str> = key.split(':').collect();
        if parts.len() < 2 {
            continue;
        }

        let their_jid = parts[0].to_string();
        let their_device_id: u32 = parts
            .get(1)
            .map(|s| s.parse::<u32>().unwrap_or(0))
            .unwrap_or(0);

        let session_data = serde_json::to_vec(&value).map_err(StorageError::Serialization)?;

        if CryptoValidator::validate_session_data(&session_data).is_ok() {
            sessions.push(Session {
                id: None,
                device_id: 0,
                their_jid,
                their_device_id,
                session_data,
                created_at: now,
                updated_at: now,
            });
        }
    }

    debug!("Parsed {} sessions from Baileys store", sessions.len());
    Ok(sessions)
}

pub fn parse_baileys_pre_key_store(data: &str) -> Result<Vec<PreKey>> {
    #[derive(Deserialize)]
    struct PreKeyStore {
        #[serde(default)]
        preKeys: std::collections::HashMap<String, serde_json::Value>,
        #[serde(default)]
        signedPreKeys: std::collections::HashMap<String, serde_json::Value>,
    }

    let store: PreKeyStore = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse pre-key store: {}", e)))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let mut pre_keys = Vec::new();

    for (key, value) in store.preKeys {
        let key_id: u32 = key.parse().unwrap_or(0);

        if let Ok(key_data) = serde_json::to_string(&value) {
            let decoded = decode_base64(&key_data)?;
            if let Ok(validated) = CryptoValidator::validate_pre_key(&decoded) {
                pre_keys.push(PreKey {
                    id: None,
                    device_id: 0,
                    key_id,
                    key_data: validated,
                    uploaded: true,
                    created_at: now,
                });
            }
        }
    }

    for (key, value) in store.signedPreKeys {
        let key_id: u32 = key.parse().unwrap_or(0);

        if let Ok(key_data) = serde_json::to_string(&value) {
            let decoded = decode_base64(&key_data)?;
            if let Ok(validated) = CryptoValidator::validate_pre_key(&decoded) {
                pre_keys.push(PreKey {
                    id: None,
                    device_id: 0,
                    key_id,
                    key_data: validated,
                    uploaded: true,
                    created_at: now,
                });
            }
        }
    }

    debug!("Parsed {} pre-keys from Baileys store", pre_keys.len());
    Ok(pre_keys)
}

pub fn parse_baileys_sender_key_store(data: &str) -> Result<Vec<SenderKey>> {
    #[derive(Deserialize)]
    struct SenderKeyStore {
        #[serde(default)]
        senderKeys: std::collections::HashMap<String, serde_json::Value>,
    }

    let store: SenderKeyStore = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse sender key store: {}", e)))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let mut sender_keys = Vec::new();

    for (key, value) in store.senderKeys {
        let parts: Vec<&str> = key.split('_').collect();
        if parts.len() < 2 {
            continue;
        }

        let group_jid = parts[0].to_string();
        let participant_jid = parts[1..].join("_");

        let key_data = serde_json::to_vec(&value).map_err(StorageError::Serialization)?;

        if CryptoValidator::validate_sender_key_data(&key_data).is_ok() {
            sender_keys.push(SenderKey {
                id: None,
                device_id: 0,
                group_jid,
                participant_jid,
                sender_key_data: key_data,
                created_at: now,
                updated_at: now,
            });
        }
    }

    debug!(
        "Parsed {} sender keys from Baileys store",
        sender_keys.len()
    );
    Ok(sender_keys)
}

pub fn parse_baileys_app_state_keys(data: &str) -> Result<Vec<AppStateKey>> {
    #[derive(Deserialize)]
    struct AppStateStore {
        #[serde(default)]
        appStateKeys: std::collections::HashMap<String, serde_json::Value>,
    }

    let store: AppStateStore = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse app state store: {}", e)))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let mut keys = Vec::new();

    for (_key_name, value) in store.appStateKeys {
        if let Some(key_data) = value.get("keyData").and_then(|v| v.as_str()) {
            if let Ok(decoded) = decode_base64(key_data) {
                keys.push(AppStateKey {
                    id: None,
                    device_id: 0,
                    key_id: Vec::new(),
                    key_data: decoded,
                    timestamp: now,
                    fingerprint: Vec::new(),
                    created_at: now,
                });
            }
        }
    }

    debug!("Parsed {} app state keys from Baileys store", keys.len());
    Ok(keys)
}
