use serde::Deserialize;
use tracing::{debug, warn};

use crate::model::*;
use crate::parsers::decode_base64;
use crate::validators::CryptoValidator;
use crate::{Result, StorageError};

use super::BaileysCredsJson;

pub fn parse_baileys_credentials(creds_json: &str) -> Result<CanonicalSession> {
    let creds: BaileysCredsJson = serde_json::from_str(creds_json)
        .map_err(|e| StorageError::Parse(format!("Failed to parse Baileys credentials: {}", e)))?;

    let now = crate::parsers::now();

    let noise_key_public = decode_base64(&creds.noise_key.public.as_base64_string())?;
    let noise_key_private = decode_base64(&creds.noise_key.private.as_base64_string())?;
    let identity_key_public = decode_base64(&creds.signed_identity_key.public.as_base64_string())?;
    let identity_key_private =
        decode_base64(&creds.signed_identity_key.private.as_base64_string())?;
    let signed_pre_key_public =
        decode_base64(&creds.signed_pre_key.keyPair.public.as_base64_string())?;
    let signed_pre_key_private =
        decode_base64(&creds.signed_pre_key.keyPair.private.as_base64_string())?;
    let signed_pre_key_signature =
        decode_base64(&creds.signed_pre_key.signature.as_base64_string())?;

    let noise_key_public = CryptoValidator::strip_signal_prefix(&noise_key_public);
    let identity_key_public = CryptoValidator::strip_signal_prefix(&identity_key_public);
    let signed_pre_key_public = CryptoValidator::strip_signal_prefix(&signed_pre_key_public);

    CryptoValidator::validate_noise_key_public(&noise_key_public)
        .map_err(StorageError::Validation)?;
    CryptoValidator::validate_noise_key_private(&noise_key_private)
        .map_err(StorageError::Validation)?;
    CryptoValidator::validate_identity_key(&identity_key_public)
        .map_err(StorageError::Validation)?;
    CryptoValidator::validate_signed_pre_key(&signed_pre_key_public)
        .map_err(StorageError::Validation)?;
    CryptoValidator::validate_signature(&signed_pre_key_signature)
        .map_err(StorageError::Validation)?;

    // Validate private keys if they have correct length (optional — may be zero-padded)
    let identity_key_private = if identity_key_private.len() == 32 {
        Some(identity_key_private)
    } else {
        None
    };
    let signed_pre_key_private = if signed_pre_key_private.len() == 32 {
        Some(signed_pre_key_private)
    } else {
        None
    };

    let jid = creds
        .me
        .as_ref()
        .map(|m| m.id.clone())
        .unwrap_or_else(|| "unknown@s.whatsapp.net".to_string());

    let lid = creds.me.as_ref().and_then(|m| m.lid.clone());

    // Extract phone number from JID (e.g., "5511999990000@s.whatsapp.net" -> "5511999990000")
    let phone_number = jid
        .split('@')
        .next()
        .filter(|s| s.chars().all(|c| c.is_ascii_digit()) && !s.is_empty())
        .map(|s| s.to_string());

    let device = Device {
        id: None,
        jid: jid.clone(),
        lid,
        phone_number,
        registration_id: creds.registrationId,
        noise_key_public,
        noise_key_private,
        identity_key_public,
        identity_key_private,
        signed_pre_key: signed_pre_key_public,
        signed_pre_key_id: creds.signed_pre_key.keyId,
        signed_pre_key_signature,
        signed_pre_key_private,
        pre_key_id_offset: creds.firstUnuploadedPreKeyId,
        next_pre_key_id: creds.nextPreKeyId,
        adv_secret_key: creds.advSecretKey,
        adv_account_sig_key: creds
            .account
            .as_ref()
            .and_then(|a| a.accountSignatureKey.as_ref())
            .and_then(|s| decode_base64(s).ok())
            .filter(|v| !v.is_empty()),
        adv_account_sig: creds
            .account
            .as_ref()
            .and_then(|a| a.accountSignature.as_ref())
            .and_then(|s| decode_base64(s).ok())
            .filter(|v| !v.is_empty()),
        adv_device_sig: creds
            .account
            .as_ref()
            .and_then(|a| a.deviceSignature.as_ref())
            .and_then(|s| decode_base64(s).ok())
            .filter(|v| !v.is_empty()),
        account_bytes: creds
            .account
            .as_ref()
            .and_then(|a| a.details.as_ref())
            .and_then(|s| decode_base64(s).ok())
            .filter(|v| !v.is_empty()),
        platform: creds.platform.unwrap_or_else(|| "web".to_string()),
        business_name: creds
            .me
            .as_ref()
            .and_then(|m| m.verifiedName.clone())
            .unwrap_or_default(),
        push_name: creds
            .me
            .as_ref()
            .and_then(|m| m.notify.clone())
            .unwrap_or_default(),
        edge_routing_info: creds
            .routingInfo
            .as_ref()
            .and_then(|r| decode_base64(&r.as_base64_string()).ok()),
        props_hash: creds.lastPropHash,
        created_at: now,
        updated_at: now,
    };

    let mut identity_keys = Vec::new();
    if let Some(identities) = creds.signalIdentities {
        for identity in identities {
            let key_data = decode_base64(&identity.identifier_key.as_base64_string())?;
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

    let mut session = CanonicalSession::new(device);
    session.identity_keys = identity_keys;
    session.contacts = contacts;
    Ok(session)
}

/// Parse a single Baileys session file (session-{jid}_{version}.json)
pub fn parse_baileys_session_file(filename: &str, data: &str) -> Result<Vec<Session>> {
    // Extract jid and version from filename: session-{jid}_{version}.json
    // Example: session-236395184570386_1.0.json
    let session_name = filename
        .strip_prefix("session-")
        .and_then(|s| s.strip_suffix(".json"))
        .ok_or_else(|| StorageError::Parse(format!("Invalid session filename: {}", filename)))?;

    let parts: Vec<&str> = session_name.rsplitn(2, '_').collect();
    if parts.len() != 2 {
        return Err(StorageError::Parse(format!(
            "Invalid session filename format: {}",
            filename
        )));
    }

    let jid_and_device = parts[1];
    let version_str = parts[0];

    // Parse the session JSON structure: {"_sessions": {...}, "version": "v1"}
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct SessionFile {
        #[serde(default)]
        _sessions: std::collections::HashMap<String, serde_json::Value>,
        #[serde(default)]
        version: Option<String>,
    }

    let file: SessionFile = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse session file: {}", e)))?;

    let now = crate::parsers::now();

    let mut sessions = Vec::new();

    for (_session_id, session_value) in file._sessions {
        let session_data =
            serde_json::to_vec(&session_value).map_err(StorageError::Serialization)?;

        // Validate session data
        if CryptoValidator::validate_session_data(&session_data).is_ok() {
            sessions.push(Session {
                id: None,
                device_id: 0,
                their_jid: jid_and_device.to_string(),
                their_device_id: version_str.parse::<u32>().unwrap_or(0),
                session_data,
                created_at: now,
                updated_at: now,
            });
        } else {
            debug!(
                "Skipping invalid session data in {} for version {}",
                filename, version_str
            );
        }
    }

    debug!("Parsed {} sessions from file {}", sessions.len(), filename);
    Ok(sessions)
}

/// Parse a single Baileys pre-key file (pre-key-{id}.json)
pub fn parse_baileys_pre_key_file(filename: &str, data: &str) -> Result<Vec<PreKey>> {
    // Extract key ID from filename: pre-key-{id}.json
    // Example: pre-key-100.json
    let key_id_str = filename
        .strip_prefix("pre-key-")
        .and_then(|s| s.strip_suffix(".json"))
        .ok_or_else(|| StorageError::Parse(format!("Invalid pre-key filename: {}", filename)))?;

    let key_id: u32 = key_id_str
        .parse()
        .map_err(|_| StorageError::Parse(format!("Invalid key ID in filename: {}", filename)))?;

    // Pre-key file format: {"private": {"type": "Buffer", "data": "..."}, "public": {"type": "Buffer", "data": "..."}}
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct PreKeyData {
        #[serde(default)]
        private: Option<BaileysBufferData>,
        #[serde(default)]
        public: Option<BaileysBufferData>,
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct BaileysBufferData {
        #[serde(rename = "type")]
        data_type: Option<String>,
        data: String,
    }

    let pre_key_data: PreKeyData = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse pre-key file: {}", e)))?;

    let now = crate::parsers::now();

    let mut pre_keys = Vec::new();

    // Try to extract key data from the public key
    if let Some(public_key) = pre_key_data.public {
        if let Ok(decoded) = decode_base64(&public_key.data) {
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

    debug!("Parsed {} pre-keys from file {}", pre_keys.len(), filename);
    Ok(pre_keys)
}

/// Parse a single Baileys identity key file (identity-key-{jid}_{version}.json)
pub fn parse_baileys_identity_key_file(filename: &str, data: &str) -> Result<Vec<IdentityKey>> {
    // Extract jid and version from filename: identity-key-{jid}_{version}.json
    // Example: identity-key-236395184570386_1.0.json
    let key_name = filename
        .strip_prefix("identity-key-")
        .and_then(|s| s.strip_suffix(".json"))
        .ok_or_else(|| {
            StorageError::Parse(format!("Invalid identity-key filename: {}", filename))
        })?;

    let parts: Vec<&str> = key_name.rsplitn(2, '_').collect();
    if parts.len() != 2 {
        return Err(StorageError::Parse(format!(
            "Invalid identity-key filename format: {}",
            filename
        )));
    }

    let contact_id = parts[1];
    let version_str = parts[0];

    // Identity key file format: {"type": "Buffer", "data": "..."}
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct IdentityKeyData {
        #[serde(rename = "type")]
        data_type: Option<String>,
        data: String,
    }

    let key_data: IdentityKeyData = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse identity key file: {}", e)))?;

    let now = crate::parsers::now();

    let mut identity_keys = Vec::new();

    if let Ok(decoded) = decode_base64(&key_data.data) {
        let decoded = CryptoValidator::strip_signal_prefix(&decoded);
        if let Ok(validated) = CryptoValidator::validate_identity_key(&decoded) {
            // Use version-specific JID to avoid conflicts with other device versions
            // This ensures each device version's identity key is stored separately
            let their_jid = format!("{}_{}", contact_id, version_str);
            identity_keys.push(IdentityKey {
                id: None,
                device_id: 0,
                their_jid,
                their_lid: None,
                identity_key: validated,
                created_at: now,
            });
        }
    }

    debug!(
        "Parsed {} identity keys from file {}",
        identity_keys.len(),
        filename
    );
    Ok(identity_keys)
}

/// Parse a single Baileys sender key file (sender-key-{group}--{participant}.json)
pub fn parse_baileys_sender_key_file(filename: &str, data: &str) -> Result<Vec<SenderKey>> {
    // Extract group_jid and participant from filename
    // Example: sender-key-120363161500776365@g.us--271060335329480_1--0.json
    let key_name = filename
        .strip_prefix("sender-key-")
        .and_then(|s| s.strip_suffix(".json"))
        .ok_or_else(|| StorageError::Parse(format!("Invalid sender-key filename: {}", filename)))?;

    // Split by -- to get group_jid and participant parts
    let parts: Vec<&str> = key_name.split("--").collect();
    if parts.len() < 2 {
        return Err(StorageError::Parse(format!(
            "Invalid sender-key filename format: {}",
            filename
        )));
    }

    let group_jid = parts[0];
    let participant_jid = parts[1..].join("--");

    // Try to parse as direct JSON first
    let key_data: serde_json::Value = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse sender key file: {}", e)))?;

    let now = crate::parsers::now();

    let mut sender_keys = Vec::new();

    // If it's a Buffer object with type and data
    if let Some(data_str) = key_data.get("data").and_then(|v| v.as_str()) {
        if let Ok(decoded) = decode_base64(data_str) {
            if CryptoValidator::validate_sender_key_data(&decoded).is_ok() {
                sender_keys.push(SenderKey {
                    id: None,
                    device_id: 0,
                    group_jid: group_jid.to_string(),
                    participant_jid: participant_jid.to_string(),
                    sender_key_data: decoded,
                    created_at: now,
                    updated_at: now,
                });
            }
        }
    } else {
        // Otherwise serialize the whole thing as JSON
        if let Ok(serialized) = serde_json::to_vec(&key_data) {
            if CryptoValidator::validate_sender_key_data(&serialized).is_ok() {
                sender_keys.push(SenderKey {
                    id: None,
                    device_id: 0,
                    group_jid: group_jid.to_string(),
                    participant_jid: participant_jid.to_string(),
                    sender_key_data: serialized,
                    created_at: now,
                    updated_at: now,
                });
            }
        }
    }

    debug!(
        "Parsed {} sender keys from file {}",
        sender_keys.len(),
        filename
    );
    Ok(sender_keys)
}

/// Parse a single Baileys app state sync key file (app-state-sync-key-{id}.json)
pub fn parse_baileys_app_state_sync_key_file(
    filename: &str,
    data: &str,
) -> Result<Vec<AppStateKey>> {
    // Extract key id from filename: app-state-sync-key-{id}.json
    // Example: app-state-sync-key-AAAAAAT0.json
    let key_id_str = filename
        .strip_prefix("app-state-sync-key-")
        .and_then(|s| s.strip_suffix(".json"))
        .ok_or_else(|| {
            StorageError::Parse(format!("Invalid app-state-sync-key filename: {}", filename))
        })?;

    // App state key file format: {"keyData": "base64...", "fingerprint": {...}, "timestamp": "..."}
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct AppStateSyncKeyFile {
        #[serde(default)]
        keyData: Option<String>,
        fingerprint: Option<serde_json::Value>,
        timestamp: Option<String>,
    }

    let key_file: AppStateSyncKeyFile = serde_json::from_str(data).map_err(|e| {
        StorageError::Parse(format!("Failed to parse app state sync key file: {}", e))
    })?;

    let now = crate::parsers::now();

    let mut keys = Vec::new();

    if let Some(key_data_str) = key_file.keyData {
        if let Ok(decoded) = decode_base64(&key_data_str) {
            let fingerprint = key_file
                .fingerprint
                .as_ref()
                .and_then(|v| serde_json::to_vec(v).ok())
                .unwrap_or_default();

            keys.push(AppStateKey {
                id: None,
                device_id: 0,
                key_id: key_id_str.as_bytes().to_vec(),
                key_data: decoded,
                timestamp: now,
                fingerprint,
                created_at: now,
            });
        }
    }

    debug!(
        "Parsed {} app state keys from file {}",
        keys.len(),
        filename
    );
    Ok(keys)
}

/// Parse a Baileys app state sync version file (app-state-sync-version-{name}.json)
pub fn parse_baileys_app_state_version_file(filename: &str, data: &str) -> Result<AppStateVersion> {
    let name = filename
        .strip_prefix("app-state-sync-version-")
        .and_then(|s| s.strip_suffix(".json"))
        .ok_or_else(|| {
            StorageError::Parse(format!(
                "Invalid app-state-sync-version filename: {}",
                filename
            ))
        })?;

    let parsed: serde_json::Value = serde_json::from_str(data).map_err(|e| {
        StorageError::Parse(format!("Failed to parse app state version file: {}", e))
    })?;

    let version = parsed.get("version").and_then(|v| v.as_i64()).unwrap_or(0);

    let hash = parsed
        .get("hash")
        .and_then(|h| {
            // Buffer format: {type: "Buffer", data: "base64..."}
            h.get("data")
                .and_then(|d| d.as_str())
                .and_then(|s| decode_base64(s).ok())
                // Or plain base64 string
                .or_else(|| h.as_str().and_then(|s| decode_base64(s).ok()))
        })
        .unwrap_or_default();

    let state_data = serde_json::to_vec(&parsed).ok();

    let now = crate::parsers::now();

    Ok(AppStateVersion {
        id: None,
        device_id: 0,
        name: name.to_string(),
        version,
        hash,
        state_data,
        created_at: now,
        updated_at: now,
    })
}

/// Parse a Baileys contacts store file (contacts.json).
/// The file is a JSON object mapping JIDs to contact info.
/// Parse a Baileys LID mapping file (lid-mapping.json).
/// Format: { "lid": { "lid": "...", "pn": "...", "learningSource": "..." }, ... }
pub fn parse_baileys_lid_mapping_file(data: &str) -> Result<Vec<LidMapping>> {
    let map: std::collections::HashMap<String, serde_json::Value> = serde_json::from_str(data)
        .map_err(|e| StorageError::Parse(format!("Failed to parse lid-mapping.json: {}", e)))?;

    let now = crate::parsers::now();

    let mut mappings = Vec::new();
    for (lid, entry) in map {
        let phone_number = entry
            .get("pn")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let learning_source = entry
            .get("learningSource")
            .and_then(|v| v.as_str())
            .unwrap_or("migration")
            .to_string();
        if !phone_number.is_empty() {
            mappings.push(LidMapping {
                id: None,
                lid,
                phone_number,
                learning_source,
                created_at: now,
                updated_at: now,
            });
        }
    }
    debug!("Parsed {} LID mappings from Baileys", mappings.len());
    Ok(mappings)
}

pub fn parse_baileys_contacts_file(data: &str) -> Result<Vec<Contact>> {
    let contacts_map: std::collections::HashMap<String, super::BaileysContact> =
        serde_json::from_str(data).map_err(|e| {
            StorageError::Parse(format!("Failed to parse Baileys contacts file: {}", e))
        })?;

    let now = crate::parsers::now();

    let mut contacts = Vec::new();
    for (_jid, bc) in contacts_map {
        contacts.push(Contact {
            id: None,
            device_id: 0,
            their_jid: bc.id.clone(),
            first_name: String::new(),
            full_name: bc.name.unwrap_or_default(),
            push_name: bc.notify.unwrap_or_default(),
            business_name: bc.verifiedName.unwrap_or_default(),
            redacted_phone: None,
            created_at: now,
            updated_at: now,
        });
    }

    debug!(
        "Parsed {} contacts from Baileys contacts file",
        contacts.len()
    );
    Ok(contacts)
}

pub fn export_to_baileys<P: AsRef<std::path::Path>>(
    session: &CanonicalSession,
    output_dir: P,
) -> Result<()> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

    let output_dir = output_dir.as_ref();
    std::fs::create_dir_all(output_dir)?;

    let device = &session.device;

    let identity_private_bytes = device.identity_key_private.as_deref().unwrap_or(&[0u8; 32]);
    let signed_pre_key_private_bytes = device
        .signed_pre_key_private
        .as_deref()
        .unwrap_or(&[0u8; 32]);

    // Export credentials
    let creds = serde_json::json!({
        "noiseKey": {
            "public": {
                "type": "Buffer",
                "data": BASE64.encode(&device.noise_key_public)
            },
            "private": {
                "type": "Buffer",
                "data": BASE64.encode(&device.noise_key_private)
            }
        },
        // Pairing ephemeral key is only used during initial pairing and is not
        // persisted in the canonical model. Baileys regenerates it on reconnection.
        // Using zero placeholders to avoid leaking unrelated key material.
        "pairingEphemeralKeyPair": {
            "public": {
                "type": "Buffer",
                "data": BASE64.encode(vec![0u8; 32])
            },
            "private": {
                "type": "Buffer",
                "data": BASE64.encode(vec![0u8; 32])
            }
        },
        "signedIdentityKey": {
            "public": {
                "type": "Buffer",
                "data": BASE64.encode({
                    let mut key_with_prefix = vec![0x05u8];
                    key_with_prefix.extend_from_slice(&device.identity_key_public);
                    key_with_prefix
                })
            },
            "private": {
                "type": "Buffer",
                "data": BASE64.encode(identity_private_bytes)
            }
        },
        "signedPreKey": {
            "keyPair": {
                "public": {
                    "type": "Buffer",
                    "data": BASE64.encode(&device.signed_pre_key)
                },
                "private": {
                    "type": "Buffer",
                    "data": BASE64.encode(signed_pre_key_private_bytes)
                }
            },
            "keyId": device.signed_pre_key_id,
            "signature": {
                "type": "Buffer",
                "data": BASE64.encode(&device.signed_pre_key_signature)
            }
        },
        "registrationId": device.registration_id,
        "advSecretKey": device.adv_secret_key.as_deref().unwrap_or(""),
        "account": {
            "details": device.account_bytes.as_ref().map(|b| BASE64.encode(b)).unwrap_or_default(),
            "accountSignatureKey": device.adv_account_sig_key.as_ref().map(|b| BASE64.encode(b)).unwrap_or_default(),
            "accountSignature": device.adv_account_sig.as_ref().map(|b| BASE64.encode(b)).unwrap_or_default(),
            "deviceSignature": device.adv_device_sig.as_ref().map(|b| BASE64.encode(b)).unwrap_or_default()
        },
        "generation": 1,
        "me": {
            "id": device.jid.clone(),
            "name": device.push_name.clone(),
            "jid": device.jid.clone(),
            "lid": device.lid.clone()
        },
        "myAID": 1,
        "platform": device.platform.clone(),
        "lastAccountSyncTimestamp": 0,
        "phoneId": device.registration_id.to_string(),
        "firstUnuploadedPreKeyId": device.pre_key_id_offset,
        "nextPreKeyId": device.next_pre_key_id,
        "processedHistoryMessages": [],
        "accountSyncCounter": 0,
        "accountSettings": {
            "unarchiveChats": false
        },
        "registered": true,
        "pairingCode": serde_json::Value::Null,
        "lastPropHash": device.props_hash.clone(),
        "routingInfo": match &device.edge_routing_info {
            Some(data) => serde_json::json!({
                "type": "Buffer",
                "data": BASE64.encode(data)
            }),
            None => serde_json::Value::Null,
        },
        "signalIdentities": [{
            "identifier": {
                "name": device.jid.clone(),
                "deviceId": 0
            },
            "identifierKey": {
                "type": "Buffer",
                "data": BASE64.encode({
                    let mut key_with_prefix = vec![0x05u8];
                    key_with_prefix.extend_from_slice(&device.identity_key_public);
                    key_with_prefix
                })
            }
        }]
    });

    let creds_path = output_dir.join("creds.json");
    std::fs::write(
        &creds_path,
        serde_json::to_string_pretty(&creds).map_err(StorageError::Serialization)?,
    )?;

    // Export pre-keys
    for pre_key in &session.pre_keys {
        let filename = format!("pre-key-{}.json", pre_key.key_id);
        let content = serde_json::json!({
            "type": "Buffer",
            "data": BASE64.encode(&pre_key.key_data)
        });
        std::fs::write(
            output_dir.join(&filename),
            serde_json::to_string(&content).map_err(StorageError::Serialization)?,
        )?;
    }

    // Export sessions — Baileys uses filename: session-{jid}_{device_id}.json
    // The session_data is stored as-is inside a _sessions map.
    // If session_data is valid JSON, embed it directly; otherwise base64-encode the raw bytes.
    for session_entry in &session.sessions {
        let filename = format!(
            "session-{}_{}.json",
            session_entry.their_jid.replace(":", "_").replace("@", "_"),
            session_entry.their_device_id
        );

        // Try to parse session_data as JSON (Baileys stores JSON sessions)
        let session_value: serde_json::Value = serde_json::from_slice(&session_entry.session_data)
            .unwrap_or_else(|_| {
                // If not JSON, store as base64 buffer
                serde_json::json!({
                    "type": "Buffer",
                    "data": BASE64.encode(&session_entry.session_data)
                })
            });

        let content = serde_json::json!({
            "_sessions": {
                "session": session_value
            },
            "version": "v1"
        });
        std::fs::write(
            output_dir.join(&filename),
            serde_json::to_string(&content).map_err(StorageError::Serialization)?,
        )?;
    }

    // Export identity keys
    for identity_key in &session.identity_keys {
        let jid_parts: Vec<&str> = identity_key.their_jid.split('_').collect();
        let (contact_id, version) = if jid_parts.len() == 2 {
            (jid_parts[0], jid_parts[1])
        } else {
            (identity_key.their_jid.as_str(), "0")
        };

        let filename = format!("identity-key-{}_{}.json", contact_id, version);

        // Add Signal prefix (0x05) before exporting
        let mut key_with_prefix = vec![0x05u8];
        key_with_prefix.extend_from_slice(&identity_key.identity_key);

        let content = serde_json::json!({
            "type": "Buffer",
            "data": BASE64.encode(&key_with_prefix)
        });
        std::fs::write(
            output_dir.join(&filename),
            serde_json::to_string(&content).map_err(StorageError::Serialization)?,
        )?;
    }

    // Export sender keys
    for sender_key in &session.sender_keys {
        let filename = format!(
            "sender-key-{}--{}.json",
            sender_key.group_jid.replace("@", "_at_"),
            sender_key
                .participant_jid
                .replace(":", "_")
                .replace("@", "_at_")
        );
        let content = serde_json::json!({
            "type": "Buffer",
            "data": BASE64.encode(&sender_key.sender_key_data)
        });
        std::fs::write(
            output_dir.join(&filename),
            serde_json::to_string(&content).map_err(StorageError::Serialization)?,
        )?;
    }

    // Export app state sync keys
    for key in &session.app_state_keys {
        let key_id_str = std::str::from_utf8(&key.key_id).unwrap_or("unknown");
        let filename = format!("app-state-sync-key-{}.json", key_id_str);

        let fingerprint_value: serde_json::Value = if key.fingerprint.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(&key.fingerprint).unwrap_or(serde_json::json!({}))
        };

        let content = serde_json::json!({
            "keyData": BASE64.encode(&key.key_data),
            "fingerprint": fingerprint_value,
            "timestamp": key.timestamp.to_string()
        });
        std::fs::write(
            output_dir.join(&filename),
            serde_json::to_string(&content).map_err(StorageError::Serialization)?,
        )?;
    }

    // Export contacts
    if !session.contacts.is_empty() {
        let mut contacts_map = serde_json::Map::new();
        for contact in &session.contacts {
            contacts_map.insert(
                contact.their_jid.clone(),
                serde_json::json!({
                    "id": contact.their_jid,
                    "name": contact.full_name,
                    "notify": contact.push_name,
                    "verifiedName": contact.business_name,
                }),
            );
        }
        std::fs::write(
            output_dir.join("contacts.json"),
            serde_json::to_string_pretty(&serde_json::Value::Object(contacts_map))
                .map_err(StorageError::Serialization)?,
        )?;
    }

    // Export app state versions
    for version in &session.app_state_versions {
        let filename = format!("app-state-sync-version-{}.json", version.name);
        let content = if let Some(ref data) = version.state_data {
            // Try to restore original JSON
            serde_json::from_slice(data).unwrap_or_else(|_| {
                serde_json::json!({
                    "version": version.version,
                    "hash": { "type": "Buffer", "data": BASE64.encode(&version.hash) }
                })
            })
        } else {
            serde_json::json!({
                "version": version.version,
                "hash": { "type": "Buffer", "data": BASE64.encode(&version.hash) }
            })
        };
        std::fs::write(
            output_dir.join(&filename),
            serde_json::to_string_pretty(&content).map_err(StorageError::Serialization)?,
        )?;
    }

    // Export LID mappings
    if !session.lid_mappings.is_empty() {
        let mut mappings = serde_json::Map::new();
        for m in &session.lid_mappings {
            mappings.insert(
                m.lid.clone(),
                serde_json::json!({
                    "lid": m.lid,
                    "pn": m.phone_number,
                    "learningSource": m.learning_source,
                }),
            );
        }
        std::fs::write(
            output_dir.join("lid-mapping.json"),
            serde_json::to_string_pretty(&serde_json::Value::Object(mappings))
                .map_err(StorageError::Serialization)?,
        )?;
    }

    // Sidecar files for collections that Baileys format doesn't natively support.
    // These are stored as JSON arrays and re-imported by our parser.
    write_sidecar_json(output_dir, "privacy-tokens.json", &session.privacy_tokens)?;
    write_sidecar_json(output_dir, "message-secrets.json", &session.message_secrets)?;
    write_sidecar_json(output_dir, "tc-tokens.json", &session.tc_tokens)?;
    write_sidecar_json(output_dir, "chat-settings.json", &session.chat_settings)?;
    write_sidecar_json(output_dir, "paired-devices.json", &session.paired_devices)?;

    tracing::info!("Exported session to Baileys format at {:?}", output_dir);
    Ok(())
}

fn write_sidecar_json<T: serde::Serialize>(
    dir: &std::path::Path,
    name: &str,
    items: &[T],
) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    std::fs::write(
        dir.join(name),
        serde_json::to_string_pretty(items).map_err(StorageError::Serialization)?,
    )?;
    Ok(())
}
