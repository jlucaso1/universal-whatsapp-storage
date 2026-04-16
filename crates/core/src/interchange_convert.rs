//! Conversion between interchange format (base64 JSON) and canonical model (raw bytes).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

use crate::interchange::*;
use crate::model::*;
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
use crate::{Result, StorageError};

fn b64_encode(data: &[u8]) -> String {
    BASE64.encode(data)
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() {
        return Ok(vec![]);
    }
    BASE64
        .decode(s)
        .map_err(|e| StorageError::Parse(format!("Invalid base64: {}", e)))
}

fn b64_decode_opt(s: &Option<String>) -> Result<Option<Vec<u8>>> {
    match s {
        Some(s) if !s.is_empty() => Ok(Some(b64_decode(s)?)),
        _ => Ok(None),
    }
}

/// Convert a `CanonicalSession` (raw bytes) to `SessionExport` (base64 JSON).
pub fn to_export(session: &CanonicalSession) -> SessionExport {
    let d = &session.device;
    SessionExport {
        schema_version: 1,
        device: DeviceExport {
            jid: d.jid.clone(),
            lid: d.lid.clone(),
            phone_number: d.phone_number.clone(),
            registration_id: d.registration_id,
            noise_key_public: b64_encode(&d.noise_key_public),
            noise_key_private: b64_encode(&d.noise_key_private),
            identity_key_public: b64_encode(&d.identity_key_public),
            identity_key_private: d.identity_key_private.as_deref().map(b64_encode),
            signed_pre_key: b64_encode(&d.signed_pre_key),
            signed_pre_key_id: d.signed_pre_key_id,
            signed_pre_key_signature: b64_encode(&d.signed_pre_key_signature),
            signed_pre_key_private: d.signed_pre_key_private.as_deref().map(b64_encode),
            pre_key_id_offset: d.pre_key_id_offset,
            next_pre_key_id: d.next_pre_key_id,
            adv_secret_key: d.adv_secret_key.clone(),
            adv_account_sig_key: d.adv_account_sig_key.as_deref().map(b64_encode),
            adv_account_sig: d.adv_account_sig.as_deref().map(b64_encode),
            adv_device_sig: d.adv_device_sig.as_deref().map(b64_encode),
            account_bytes: d.account_bytes.as_deref().map(b64_encode),
            platform: d.platform.clone(),
            business_name: d.business_name.clone(),
            push_name: d.push_name.clone(),
            edge_routing_info: d.edge_routing_info.as_deref().map(b64_encode),
            props_hash: d.props_hash.clone(),
        },
        identity_keys: session
            .identity_keys
            .iter()
            .map(|k| IdentityKeyExport {
                their_jid: k.their_jid.clone(),
                identity_key: b64_encode(&k.identity_key),
            })
            .collect(),
        pre_keys: session
            .pre_keys
            .iter()
            .map(|k| PreKeyExport {
                key_id: k.key_id,
                key_data: b64_encode(&k.key_data),
                uploaded: k.uploaded,
            })
            .collect(),
        sessions: session
            .sessions
            .iter()
            .map(|s| SessionDataExport {
                their_jid: s.their_jid.clone(),
                their_device_id: s.their_device_id,
                session_data: b64_encode(&s.session_data),
            })
            .collect(),
        sender_keys: session
            .sender_keys
            .iter()
            .map(|k| SenderKeyExport {
                group_jid: k.group_jid.clone(),
                participant_jid: k.participant_jid.clone(),
                sender_key_data: b64_encode(&k.sender_key_data),
            })
            .collect(),
        app_state_keys: session
            .app_state_keys
            .iter()
            .map(|k| AppStateKeyExport {
                key_id: b64_encode(&k.key_id),
                key_data: b64_encode(&k.key_data),
                timestamp: k.timestamp,
                fingerprint: b64_encode(&k.fingerprint),
            })
            .collect(),
        app_state_versions: session
            .app_state_versions
            .iter()
            .map(|v| AppStateVersionExport {
                name: v.name.clone(),
                version: v.version,
                hash: b64_encode(&v.hash),
            })
            .collect(),
        lid_mappings: session
            .lid_mappings
            .iter()
            .map(|m| LidMappingExport {
                lid: m.lid.clone(),
                phone_number: m.phone_number.clone(),
                learning_source: m.learning_source.clone(),
            })
            .collect(),
        privacy_tokens: session
            .privacy_tokens
            .iter()
            .map(|t| PrivacyTokenExport {
                their_jid: t.their_jid.clone(),
                token_data: b64_encode(&t.token_data),
                timestamp: t.timestamp,
            })
            .collect(),
        message_secrets: session
            .message_secrets
            .iter()
            .map(|s| MessageSecretExport {
                chat_jid: s.chat_jid.clone(),
                sender_jid: s.sender_jid.clone(),
                message_id: s.message_id.clone(),
                key_data: b64_encode(&s.key_data),
            })
            .collect(),
        tc_tokens: session
            .tc_tokens
            .iter()
            .map(|t| TcTokenExport {
                jid: t.jid.clone(),
                token_data: b64_encode(&t.token_data),
                token_timestamp: t.token_timestamp,
                sender_timestamp: t.sender_timestamp,
            })
            .collect(),
        contacts: session
            .contacts
            .iter()
            .map(|c| ContactExport {
                their_jid: c.their_jid.clone(),
                first_name: c.first_name.clone(),
                full_name: c.full_name.clone(),
                push_name: c.push_name.clone(),
                business_name: c.business_name.clone(),
            })
            .collect(),
        chat_settings: session
            .chat_settings
            .iter()
            .map(|s| ChatSettingsExport {
                chat_jid: s.chat_jid.clone(),
                muted_until: s.muted_until,
                pinned: s.pinned,
                archived: s.archived,
            })
            .collect(),
        paired_devices: session
            .paired_devices
            .iter()
            .map(|d| PairedDeviceExport {
                device_jid: d.device_jid.clone(),
                device_name: d.device_name.clone(),
                is_primary: d.is_primary,
            })
            .collect(),
    }
}

/// Convert a `SessionExport` (base64 JSON) to `CanonicalSession` (raw bytes).
/// Validates all cryptographic key lengths.
pub fn from_export(export: &SessionExport) -> Result<CanonicalSession> {
    let d = &export.device;
    let ts = now();

    let noise_key_public = b64_decode(&d.noise_key_public)?;
    let noise_key_private = b64_decode(&d.noise_key_private)?;
    let identity_key_public = b64_decode(&d.identity_key_public)?;
    let signed_pre_key = b64_decode(&d.signed_pre_key)?;
    let signed_pre_key_signature = b64_decode(&d.signed_pre_key_signature)?;

    // Validate critical key lengths
    if noise_key_public.len() != 32 {
        return Err(StorageError::Parse(format!(
            "noise_key_public must be 32 bytes, got {}",
            noise_key_public.len()
        )));
    }
    if noise_key_private.len() != 32 {
        return Err(StorageError::Parse(format!(
            "noise_key_private must be 32 bytes, got {}",
            noise_key_private.len()
        )));
    }
    if identity_key_public.len() != 32 {
        return Err(StorageError::Parse(format!(
            "identity_key_public must be 32 bytes, got {}",
            identity_key_public.len()
        )));
    }
    if signed_pre_key.len() != 32 {
        return Err(StorageError::Parse(format!(
            "signed_pre_key must be 32 bytes, got {}",
            signed_pre_key.len()
        )));
    }
    if signed_pre_key_signature.len() != 64 {
        return Err(StorageError::Parse(format!(
            "signed_pre_key_signature must be 64 bytes, got {}",
            signed_pre_key_signature.len()
        )));
    }

    let device = Device {
        id: None,
        jid: d.jid.clone(),
        lid: d.lid.clone(),
        phone_number: d.phone_number.clone(),
        registration_id: d.registration_id,
        noise_key_public,
        noise_key_private,
        identity_key_public,
        identity_key_private: b64_decode_opt(&d.identity_key_private)?,
        signed_pre_key,
        signed_pre_key_id: d.signed_pre_key_id,
        signed_pre_key_signature,
        signed_pre_key_private: b64_decode_opt(&d.signed_pre_key_private)?,
        pre_key_id_offset: d.pre_key_id_offset,
        next_pre_key_id: d.next_pre_key_id,
        adv_secret_key: d.adv_secret_key.clone(),
        adv_account_sig_key: b64_decode_opt(&d.adv_account_sig_key)?,
        adv_account_sig: b64_decode_opt(&d.adv_account_sig)?,
        adv_device_sig: b64_decode_opt(&d.adv_device_sig)?,
        account_bytes: b64_decode_opt(&d.account_bytes)?,
        platform: d.platform.clone(),
        business_name: d.business_name.clone(),
        push_name: d.push_name.clone(),
        edge_routing_info: b64_decode_opt(&d.edge_routing_info)?,
        props_hash: d.props_hash.clone(),
        created_at: ts,
        updated_at: ts,
    };

    let mut session = CanonicalSession::new(device);

    session.identity_keys = export
        .identity_keys
        .iter()
        .map(|k| -> Result<IdentityKey> {
            Ok(IdentityKey {
                id: None,
                device_id: 0,
                their_jid: k.their_jid.clone(),
                their_lid: None,
                identity_key: b64_decode(&k.identity_key)?,
                created_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.pre_keys = export
        .pre_keys
        .iter()
        .map(|k| -> Result<PreKey> {
            Ok(PreKey {
                id: None,
                device_id: 0,
                key_id: k.key_id,
                key_data: b64_decode(&k.key_data)?,
                uploaded: k.uploaded,
                created_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.sessions = export
        .sessions
        .iter()
        .map(|s| -> Result<Session> {
            Ok(Session {
                id: None,
                device_id: 0,
                their_jid: s.their_jid.clone(),
                their_device_id: s.their_device_id,
                session_data: b64_decode(&s.session_data)?,
                created_at: ts,
                updated_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.sender_keys = export
        .sender_keys
        .iter()
        .map(|k| -> Result<SenderKey> {
            Ok(SenderKey {
                id: None,
                device_id: 0,
                group_jid: k.group_jid.clone(),
                participant_jid: k.participant_jid.clone(),
                sender_key_data: b64_decode(&k.sender_key_data)?,
                created_at: ts,
                updated_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.app_state_keys = export
        .app_state_keys
        .iter()
        .map(|k| -> Result<AppStateKey> {
            Ok(AppStateKey {
                id: None,
                device_id: 0,
                key_id: b64_decode(&k.key_id)?,
                key_data: b64_decode(&k.key_data)?,
                timestamp: k.timestamp,
                fingerprint: b64_decode(&k.fingerprint)?,
                created_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.app_state_versions = export
        .app_state_versions
        .iter()
        .map(|v| -> Result<AppStateVersion> {
            Ok(AppStateVersion {
                id: None,
                device_id: 0,
                name: v.name.clone(),
                version: v.version,
                hash: b64_decode(&v.hash)?,
                state_data: None,
                created_at: ts,
                updated_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.lid_mappings = export
        .lid_mappings
        .iter()
        .map(|m| LidMapping {
            id: None,
            lid: m.lid.clone(),
            phone_number: m.phone_number.clone(),
            learning_source: m.learning_source.clone(),
            created_at: ts,
            updated_at: ts,
        })
        .collect();

    session.privacy_tokens = export
        .privacy_tokens
        .iter()
        .map(|t| -> Result<PrivacyToken> {
            Ok(PrivacyToken {
                id: None,
                device_id: 0,
                their_jid: t.their_jid.clone(),
                token_data: b64_decode(&t.token_data)?,
                timestamp: t.timestamp,
                created_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.message_secrets = export
        .message_secrets
        .iter()
        .map(|s| -> Result<MessageSecret> {
            Ok(MessageSecret {
                id: None,
                device_id: 0,
                chat_jid: s.chat_jid.clone(),
                sender_jid: s.sender_jid.clone(),
                message_id: s.message_id.clone(),
                key_data: b64_decode(&s.key_data)?,
                created_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.tc_tokens = export
        .tc_tokens
        .iter()
        .map(|t| -> Result<TcToken> {
            Ok(TcToken {
                id: None,
                device_id: 0,
                jid: t.jid.clone(),
                token_data: b64_decode(&t.token_data)?,
                token_timestamp: t.token_timestamp,
                sender_timestamp: t.sender_timestamp,
                updated_at: ts,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    session.contacts = export
        .contacts
        .iter()
        .map(|c| Contact {
            id: None,
            device_id: 0,
            their_jid: c.their_jid.clone(),
            first_name: c.first_name.clone(),
            full_name: c.full_name.clone(),
            push_name: c.push_name.clone(),
            business_name: c.business_name.clone(),
            redacted_phone: None,
            created_at: ts,
            updated_at: ts,
        })
        .collect();

    session.chat_settings = export
        .chat_settings
        .iter()
        .map(|s| ChatSettings {
            id: None,
            device_id: 0,
            chat_jid: s.chat_jid.clone(),
            muted_until: s.muted_until,
            pinned: s.pinned,
            archived: s.archived,
            created_at: ts,
            updated_at: ts,
        })
        .collect();

    session.paired_devices = export
        .paired_devices
        .iter()
        .map(|d| PairedDevice {
            id: None,
            device_id: 0,
            device_jid: d.device_jid.clone(),
            device_name: d.device_name.clone(),
            is_primary: d.is_primary,
            created_at: ts,
        })
        .collect();

    Ok(session)
}
