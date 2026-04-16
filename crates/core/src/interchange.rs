//! Strongly-typed interchange format for WhatsApp session import/export.
//!
//! This module defines the JSON schema that serves as the universal interchange format
//! between all WhatsApp libraries (Baileys, whatsmeow, whatsapp-rust, Sigilo).
//!
//! The schema is:
//! - Versioned (`schema_version` field) for forward compatibility
//! - Base64-encoded for all binary data (keys, sessions, etc.)
//! - Documented via `utoipa::ToSchema` for auto-generated OpenAPI specs
//! - Validated via `CryptoValidator` on import
//!
//! ## Usage from external tools
//!
//! Any tool that can produce this JSON can import into Veloz/universal-whatsapp-storage:
//! ```json
//! POST /api/sessions/{id}/import
//! Content-Type: application/json
//! {
//!   "schema_version": 1,
//!   "device": { "jid": "5511999@s.whatsapp.net", ... },
//!   "pre_keys": [...],
//!   ...
//! }
//! ```

use serde::{Deserialize, Serialize};

#[cfg(feature = "openapi")]
use utoipa::ToSchema;

/// Top-level interchange format for a complete WhatsApp session.
///
/// All binary fields are base64-encoded strings.
/// Optional fields can be omitted — only `device` is required.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
    "schema_version": 1,
    "device": {
        "jid": "5511999990000@s.whatsapp.net",
        "registration_id": 12345,
        "noise_key_public": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "noise_key_private": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
    }
})))]
pub struct SessionExport {
    /// Schema version. Currently 1.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,

    /// Core device credentials and cryptographic keys.
    pub device: DeviceExport,

    /// Other users' identity keys.
    #[serde(default)]
    pub identity_keys: Vec<IdentityKeyExport>,

    /// One-time pre-keys for Signal Protocol key exchange.
    #[serde(default)]
    pub pre_keys: Vec<PreKeyExport>,

    /// Active Signal Protocol sessions with contacts.
    #[serde(default)]
    pub sessions: Vec<SessionDataExport>,

    /// Group encryption sender keys.
    #[serde(default)]
    pub sender_keys: Vec<SenderKeyExport>,

    /// App state synchronization keys.
    #[serde(default)]
    pub app_state_keys: Vec<AppStateKeyExport>,

    /// App state version tracking.
    #[serde(default)]
    pub app_state_versions: Vec<AppStateVersionExport>,

    /// LID (Linked ID) to phone number mappings.
    #[serde(default)]
    pub lid_mappings: Vec<LidMappingExport>,

    /// Per-contact trusted contact privacy tokens.
    #[serde(default)]
    pub privacy_tokens: Vec<PrivacyTokenExport>,

    /// Per-message encryption secrets.
    #[serde(default)]
    pub message_secrets: Vec<MessageSecretExport>,

    /// Trusted contact tokens (similar to privacy_tokens).
    #[serde(default)]
    pub tc_tokens: Vec<TcTokenExport>,

    /// Contact information.
    #[serde(default)]
    pub contacts: Vec<ContactExport>,

    /// Per-chat settings (mute, pin, archive).
    #[serde(default)]
    pub chat_settings: Vec<ChatSettingsExport>,

    /// Paired companion devices.
    #[serde(default)]
    pub paired_devices: Vec<PairedDeviceExport>,
}

fn default_schema_version() -> u32 {
    1
}

/// Core device credentials. All key fields are base64-encoded.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DeviceExport {
    /// WhatsApp JID (e.g., "5511999990000@s.whatsapp.net")
    pub jid: String,

    /// Linked ID (e.g., "100000012345678@lid")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lid: Option<String>,

    /// Phone number without @ suffix (e.g., "5511999990000")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<String>,

    /// Signal Protocol registration ID
    pub registration_id: u32,

    /// Noise protocol public key (32 bytes, base64)
    pub noise_key_public: String,

    /// Noise protocol private key (32 bytes, base64)
    pub noise_key_private: String,

    /// Identity public key (32 bytes, base64, without 0x05 prefix)
    pub identity_key_public: String,

    /// Identity private key (32 bytes, base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_key_private: Option<String>,

    /// Signed pre-key public key (32 bytes, base64)
    pub signed_pre_key: String,

    /// Signed pre-key ID
    pub signed_pre_key_id: u32,

    /// Signed pre-key signature (64 bytes, base64)
    pub signed_pre_key_signature: String,

    /// Signed pre-key private key (32 bytes, base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_pre_key_private: Option<String>,

    /// First unuploaded pre-key ID offset
    #[serde(default)]
    pub pre_key_id_offset: u32,

    /// Next pre-key ID to generate
    #[serde(default)]
    pub next_pre_key_id: u32,

    /// ADV secret key (base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adv_secret_key: Option<String>,

    /// ADV account signature key (32 bytes, base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adv_account_sig_key: Option<String>,

    /// ADV account signature (64 bytes, base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adv_account_sig: Option<String>,

    /// ADV device signature (64 bytes, base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adv_device_sig: Option<String>,

    /// ADV signed device identity details (protobuf, base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_bytes: Option<String>,

    /// Platform identifier (e.g., "web", "smba", "rust")
    #[serde(default)]
    pub platform: String,

    /// Business verification name
    #[serde(default)]
    pub business_name: String,

    /// User's display name
    #[serde(default)]
    pub push_name: String,

    /// Edge routing info for optimized reconnection (base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_routing_info: Option<String>,

    /// A/B experiment config hash
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub props_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IdentityKeyExport {
    /// JID of the contact
    pub their_jid: String,
    /// Identity key (32 bytes, base64)
    pub identity_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct PreKeyExport {
    /// Pre-key ID
    pub key_id: u32,
    /// Key data (base64, 32 bytes for raw or 70+ bytes for protobuf record)
    pub key_data: String,
    /// Whether this key has been uploaded to WhatsApp servers
    #[serde(default)]
    pub uploaded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SessionDataExport {
    /// JID of the contact
    pub their_jid: String,
    /// Device ID of the contact
    #[serde(default)]
    pub their_device_id: u32,
    /// Session data (base64, protobuf or JSON-serialized)
    pub session_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SenderKeyExport {
    /// Group JID
    pub group_jid: String,
    /// Participant JID
    #[serde(default)]
    pub participant_jid: String,
    /// Sender key data (base64)
    pub sender_key_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AppStateKeyExport {
    /// Key ID (base64)
    pub key_id: String,
    /// Key data (base64)
    pub key_data: String,
    /// Unix timestamp
    #[serde(default)]
    pub timestamp: i64,
    /// Fingerprint data (base64 or JSON string)
    #[serde(default)]
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AppStateVersionExport {
    /// Collection name (e.g., "critical_block", "regular")
    pub name: String,
    /// Version number
    #[serde(default)]
    pub version: i64,
    /// Hash (base64)
    #[serde(default)]
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct LidMappingExport {
    /// LID user part
    pub lid: String,
    /// Phone number user part
    pub phone_number: String,
    /// How the mapping was learned
    #[serde(default)]
    pub learning_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct PrivacyTokenExport {
    /// Contact JID
    pub their_jid: String,
    /// Token data (base64)
    pub token_data: String,
    /// Unix timestamp
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct MessageSecretExport {
    /// Chat JID
    pub chat_jid: String,
    /// Sender JID
    pub sender_jid: String,
    /// Message ID
    pub message_id: String,
    /// Key data (base64)
    pub key_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TcTokenExport {
    /// Contact JID
    pub jid: String,
    /// Token data (base64)
    pub token_data: String,
    /// Token timestamp
    #[serde(default)]
    pub token_timestamp: Option<i64>,
    /// Sender timestamp
    #[serde(default)]
    pub sender_timestamp: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ContactExport {
    /// Contact JID
    pub their_jid: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub push_name: String,
    #[serde(default)]
    pub business_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ChatSettingsExport {
    pub chat_jid: String,
    #[serde(default)]
    pub muted_until: i64,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub archived: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct PairedDeviceExport {
    pub device_jid: String,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub is_primary: bool,
}
