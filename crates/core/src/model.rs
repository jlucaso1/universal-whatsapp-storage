use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: Option<i64>,
    pub jid: String,
    pub lid: Option<String>,
    pub phone_number: Option<String>,
    pub registration_id: u32,
    pub noise_key_public: Vec<u8>,
    pub noise_key_private: Vec<u8>,
    pub identity_key_public: Vec<u8>,
    pub identity_key_private: Option<Vec<u8>>,
    pub signed_pre_key: Vec<u8>,
    pub signed_pre_key_id: u32,
    pub signed_pre_key_signature: Vec<u8>,
    pub signed_pre_key_private: Option<Vec<u8>>,
    pub pre_key_id_offset: u32,
    pub next_pre_key_id: u32,
    pub adv_secret_key: Option<String>,
    pub adv_account_sig_key: Option<Vec<u8>>,
    pub adv_account_sig: Option<Vec<u8>>,
    pub adv_device_sig: Option<Vec<u8>>,
    pub account_bytes: Option<Vec<u8>>,
    pub platform: String,
    pub business_name: String,
    pub push_name: String,
    pub edge_routing_info: Option<Vec<u8>>,
    pub props_hash: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityKey {
    pub id: Option<i64>,
    pub device_id: i64,
    pub their_jid: String,
    pub their_lid: Option<String>,
    pub identity_key: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKey {
    pub id: Option<i64>,
    pub device_id: i64,
    pub key_id: u32,
    pub key_data: Vec<u8>,
    pub uploaded: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: Option<i64>,
    pub device_id: i64,
    pub their_jid: String,
    pub their_device_id: u32,
    pub session_data: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKey {
    pub id: Option<i64>,
    pub device_id: i64,
    pub group_jid: String,
    pub participant_jid: String,
    pub sender_key_data: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStateKey {
    pub id: Option<i64>,
    pub device_id: i64,
    pub key_id: Vec<u8>,
    pub key_data: Vec<u8>,
    pub timestamp: i64,
    pub fingerprint: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStateVersion {
    pub id: Option<i64>,
    pub device_id: i64,
    pub name: String,
    pub version: i64,
    pub hash: Vec<u8>,
    pub state_data: Option<Vec<u8>>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LidMapping {
    pub id: Option<i64>,
    pub lid: String,
    pub phone_number: String,
    pub learning_source: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyToken {
    pub id: Option<i64>,
    pub device_id: i64,
    pub their_jid: String,
    pub token_data: Vec<u8>,
    pub timestamp: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSecret {
    pub id: Option<i64>,
    pub device_id: i64,
    pub chat_jid: String,
    pub sender_jid: String,
    pub message_id: String,
    pub key_data: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcToken {
    pub id: Option<i64>,
    pub device_id: i64,
    pub jid: String,
    pub token_data: Vec<u8>,
    pub token_timestamp: Option<i64>,
    pub sender_timestamp: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    pub id: Option<i64>,
    pub device_id: i64,
    pub their_jid: String,
    pub first_name: String,
    pub full_name: String,
    pub push_name: String,
    pub business_name: String,
    pub redacted_phone: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatSettings {
    pub id: Option<i64>,
    pub device_id: i64,
    pub chat_jid: String,
    pub muted_until: i64,
    pub pinned: bool,
    pub archived: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDevice {
    pub id: Option<i64>,
    pub device_id: i64,
    pub device_jid: String,
    pub device_name: Option<String>,
    pub is_primary: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationSource {
    pub id: Option<i64>,
    pub device_id: i64,
    pub source_library: String,
    pub source_version: Option<String>,
    pub original_jid: Option<String>,
    pub migrated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalSession {
    pub device: Device,
    pub identity_keys: Vec<IdentityKey>,
    pub pre_keys: Vec<PreKey>,
    pub sessions: Vec<Session>,
    pub sender_keys: Vec<SenderKey>,
    pub app_state_keys: Vec<AppStateKey>,
    pub app_state_versions: Vec<AppStateVersion>,
    pub lid_mappings: Vec<LidMapping>,
    pub privacy_tokens: Vec<PrivacyToken>,
    pub message_secrets: Vec<MessageSecret>,
    pub tc_tokens: Vec<TcToken>,
    pub contacts: Vec<Contact>,
    pub chat_settings: Vec<ChatSettings>,
    pub paired_devices: Vec<PairedDevice>,
}

impl CanonicalSession {
    /// Create a new CanonicalSession with all collections empty.
    /// Use the builder methods to populate only what the parser supports.
    pub fn new(device: Device) -> Self {
        Self {
            device,
            identity_keys: Vec::new(),
            pre_keys: Vec::new(),
            sessions: Vec::new(),
            sender_keys: Vec::new(),
            app_state_keys: Vec::new(),
            app_state_versions: Vec::new(),
            lid_mappings: Vec::new(),
            privacy_tokens: Vec::new(),
            message_secrets: Vec::new(),
            tc_tokens: Vec::new(),
            contacts: Vec::new(),
            chat_settings: Vec::new(),
            paired_devices: Vec::new(),
        }
    }
}

impl Default for Device {
    fn default() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        Self {
            id: None,
            jid: String::new(),
            lid: None,
            phone_number: None,
            registration_id: 0,
            noise_key_public: vec![0u8; 32],
            noise_key_private: vec![0u8; 32],
            identity_key_public: vec![0u8; 32],
            identity_key_private: None,
            signed_pre_key: vec![0u8; 32],
            signed_pre_key_id: 0,
            signed_pre_key_signature: vec![0u8; 64],
            signed_pre_key_private: None,
            pre_key_id_offset: 0,
            next_pre_key_id: 0,
            adv_secret_key: None,
            adv_account_sig_key: None,
            adv_account_sig: None,
            adv_device_sig: None,
            account_bytes: None,
            platform: String::new(),
            business_name: String::new(),
            push_name: String::new(),
            edge_routing_info: None,
            props_hash: None,
            created_at: now,
            updated_at: now,
        }
    }
}
