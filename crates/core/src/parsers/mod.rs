use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::Deserialize;
use std::collections::HashMap;

use crate::model::*;
use crate::validators::CryptoValidator;
use crate::{Result, StorageError};

pub mod baileys;
pub mod sigilo;
pub mod whatsapp_rust;
pub mod whatsmeow;

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysCredsJson {
    #[serde(rename = "noiseKey")]
    pub noise_key: BaileysKeyPair,
    #[serde(rename = "signedIdentityKey")]
    pub signed_identity_key: BaileysKeyPair,
    #[serde(rename = "signedPreKey")]
    pub signed_pre_key: BaileysSignedPreKey,
    pub registrationId: u32,
    #[serde(default)]
    pub advSecretKey: Option<String>,
    #[serde(default)]
    pub account: Option<BaileysAccountBytes>,
    #[serde(default)]
    pub signalIdentities: Option<Vec<BaileysSignalIdentity>>,
    #[serde(default)]
    pub me: Option<BaileysContact>,
    #[serde(default)]
    pub myAppStateKeyId: Option<String>,
    #[serde(default)]
    pub firstUnuploadedPreKeyId: u32,
    #[serde(default)]
    pub nextPreKeyId: u32,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub accountSettings: Option<BaileysAccountSettings>,
    #[serde(default)]
    pub registered: Option<bool>,
    #[serde(default)]
    pub lastPropHash: Option<String>,
    #[serde(default)]
    pub routingInfo: Option<BaileysKeyData>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum BaileysKeyData {
    #[serde(rename_all = "camelCase")]
    Buffer {
        #[serde(rename = "type")]
        type_: String,
        data: String,
    },
    String(String),
}

impl BaileysKeyData {
    pub fn to_string(&self) -> String {
        match self {
            BaileysKeyData::Buffer { data, .. } => data.clone(),
            BaileysKeyData::String(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysKeyPair {
    pub public: BaileysKeyData,
    pub private: BaileysKeyData,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysSignedPreKey {
    pub keyPair: BaileysKeyPair,
    pub signature: BaileysKeyData,
    pub keyId: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysAccountBytes {
    #[serde(default)]
    pub details: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysSignalIdentity {
    pub identifier: BaileysProtocolAddress,
    #[serde(rename = "identifierKey")]
    pub identifier_key: BaileysKeyData,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysProtocolAddress {
    pub name: String,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deviceId: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysContact {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub notify: Option<String>,
    #[serde(default)]
    pub verifiedName: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysAccountSettings {
    #[serde(default)]
    pub unarchiveChats: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysSessionStore {
    #[serde(default)]
    pub sessions: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysPreKeyStore {
    #[serde(default)]
    pub preKeys: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub signedPreKeys: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysSenderKeyStore {
    #[serde(default)]
    pub senderKeys: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysAppStateKey {
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub keyData: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysAppStateStore {
    #[serde(default)]
    pub appStateKeys: HashMap<String, BaileysAppStateKey>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BaileysLidMap {
    #[serde(default)]
    pub pn: Option<String>,
    #[serde(default)]
    pub lid: Option<String>,
}

pub fn decode_base64(data: &str) -> Result<Vec<u8>> {
    BASE64
        .decode(data)
        .map_err(|e| StorageError::Parse(format!("Base64 decode error: {}", e)))
}

pub fn decode_optional_base64(data: Option<String>) -> Result<Option<Vec<u8>>> {
    match data {
        Some(s) if !s.is_empty() => Ok(Some(decode_base64(&s)?)),
        _ => Ok(None),
    }
}
