use thiserror::Error;

#[derive(Error, Debug)]
pub enum ValidationError {
    #[error("Invalid key length: expected {expected}, got {actual} for {key_name}")]
    InvalidLength {
        key_name: String,
        expected: usize,
        actual: usize,
    },

    #[error("Invalid noise key: {0}")]
    InvalidNoiseKey(String),

    #[error("Invalid identity key: {0}")]
    InvalidIdentityKey(String),

    #[error("Invalid signed pre-key signature: {0}")]
    InvalidSignature(String),

    #[error("Invalid session data: {0}")]
    InvalidSessionData(String),

    #[error("Invalid sender key: {0}")]
    InvalidSenderKey(String),

    #[error("Invalid pre-key: {0}")]
    InvalidPreKey(String),

    #[error("Invalid protobuf: {0}")]
    InvalidProtobuf(String),

    #[error("Missing required field: {0}")]
    MissingField(String),
}

pub struct CryptoValidator;

impl CryptoValidator {
    pub const NOISE_KEY_LENGTH: usize = 32;
    pub const IDENTITY_KEY_LENGTH: usize = 32;
    pub const SIGNATURE_LENGTH: usize = 64;
    pub const SIGNED_PRE_KEY_LENGTH: usize = 32;
    pub const PRE_KEY_LENGTH: usize = 32;
    pub const APP_STATE_HASH_LENGTH: usize = 128;

    pub fn validate_noise_key_public(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        Self::validate_fixed_length(data, Self::NOISE_KEY_LENGTH, "noise_key_public")
    }

    pub fn validate_noise_key_private(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        Self::validate_fixed_length(data, Self::NOISE_KEY_LENGTH, "noise_key_private")
    }

    pub fn validate_identity_key(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        Self::validate_fixed_length(data, Self::IDENTITY_KEY_LENGTH, "identity_key")
    }

    pub fn validate_signed_pre_key(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        Self::validate_fixed_length(data, Self::SIGNED_PRE_KEY_LENGTH, "signed_pre_key")
    }

    pub fn validate_signature(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        Self::validate_fixed_length(data, Self::SIGNATURE_LENGTH, "signature")
    }

    pub fn validate_pre_key(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        Self::validate_fixed_length(data, Self::PRE_KEY_LENGTH, "pre_key")
    }

    pub fn validate_app_state_hash(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        Self::validate_fixed_length(data, Self::APP_STATE_HASH_LENGTH, "app_state_hash")
    }

    fn validate_fixed_length(
        data: &[u8],
        expected: usize,
        key_name: &str,
    ) -> Result<Vec<u8>, ValidationError> {
        let actual = data.len();
        if actual != expected {
            return Err(ValidationError::InvalidLength {
                key_name: key_name.to_string(),
                expected,
                actual,
            });
        }
        Ok(data.to_vec())
    }

    pub fn validate_registration_id(rid: u32) -> Result<u32, ValidationError> {
        if rid == 0 {
            return Err(ValidationError::InvalidLength {
                key_name: "registration_id".to_string(),
                expected: 1,
                actual: rid as usize,
            });
        }
        Ok(rid)
    }

    pub fn validate_signed_pre_key_id(key_id: u32) -> Result<u32, ValidationError> {
        if key_id >= 16777216 {
            return Err(ValidationError::InvalidLength {
                key_name: "signed_pre_key_id".to_string(),
                expected: 0,
                actual: key_id as usize,
            });
        }
        Ok(key_id)
    }

    pub fn validate_session_data(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        if data.is_empty() {
            return Err(ValidationError::InvalidSessionData(
                "Session data cannot be empty".to_string(),
            ));
        }
        Ok(data.to_vec())
    }

    pub fn validate_sender_key_data(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        if data.is_empty() {
            return Err(ValidationError::InvalidSenderKey(
                "Sender key data cannot be empty".to_string(),
            ));
        }
        Ok(data.to_vec())
    }

    pub fn strip_signal_prefix(data: &[u8]) -> Vec<u8> {
        if data.len() == 33 && data[0] == 0x05 {
            data[1..].to_vec()
        } else {
            data.to_vec()
        }
    }
}
