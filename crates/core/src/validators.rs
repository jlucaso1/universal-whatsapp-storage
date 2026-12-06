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

    /// Validate pre-key data. Accepts both raw 32-byte keys (Baileys) and
    /// full protobuf PreKeyRecord blobs (whatsapp-rust, whatsmeow).
    pub fn validate_pre_key(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        if data.is_empty() {
            return Err(ValidationError::InvalidPreKey(
                "Pre-key data cannot be empty".to_string(),
            ));
        }
        Ok(data.to_vec())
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

    /// Validate that `data` is a well-formed protobuf session and return it.
    ///
    /// Use this for binary session data (whatsapp-rust, whatsmeow) where the
    /// payload is expected to be a valid protobuf message.  For JSON-based
    /// sessions (Baileys) keep using [`validate_session_data`] instead.
    pub fn validate_protobuf_session_data(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        if data.is_empty() {
            return Err(ValidationError::InvalidSessionData(
                "Session data cannot be empty".to_string(),
            ));
        }
        Self::validate_protobuf_structure(data).map_err(|e| {
            ValidationError::InvalidSessionData(format!("Corrupt protobuf session: {}", e))
        })?;
        Ok(data.to_vec())
    }

    /// Validate that `data` is a well-formed protobuf sender-key blob.
    pub fn validate_protobuf_sender_key_data(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        if data.is_empty() {
            return Err(ValidationError::InvalidSenderKey(
                "Sender key data cannot be empty".to_string(),
            ));
        }
        Self::validate_protobuf_structure(data).map_err(|e| {
            ValidationError::InvalidSenderKey(format!("Corrupt protobuf sender key: {}", e))
        })?;
        Ok(data.to_vec())
    }

    /// Validate that `data` is a well-formed protobuf pre-key blob.
    pub fn validate_protobuf_pre_key_data(data: &[u8]) -> Result<Vec<u8>, ValidationError> {
        if data.is_empty() {
            return Err(ValidationError::InvalidPreKey(
                "Pre-key data cannot be empty".to_string(),
            ));
        }
        Self::validate_protobuf_structure(data).map_err(|e| {
            ValidationError::InvalidPreKey(format!("Corrupt protobuf pre-key: {}", e))
        })?;
        Ok(data.to_vec())
    }

    /// Validate that `data` is a well-formed protobuf message.
    ///
    /// Walks the wire format and checks that:
    /// - All varint tags are valid (wire types 0-5, excluding deprecated 3 and 4)
    /// - Length-delimited fields don't extend past the end of the buffer
    /// - The entire buffer is consumed (no trailing garbage)
    ///
    /// This does **not** validate field numbers or semantic types -- just
    /// structural integrity of the wire encoding.
    pub fn validate_protobuf_structure(data: &[u8]) -> Result<(), ValidationError> {
        let mut pos = 0;

        while pos < data.len() {
            // 1. Read tag varint
            let (tag, new_pos) = Self::read_varint(data, pos)?;
            pos = new_pos;

            let wire_type = tag & 0x07;
            let field_number = tag >> 3;

            if field_number == 0 {
                return Err(ValidationError::InvalidProtobuf(
                    "field number 0 is invalid".to_string(),
                ));
            }

            match wire_type {
                // Wire type 0: varint -- skip one varint value
                0 => {
                    let (_value, new_pos) = Self::read_varint(data, pos)?;
                    pos = new_pos;
                }
                // Wire type 1: 64-bit fixed
                1 => {
                    if pos + 8 > data.len() {
                        return Err(ValidationError::InvalidProtobuf(
                            "truncated fixed64 field".to_string(),
                        ));
                    }
                    pos += 8;
                }
                // Wire type 2: length-delimited
                2 => {
                    let (length, new_pos) = Self::read_varint(data, pos)?;
                    pos = new_pos;
                    let length = length as usize;
                    if pos + length > data.len() {
                        return Err(ValidationError::InvalidProtobuf(format!(
                            "length-delimited field claims {} bytes but only {} remain",
                            length,
                            data.len() - pos
                        )));
                    }
                    pos += length;
                }
                // Wire type 5: 32-bit fixed
                5 => {
                    if pos + 4 > data.len() {
                        return Err(ValidationError::InvalidProtobuf(
                            "truncated fixed32 field".to_string(),
                        ));
                    }
                    pos += 4;
                }
                // Wire types 3, 4 (start/end group) are deprecated; anything
                // else is outright invalid.
                _ => {
                    return Err(ValidationError::InvalidProtobuf(format!(
                        "unsupported wire type {}",
                        wire_type
                    )));
                }
            }
        }

        Ok(())
    }

    /// Read a protobuf base-128 varint starting at `pos`.
    /// Returns `(value, new_pos)` or an error if the data is truncated or the
    /// varint exceeds 10 bytes (the maximum for a 64-bit value).
    fn read_varint(data: &[u8], mut pos: usize) -> Result<(u64, usize), ValidationError> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;

        loop {
            if pos >= data.len() {
                return Err(ValidationError::InvalidProtobuf(
                    "truncated varint".to_string(),
                ));
            }
            let byte = data[pos];
            pos += 1;

            value |= ((byte & 0x7F) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok((value, pos));
            }

            shift += 7;
            if shift >= 70 {
                return Err(ValidationError::InvalidProtobuf(
                    "varint too long (> 10 bytes)".to_string(),
                ));
            }
        }
    }

    pub fn strip_signal_prefix(data: &[u8]) -> Vec<u8> {
        if data.len() == 33 && data[0] == 0x05 {
            data[1..].to_vec()
        } else {
            data.to_vec()
        }
    }

    /// Derive a Curve25519 public key from a 32-byte private key.
    /// Uses X25519 base point multiplication (private_key * G).
    /// Returns 32 bytes of the public key (without Signal 0x05 prefix).
    pub fn derive_public_key(private_key: &[u8]) -> Option<Vec<u8>> {
        let key = wacore_libsignal::core::PrivateKey::deserialize(private_key).ok()?;
        Some(key.public_key().ok()?.public_key_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::CryptoValidator;

    #[test]
    fn derives_the_rfc7748_section_6_1_public_key() {
        let private_key = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let public_key = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];

        assert_eq!(
            CryptoValidator::derive_public_key(&private_key).as_deref(),
            Some(public_key.as_slice())
        );
        assert!(CryptoValidator::derive_public_key(&private_key[..31]).is_none());
    }
}
