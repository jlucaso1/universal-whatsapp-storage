use crate::validators::{CryptoValidator, ValidationError};

#[test]
fn test_validate_noise_key_length() {
    let valid_key = vec![0u8; 32];
    assert!(CryptoValidator::validate_noise_key_public(&valid_key).is_ok());

    let too_short = vec![0u8; 31];
    assert!(CryptoValidator::validate_noise_key_public(&too_short).is_err());

    let too_long = vec![0u8; 33];
    assert!(CryptoValidator::validate_noise_key_public(&too_long).is_err());
}

#[test]
fn test_validate_identity_key_length() {
    let valid_key = vec![0u8; 32];
    assert!(CryptoValidator::validate_identity_key(&valid_key).is_ok());

    let invalid = vec![0u8; 33];
    assert!(CryptoValidator::validate_identity_key(&invalid).is_err());
}

#[test]
fn test_validate_signature_length() {
    let valid_sig = vec![0u8; 64];
    assert!(CryptoValidator::validate_signature(&valid_sig).is_ok());

    let invalid = vec![0u8; 63];
    assert!(CryptoValidator::validate_signature(&invalid).is_err());
}

#[test]
fn test_validate_registration_id() {
    assert!(CryptoValidator::validate_registration_id(1).is_ok());
    assert!(CryptoValidator::validate_registration_id(1000).is_ok());
    assert!(CryptoValidator::validate_registration_id(0).is_err());
    // Note: u32::MAX is valid; only 0 is rejected
}

#[test]
fn test_strip_signal_prefix() {
    // 33-byte key with 0x05 prefix -> stripped to 32 bytes
    let mut with_prefix = vec![0x05];
    with_prefix.extend_from_slice(&[0x01; 32]);
    let without = CryptoValidator::strip_signal_prefix(&with_prefix);
    assert_eq!(without.len(), 32);
    assert_eq!(without[0], 0x01);

    // Non-33-byte input is returned as-is
    let without_prefix = vec![0x01, 0x02, 0x03];
    let result = CryptoValidator::strip_signal_prefix(&without_prefix);
    assert_eq!(result.len(), 3);
}

#[test]
fn test_validate_session_data() {
    let valid = vec![0u8; 100];
    assert!(CryptoValidator::validate_session_data(&valid).is_ok());

    let empty: Vec<u8> = vec![];
    assert!(CryptoValidator::validate_session_data(&empty).is_err());
}

#[test]
fn test_validate_sender_key_data() {
    let valid = vec![0u8; 50];
    assert!(CryptoValidator::validate_sender_key_data(&valid).is_ok());

    let empty: Vec<u8> = vec![];
    assert!(CryptoValidator::validate_sender_key_data(&empty).is_err());
}

// ---------------------------------------------------------------------------
// Protobuf wire-format validation
// ---------------------------------------------------------------------------

#[test]
fn test_validate_protobuf_structure_valid() {
    // A minimal valid protobuf: field 1, wire type 0 (varint), value 150
    // Tag = (1 << 3) | 0 = 0x08, then varint 150 = [0x96, 0x01]
    let valid = vec![0x08, 0x96, 0x01];
    assert!(CryptoValidator::validate_protobuf_structure(&valid).is_ok());
}

#[test]
fn test_validate_protobuf_structure_length_delimited() {
    // field 2, wire type 2 (length-delimited), length 3, data "abc"
    let valid = vec![0x12, 0x03, 0x61, 0x62, 0x63];
    assert!(CryptoValidator::validate_protobuf_structure(&valid).is_ok());
}

#[test]
fn test_validate_protobuf_structure_truncated() {
    // Length-delimited claims 10 bytes but only has 3
    let truncated = vec![0x12, 0x0A, 0x61, 0x62, 0x63];
    assert!(CryptoValidator::validate_protobuf_structure(&truncated).is_err());
}

#[test]
fn test_validate_protobuf_structure_invalid_wire_type() {
    // Wire type 3 (deprecated start group)
    let invalid = vec![0x0B]; // field 1, wire type 3
    assert!(CryptoValidator::validate_protobuf_structure(&invalid).is_err());
}

#[test]
fn test_validate_protobuf_structure_empty() {
    // Empty protobuf is valid (message with no fields)
    assert!(CryptoValidator::validate_protobuf_structure(&[]).is_ok());
}

#[test]
fn test_validate_protobuf_structure_multiple_fields() {
    // field 1 varint 1, field 2 length-delimited "hi", field 3 fixed64
    let valid = vec![
        0x08, 0x01,                         // field 1, varint, value 1
        0x12, 0x02, 0x68, 0x69,             // field 2, len-delimited, "hi"
        0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // field 3, fixed64
    ];
    assert!(CryptoValidator::validate_protobuf_structure(&valid).is_ok());
}

#[test]
fn test_validate_protobuf_rejects_json() {
    // JSON data should fail protobuf validation
    // '{' = 0x7B = field 15, wire type 3 (deprecated) -- rejected
    let json = b"{\"_sessions\":{}}";
    assert!(CryptoValidator::validate_protobuf_structure(json).is_err());
}

#[test]
fn test_validate_protobuf_structure_fixed32() {
    // field 1, wire type 5 (fixed32), 4 bytes of data
    let valid = vec![0x0D, 0x01, 0x02, 0x03, 0x04];
    assert!(CryptoValidator::validate_protobuf_structure(&valid).is_ok());
}

#[test]
fn test_validate_protobuf_structure_truncated_fixed64() {
    // field 3, wire type 1 (fixed64), but only 4 bytes follow
    let truncated = vec![0x19, 0x00, 0x00, 0x00, 0x00];
    assert!(CryptoValidator::validate_protobuf_structure(&truncated).is_err());
}

#[test]
fn test_validate_protobuf_structure_truncated_fixed32() {
    // field 1, wire type 5 (fixed32), but only 2 bytes follow
    let truncated = vec![0x0D, 0x01, 0x02];
    assert!(CryptoValidator::validate_protobuf_structure(&truncated).is_err());
}

#[test]
fn test_validate_protobuf_structure_trailing_garbage() {
    // Valid field followed by a stray byte that doesn't form a valid field
    // field 1, varint 1, then 0x00 which is field 0 wire type 0 -- invalid
    let garbage = vec![0x08, 0x01, 0x00];
    assert!(CryptoValidator::validate_protobuf_structure(&garbage).is_err());
}

#[test]
fn test_validate_protobuf_structure_truncated_varint() {
    // A varint byte with continuation bit set but nothing following
    let truncated = vec![0x08, 0x80];
    assert!(CryptoValidator::validate_protobuf_structure(&truncated).is_err());
}

// ---------------------------------------------------------------------------
// Protobuf-aware session / sender-key / pre-key validators
// ---------------------------------------------------------------------------

#[test]
fn test_validate_protobuf_session_data_valid() {
    let valid = vec![0x08, 0x96, 0x01];
    assert!(CryptoValidator::validate_protobuf_session_data(&valid).is_ok());
}

#[test]
fn test_validate_protobuf_session_data_empty() {
    assert!(CryptoValidator::validate_protobuf_session_data(&[]).is_err());
}

#[test]
fn test_validate_protobuf_session_data_corrupt() {
    let corrupt = vec![0x12, 0x0A, 0x61];
    let err = CryptoValidator::validate_protobuf_session_data(&corrupt).unwrap_err();
    assert!(
        matches!(err, ValidationError::InvalidSessionData(_)),
        "expected InvalidSessionData, got {:?}",
        err
    );
}

#[test]
fn test_validate_protobuf_sender_key_data_valid() {
    let valid = vec![0x12, 0x03, 0x61, 0x62, 0x63];
    assert!(CryptoValidator::validate_protobuf_sender_key_data(&valid).is_ok());
}

#[test]
fn test_validate_protobuf_sender_key_data_empty() {
    assert!(CryptoValidator::validate_protobuf_sender_key_data(&[]).is_err());
}

#[test]
fn test_validate_protobuf_sender_key_data_corrupt() {
    let corrupt = vec![0x12, 0xFF, 0x01]; // claims 255 bytes, only 0 remain
    let err = CryptoValidator::validate_protobuf_sender_key_data(&corrupt).unwrap_err();
    assert!(
        matches!(err, ValidationError::InvalidSenderKey(_)),
        "expected InvalidSenderKey, got {:?}",
        err
    );
}

#[test]
fn test_validate_protobuf_pre_key_data_valid() {
    let valid = vec![0x08, 0x01];
    assert!(CryptoValidator::validate_protobuf_pre_key_data(&valid).is_ok());
}

#[test]
fn test_validate_protobuf_pre_key_data_empty() {
    assert!(CryptoValidator::validate_protobuf_pre_key_data(&[]).is_err());
}

#[test]
fn test_validate_protobuf_pre_key_data_corrupt() {
    let corrupt = vec![0x0B]; // wire type 3, deprecated
    let err = CryptoValidator::validate_protobuf_pre_key_data(&corrupt).unwrap_err();
    assert!(
        matches!(err, ValidationError::InvalidPreKey(_)),
        "expected InvalidPreKey, got {:?}",
        err
    );
}
