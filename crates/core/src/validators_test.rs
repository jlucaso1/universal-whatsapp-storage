use universal_whatsapp_core::validators::CryptoValidator;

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
    assert!(CryptoValidator::validate_registration_id(4294967296).is_err());
}

#[test]
fn test_strip_signal_prefix() {
    let with_prefix = vec![0x05, 0x01, 0x02, 0x03];
    let without = CryptoValidator::strip_signal_prefix(&with_prefix);
    assert_eq!(without.len(), 32);
    assert_eq!(without[0], 0x01);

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
