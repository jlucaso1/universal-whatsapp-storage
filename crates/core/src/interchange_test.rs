#[cfg(test)]
mod tests {
    use crate::interchange::*;
    use crate::interchange_convert::{from_export, to_export};
    use crate::parsers::whatsapp_rust;
    use base64::Engine as _;

    const REAL_DB: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/whatsapp-rust/whatsapp.db"
    );

    #[test]
    fn test_interchange_roundtrip_synthetic() {
        let export = SessionExport {
            schema_version: 1,
            device: DeviceExport {
                jid: "5511999@s.whatsapp.net".to_string(),
                lid: None,
                phone_number: Some("5511999".to_string()),
                registration_id: 12345,
                noise_key_public: base64::engine::general_purpose::STANDARD.encode([0x10u8; 32]),
                noise_key_private: base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]),
                identity_key_public: base64::engine::general_purpose::STANDARD.encode([0x12u8; 32]),
                identity_key_private: Some(
                    base64::engine::general_purpose::STANDARD.encode([0x13u8; 32]),
                ),
                signed_pre_key: base64::engine::general_purpose::STANDARD.encode([0x14u8; 32]),
                signed_pre_key_id: 7,
                signed_pre_key_signature: base64::engine::general_purpose::STANDARD
                    .encode([0x15u8; 64]),
                signed_pre_key_private: Some(
                    base64::engine::general_purpose::STANDARD.encode([0x16u8; 32]),
                ),
                pre_key_id_offset: 10,
                next_pre_key_id: 100,
                adv_secret_key: None,
                adv_account_sig_key: None,
                adv_account_sig: None,
                adv_device_sig: None,
                account_bytes: None,
                platform: "test".to_string(),
                business_name: String::new(),
                push_name: "TestBot".to_string(),
                edge_routing_info: None,
                props_hash: None,
            },
            identity_keys: vec![],
            pre_keys: vec![PreKeyExport {
                key_id: 1,
                key_data: base64::engine::general_purpose::STANDARD.encode([0x20u8; 32]),
                uploaded: true,
            }],
            sessions: vec![],
            sender_keys: vec![],
            app_state_keys: vec![],
            app_state_versions: vec![],
            lid_mappings: vec![],
            privacy_tokens: vec![],
            message_secrets: vec![],
            tc_tokens: vec![],
            contacts: vec![],
            chat_settings: vec![],
            paired_devices: vec![],
        };

        // Export → CanonicalSession → Export roundtrip
        let canonical = from_export(&export).unwrap();
        assert_eq!(canonical.device.registration_id, 12345);
        assert_eq!(canonical.device.noise_key_public, vec![0x10u8; 32]);
        assert_eq!(canonical.pre_keys.len(), 1);

        let re_exported = to_export(&canonical);
        assert_eq!(re_exported.device.jid, export.device.jid);
        assert_eq!(
            re_exported.device.noise_key_public,
            export.device.noise_key_public
        );
        assert_eq!(re_exported.pre_keys.len(), 1);
    }

    #[test]
    fn test_interchange_json_serialization() {
        use base64::Engine;
        let export = SessionExport {
            schema_version: 1,
            device: DeviceExport {
                jid: "test@s.whatsapp.net".to_string(),
                lid: None,
                phone_number: None,
                registration_id: 1,
                noise_key_public: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
                noise_key_private: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
                identity_key_public: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
                identity_key_private: None,
                signed_pre_key: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
                signed_pre_key_id: 1,
                signed_pre_key_signature: base64::engine::general_purpose::STANDARD
                    .encode([0u8; 64]),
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
            },
            identity_keys: vec![],
            pre_keys: vec![],
            sessions: vec![],
            sender_keys: vec![],
            app_state_keys: vec![],
            app_state_versions: vec![],
            lid_mappings: vec![],
            privacy_tokens: vec![],
            message_secrets: vec![],
            tc_tokens: vec![],
            contacts: vec![],
            chat_settings: vec![],
            paired_devices: vec![],
        };

        // Serialize to JSON
        let json = serde_json::to_string_pretty(&export).unwrap();
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"jid\": \"test@s.whatsapp.net\""));

        // Deserialize back
        let parsed: SessionExport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.device.jid, "test@s.whatsapp.net");
    }

    #[test]
    fn test_interchange_validates_key_lengths() {
        let bad = SessionExport {
            schema_version: 1,
            device: DeviceExport {
                jid: "test@s.whatsapp.net".to_string(),
                registration_id: 1,
                noise_key_public: base64::engine::general_purpose::STANDARD.encode([0u8; 16]), // TOO SHORT
                noise_key_private: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
                identity_key_public: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
                signed_pre_key: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
                signed_pre_key_id: 1,
                signed_pre_key_signature: base64::engine::general_purpose::STANDARD
                    .encode([0u8; 64]),
                ..Default::default()
            },
            ..Default::default()
        };

        let result = from_export(&bad);
        assert!(result.is_err(), "Should reject invalid key length");
    }

    #[test]
    fn test_interchange_from_real_db() {
        let canonical = whatsapp_rust::import_whatsapp_rust_db(REAL_DB).unwrap();

        // Convert to interchange format
        let export = to_export(&canonical);

        // Verify JSON is valid and complete
        let json = serde_json::to_string(&export).unwrap();
        assert!(json.len() > 1000, "JSON should be substantial");

        // Convert back and verify key integrity
        let roundtrip = from_export(&export).unwrap();
        assert_eq!(
            canonical.device.noise_key_public,
            roundtrip.device.noise_key_public
        );
        assert_eq!(
            canonical.device.noise_key_private,
            roundtrip.device.noise_key_private
        );
        assert_eq!(
            canonical.device.identity_key_public,
            roundtrip.device.identity_key_public
        );
        assert_eq!(
            canonical.device.registration_id,
            roundtrip.device.registration_id
        );
        assert_eq!(canonical.pre_keys.len(), roundtrip.pre_keys.len());
        assert_eq!(canonical.sessions.len(), roundtrip.sessions.len());
        assert_eq!(canonical.sender_keys.len(), roundtrip.sender_keys.len());
        assert_eq!(canonical.tc_tokens.len(), roundtrip.tc_tokens.len());
    }

    #[test]
    fn test_interchange_minimal_import() {
        // The absolute minimum JSON a user needs to provide
        let json = r#"{
            "device": {
                "jid": "5511999@s.whatsapp.net",
                "registration_id": 12345,
                "noise_key_public": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "noise_key_private": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "identity_key_public": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "signed_pre_key": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "signed_pre_key_id": 1,
                "signed_pre_key_signature": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBA=="
            }
        }"#;

        let export: SessionExport = serde_json::from_str(json).unwrap();
        let canonical = from_export(&export).unwrap();
        assert_eq!(canonical.device.jid, "5511999@s.whatsapp.net");
        assert_eq!(canonical.device.registration_id, 12345);
        // All collections default to empty
        assert!(canonical.pre_keys.is_empty());
        assert!(canonical.sessions.is_empty());
    }
}
