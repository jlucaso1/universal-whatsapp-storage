#[cfg(test)]
mod tests {
    use crate::database::Database;
    use crate::parsers::baileys;
    use std::path::Path;
    use tempfile::TempDir;

    const TESTDATA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/baileys");

    // ---- Credential Parsing ----

    #[test]
    fn test_parse_credentials_from_fixture() {
        let creds_path = Path::new(TESTDATA_DIR).join("creds.json");
        let creds_json = std::fs::read_to_string(creds_path).unwrap();
        let session = baileys::parse_baileys_credentials(&creds_json).unwrap();

        let device = &session.device;

        // Verify JID extracted from me.id
        assert_eq!(device.jid, "5511999990000@s.whatsapp.net");

        // Verify registration ID
        assert_eq!(device.registration_id, 12345);

        // Verify noise keys are 32 bytes of known values
        assert_eq!(device.noise_key_public.len(), 32);
        assert_eq!(device.noise_key_private.len(), 32);
        assert!(device.noise_key_public.iter().all(|&b| b == 0x00));
        assert!(device.noise_key_private.iter().all(|&b| b == 0x01));

        // Verify identity key (stripped of 0x05 prefix)
        assert_eq!(device.identity_key_public.len(), 32);
        assert!(device.identity_key_public.iter().all(|&b| b == 0x02));

        // Verify identity private key is captured
        assert!(device.identity_key_private.is_some());
        let id_priv = device.identity_key_private.as_ref().unwrap();
        assert_eq!(id_priv.len(), 32);
        assert!(id_priv.iter().all(|&b| b == 0x03));

        // Verify signed pre-key
        assert_eq!(device.signed_pre_key.len(), 32);
        assert!(device.signed_pre_key.iter().all(|&b| b == 0x04));
        assert_eq!(device.signed_pre_key_id, 42);

        // Verify signed pre-key private is captured
        assert!(device.signed_pre_key_private.is_some());
        let spk_priv = device.signed_pre_key_private.as_ref().unwrap();
        assert_eq!(spk_priv.len(), 32);
        assert!(spk_priv.iter().all(|&b| b == 0x05));

        // Verify signature
        assert_eq!(device.signed_pre_key_signature.len(), 64);
        assert!(device.signed_pre_key_signature.iter().all(|&b| b == 0x06));

        // Verify metadata
        assert_eq!(device.platform, "smba");
        assert_eq!(device.pre_key_id_offset, 10);
        assert_eq!(device.next_pre_key_id, 100);
        assert_eq!(device.props_hash.as_deref(), Some("abc123hash"));
        assert_eq!(
            device.adv_secret_key.as_deref(),
            Some("FxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxc=")
        );

        // Verify signal identities parsed
        assert_eq!(session.identity_keys.len(), 1);
        assert_eq!(
            session.identity_keys[0].their_jid,
            "5511888880000@s.whatsapp.net"
        );
        assert_eq!(session.identity_keys[0].identity_key.len(), 32);
        assert!(session.identity_keys[0]
            .identity_key
            .iter()
            .all(|&b| b == 0x07));

        // Verify contacts from me
        assert_eq!(session.contacts.len(), 1);
        assert_eq!(
            session.contacts[0].their_jid,
            "5511999990000@s.whatsapp.net"
        );
        assert_eq!(session.contacts[0].full_name, "Test User");
        assert_eq!(session.contacts[0].push_name, "TestPush");
        assert_eq!(session.contacts[0].business_name, "Test Business");

        // Verify account fields (fix #3)
        assert!(
            device.account_bytes.is_some(),
            "account_bytes (details) should be parsed"
        );
        assert!(
            device.adv_account_sig_key.is_some(),
            "adv_account_sig_key should be parsed"
        );
        let sig_key = device.adv_account_sig_key.as_ref().unwrap();
        assert_eq!(sig_key.len(), 32);
        assert!(sig_key.iter().all(|&b| b == 0x12));
        assert!(
            device.adv_account_sig.is_some(),
            "adv_account_sig should be parsed"
        );
        assert_eq!(device.adv_account_sig.as_ref().unwrap().len(), 64);
        assert!(
            device.adv_device_sig.is_some(),
            "adv_device_sig should be parsed"
        );
        assert_eq!(device.adv_device_sig.as_ref().unwrap().len(), 64);

        // Verify routingInfo parsed
        assert!(
            device.edge_routing_info.is_some(),
            "edge_routing_info should be parsed from routingInfo"
        );
    }

    #[test]
    fn test_parse_credentials_with_string_keys() {
        // Baileys also supports plain base64 strings (not Buffer objects)
        let json = r#"{
            "noiseKey": {
                "public": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "private": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
            },
            "signedIdentityKey": {
                "public": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "private": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
            },
            "signedPreKey": {
                "keyPair": {
                    "public": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
                    "private": "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU="
                },
                "signature": "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBg==",
                "keyId": 1
            },
            "registrationId": 99999,
            "me": { "id": "1234@s.whatsapp.net" }
        }"#;

        let session = baileys::parse_baileys_credentials(json).unwrap();
        assert_eq!(session.device.registration_id, 99999);
        assert!(session.device.noise_key_public.iter().all(|&b| b == 0x00));
    }

    #[test]
    fn test_parse_credentials_missing_me() {
        let json = r#"{
            "noiseKey": {
                "public": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "private": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
            },
            "signedIdentityKey": {
                "public": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "private": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
            },
            "signedPreKey": {
                "keyPair": {
                    "public": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
                    "private": "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU="
                },
                "signature": "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBg==",
                "keyId": 1
            },
            "registrationId": 1
        }"#;

        let session = baileys::parse_baileys_credentials(json).unwrap();
        assert_eq!(session.device.jid, "unknown@s.whatsapp.net");
        assert!(session.contacts.is_empty());
    }

    #[test]
    fn test_parse_credentials_invalid_key_length() {
        let json = r#"{
            "noiseKey": {
                "public": "AAAA",
                "private": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
            },
            "signedIdentityKey": {
                "public": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "private": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
            },
            "signedPreKey": {
                "keyPair": { "public": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=", "private": "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=" },
                "signature": "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBg==",
                "keyId": 1
            },
            "registrationId": 1
        }"#;

        let result = baileys::parse_baileys_credentials(json);
        assert!(result.is_err(), "Should reject invalid key length");
    }

    // ---- Session File Parsing ----

    #[test]
    fn test_parse_session_file_from_fixture() {
        let path = Path::new(TESTDATA_DIR).join("session-5511888880000_1.json");
        let data = std::fs::read_to_string(path).unwrap();
        let sessions =
            baileys::parse_baileys_session_file("session-5511888880000_1.json", &data).unwrap();

        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].their_jid, "5511888880000");
        assert_eq!(sessions[0].their_device_id, 1);
        assert!(!sessions[0].session_data.is_empty());
    }

    // ---- Pre-Key File Parsing ----

    #[test]
    fn test_parse_pre_key_file_from_fixture() {
        let path = Path::new(TESTDATA_DIR).join("pre-key-50.json");
        let data = std::fs::read_to_string(path).unwrap();
        let pre_keys = baileys::parse_baileys_pre_key_file("pre-key-50.json", &data).unwrap();

        assert_eq!(pre_keys.len(), 1);
        assert_eq!(pre_keys[0].key_id, 50);
        assert_eq!(pre_keys[0].key_data.len(), 32);
        assert!(pre_keys[0].key_data.iter().all(|&b| b == 0x09));
    }

    // ---- Identity Key File Parsing ----

    #[test]
    fn test_parse_identity_key_file_from_fixture() {
        let path = Path::new(TESTDATA_DIR).join("identity-key-5511888880000_1.json");
        let data = std::fs::read_to_string(path).unwrap();
        let keys =
            baileys::parse_baileys_identity_key_file("identity-key-5511888880000_1.json", &data)
                .unwrap();

        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].their_jid, "5511888880000_1");
        assert_eq!(keys[0].identity_key.len(), 32);
        // 0x05 prefix stripped, remaining bytes are 0x0a
        assert!(keys[0].identity_key.iter().all(|&b| b == 0x0a));
    }

    // ---- Sender Key File Parsing ----

    #[test]
    fn test_parse_sender_key_file_from_fixture() {
        let path = Path::new(TESTDATA_DIR)
            .join("sender-key-120363000000000000@g.us--5511888880000_1--0.json");
        let data = std::fs::read_to_string(path).unwrap();
        let keys = baileys::parse_baileys_sender_key_file(
            "sender-key-120363000000000000@g.us--5511888880000_1--0.json",
            &data,
        )
        .unwrap();

        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].group_jid, "120363000000000000@g.us");
        assert_eq!(keys[0].participant_jid, "5511888880000_1--0");
        assert!(!keys[0].sender_key_data.is_empty());
    }

    // ---- App State Sync Key Parsing ----

    #[test]
    fn test_parse_app_state_sync_key_from_fixture() {
        let path = Path::new(TESTDATA_DIR).join("app-state-sync-key-AAAAAAFF.json");
        let data = std::fs::read_to_string(path).unwrap();
        let keys = baileys::parse_baileys_app_state_sync_key_file(
            "app-state-sync-key-AAAAAAFF.json",
            &data,
        )
        .unwrap();

        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id, b"AAAAAAFF");
        assert_eq!(keys[0].key_data.len(), 32);
        assert!(keys[0].key_data.iter().all(|&b| b == 0x0c));
    }

    // ---- Full Directory Import ----

    #[test]
    fn test_full_baileys_directory_import() {
        let dir = Path::new(TESTDATA_DIR);
        let creds = std::fs::read_to_string(dir.join("creds.json")).unwrap();
        let mut session = baileys::parse_baileys_credentials(&creds).unwrap();

        // Parse all store files (simulating what CLI does)
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let filename = path.file_name().unwrap().to_str().unwrap().to_string();
            if !path.is_file() || filename == "creds.json" {
                continue;
            }
            let content = std::fs::read_to_string(&path).unwrap();

            if filename.starts_with("session-") {
                if let Ok(parsed) = baileys::parse_baileys_session_file(&filename, &content) {
                    session.sessions.extend(parsed);
                }
            } else if filename.starts_with("pre-key-") {
                if let Ok(parsed) = baileys::parse_baileys_pre_key_file(&filename, &content) {
                    session.pre_keys.extend(parsed);
                }
            } else if filename.starts_with("identity-key-") {
                if let Ok(parsed) = baileys::parse_baileys_identity_key_file(&filename, &content) {
                    session.identity_keys.extend(parsed);
                }
            } else if filename.starts_with("sender-key-") {
                if let Ok(parsed) = baileys::parse_baileys_sender_key_file(&filename, &content) {
                    session.sender_keys.extend(parsed);
                }
            } else if filename.starts_with("app-state-sync-key-") {
                if let Ok(parsed) =
                    baileys::parse_baileys_app_state_sync_key_file(&filename, &content)
                {
                    session.app_state_keys.extend(parsed);
                }
            }
        }

        // Verify all file types were loaded
        assert!(!session.sessions.is_empty(), "Sessions should be loaded");
        assert!(!session.pre_keys.is_empty(), "Pre-keys should be loaded");
        assert!(
            session.identity_keys.len() >= 2,
            "Identity keys from creds + file"
        );
        assert!(
            !session.sender_keys.is_empty(),
            "Sender keys should be loaded"
        );
        assert!(
            !session.app_state_keys.is_empty(),
            "App state keys should be loaded"
        );
    }

    // ---- Export + Re-Import Roundtrip ----

    #[test]
    fn test_baileys_roundtrip_export_reimport() {
        let creds_path = Path::new(TESTDATA_DIR).join("creds.json");
        let creds_json = std::fs::read_to_string(creds_path).unwrap();
        let original = baileys::parse_baileys_credentials(&creds_json).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let export_path = temp_dir.path();

        // Export
        baileys::export_to_baileys(&original, export_path).unwrap();

        // Verify creds.json was created
        assert!(export_path.join("creds.json").exists());

        // Re-import
        let reimported_creds = std::fs::read_to_string(export_path.join("creds.json")).unwrap();
        let reimported = baileys::parse_baileys_credentials(&reimported_creds).unwrap();

        // Verify critical fields survived roundtrip
        assert_eq!(original.device.jid, reimported.device.jid);
        assert_eq!(
            original.device.registration_id,
            reimported.device.registration_id
        );
        assert_eq!(
            original.device.noise_key_public,
            reimported.device.noise_key_public
        );
        assert_eq!(
            original.device.noise_key_private,
            reimported.device.noise_key_private
        );
        assert_eq!(
            original.device.identity_key_public,
            reimported.device.identity_key_public
        );
        assert_eq!(
            original.device.signed_pre_key,
            reimported.device.signed_pre_key
        );
        assert_eq!(
            original.device.signed_pre_key_id,
            reimported.device.signed_pre_key_id
        );
        assert_eq!(
            original.device.signed_pre_key_signature,
            reimported.device.signed_pre_key_signature
        );
        assert_eq!(original.device.platform, reimported.device.platform);

        // Fix #3: account fields survive roundtrip
        assert_eq!(
            original.device.adv_account_sig_key,
            reimported.device.adv_account_sig_key
        );
        assert_eq!(
            original.device.adv_account_sig,
            reimported.device.adv_account_sig
        );
        assert_eq!(
            original.device.adv_device_sig,
            reimported.device.adv_device_sig
        );
        assert_eq!(
            original.device.account_bytes,
            reimported.device.account_bytes
        );
    }

    // ---- Fix #1: Session data export preserves actual data ----

    #[test]
    fn test_baileys_export_preserves_session_data() {
        use crate::model::*;

        let now = 1700000000i64;
        let session_data = serde_json::json!({
            "registrationId": 99999,
            "currentRatchet": {"rootKey": "test123"},
            "indexInfo": {"baseKey": "abc"}
        });
        let session_bytes = serde_json::to_vec(&session_data).unwrap();

        let mut session = CanonicalSession::new(Device {
            jid: "test@s.whatsapp.net".to_string(),
            registration_id: 1,
            noise_key_public: vec![0u8; 32],
            noise_key_private: vec![0u8; 32],
            identity_key_public: vec![0u8; 32],
            signed_pre_key: vec![0u8; 32],
            signed_pre_key_id: 1,
            signed_pre_key_signature: vec![0u8; 64],
            ..Default::default()
        });
        session.sessions = vec![Session {
            id: None,
            device_id: 0,
            their_jid: "5511888880000@s.whatsapp.net".to_string(),
            their_device_id: 3,
            session_data: session_bytes.clone(),
            created_at: now,
            updated_at: now,
        }];

        let temp_dir = TempDir::new().unwrap();
        baileys::export_to_baileys(&session, temp_dir.path()).unwrap();

        // Verify the session file exists with correct filename format
        let session_file = temp_dir
            .path()
            .join("session-5511888880000_s.whatsapp.net_3.json");
        assert!(session_file.exists(), "Session file should be created");

        // Read and verify the session data is the actual data, not a stub
        let content = std::fs::read_to_string(&session_file).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        let sessions = parsed.get("_sessions").unwrap();
        let session_value = sessions.get("session").unwrap();
        assert_eq!(
            session_value
                .get("registrationId")
                .unwrap()
                .as_i64()
                .unwrap(),
            99999
        );
        assert_eq!(
            session_value
                .get("currentRatchet")
                .unwrap()
                .get("rootKey")
                .unwrap()
                .as_str()
                .unwrap(),
            "test123"
        );

        // Verify re-import recovers the same data
        let reimported = baileys::parse_baileys_session_file(
            "session-5511888880000_s.whatsapp.net_3.json",
            &content,
        )
        .unwrap();
        assert_eq!(reimported.len(), 1);
        assert_eq!(reimported[0].session_data, session_bytes);
    }

    // ---- Fix #2: App state keys export ----

    #[test]
    fn test_baileys_export_includes_app_state_keys() {
        use crate::model::*;

        let now = 1700000000i64;
        let mut session = CanonicalSession::new(Device {
            jid: "test@s.whatsapp.net".to_string(),
            registration_id: 1,
            noise_key_public: vec![0u8; 32],
            noise_key_private: vec![0u8; 32],
            identity_key_public: vec![0u8; 32],
            signed_pre_key: vec![0u8; 32],
            signed_pre_key_id: 1,
            signed_pre_key_signature: vec![0u8; 64],
            ..Default::default()
        });
        session.app_state_keys = vec![AppStateKey {
            id: None,
            device_id: 0,
            key_id: b"TESTKEY1".to_vec(),
            key_data: vec![0xAB; 32],
            timestamp: now,
            fingerprint: serde_json::to_vec(&serde_json::json!({"rawId": 42})).unwrap(),
            created_at: now,
        }];

        let temp_dir = TempDir::new().unwrap();
        baileys::export_to_baileys(&session, temp_dir.path()).unwrap();

        let key_file = temp_dir.path().join("app-state-sync-key-TESTKEY1.json");
        assert!(
            key_file.exists(),
            "App state sync key file should be created"
        );

        let content = std::fs::read_to_string(&key_file).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert!(parsed.get("keyData").is_some(), "Should have keyData field");
        assert!(
            parsed.get("fingerprint").is_some(),
            "Should have fingerprint field"
        );
        assert_eq!(
            parsed
                .get("fingerprint")
                .unwrap()
                .get("rawId")
                .unwrap()
                .as_i64()
                .unwrap(),
            42
        );

        // Re-import and verify
        let reimported = baileys::parse_baileys_app_state_sync_key_file(
            "app-state-sync-key-TESTKEY1.json",
            &content,
        )
        .unwrap();
        assert_eq!(reimported.len(), 1);
        assert_eq!(reimported[0].key_data, vec![0xAB; 32]);
    }

    // ---- Database Roundtrip ----

    #[test]
    fn test_baileys_db_roundtrip() {
        let creds_path = Path::new(TESTDATA_DIR).join("creds.json");
        let creds_json = std::fs::read_to_string(creds_path).unwrap();
        let original = baileys::parse_baileys_credentials(&creds_json).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let db = Database::new(temp_dir.path().join("test.db")).unwrap();

        // Import into DB
        let device_id = db.import_canonical_session(&original).unwrap();
        assert!(device_id > 0);

        // Export from DB
        let exported = db.export_canonical_session(&original.device.jid).unwrap();

        // Verify all fields
        assert_eq!(original.device.jid, exported.device.jid);
        assert_eq!(
            original.device.registration_id,
            exported.device.registration_id
        );
        assert_eq!(
            original.device.noise_key_public,
            exported.device.noise_key_public
        );
        assert_eq!(
            original.device.noise_key_private,
            exported.device.noise_key_private
        );
        assert_eq!(
            original.device.identity_key_public,
            exported.device.identity_key_public
        );
        assert_eq!(
            original.device.identity_key_private,
            exported.device.identity_key_private
        );
        assert_eq!(
            original.device.signed_pre_key,
            exported.device.signed_pre_key
        );
        assert_eq!(
            original.device.signed_pre_key_private,
            exported.device.signed_pre_key_private
        );
        assert_eq!(
            original.device.signed_pre_key_signature,
            exported.device.signed_pre_key_signature
        );
        assert_eq!(original.device.platform, exported.device.platform);
        assert_eq!(
            original.device.adv_secret_key,
            exported.device.adv_secret_key
        );
        assert_eq!(original.device.props_hash, exported.device.props_hash);

        // Verify identity keys survived
        assert_eq!(original.identity_keys.len(), exported.identity_keys.len());

        // Verify contacts survived
        assert_eq!(original.contacts.len(), exported.contacts.len());
    }

    // ---- Error Cases ----

    #[test]
    fn test_parse_invalid_json() {
        let result = baileys::parse_baileys_credentials("not json at all");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_session_invalid_filename() {
        assert!(baileys::parse_baileys_session_file("invalid.json", "{}").is_err());
    }

    #[test]
    fn test_parse_pre_key_invalid_id() {
        assert!(baileys::parse_baileys_pre_key_file("pre-key-abc.json", "{}").is_err());
    }
}
