#[cfg(test)]
mod tests {
    use crate::database::Database;
    use crate::parsers::whatsmeow;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use tempfile::TempDir;

    fn create_test_session() -> crate::model::CanonicalSession {
        let now = 1700000000i64;
        crate::model::CanonicalSession {
            device: crate::model::Device {
                id: None,
                jid: "5511999990000@s.whatsapp.net".to_string(),
                lid: Some("100000012345678@lid".to_string()),
                phone_number: Some("5511999990000".to_string()),
                registration_id: 12345,
                noise_key_public: vec![0x10; 32],
                noise_key_private: vec![0x11; 32],
                identity_key_public: vec![0x12; 32],
                identity_key_private: Some(vec![0x13; 32]),
                signed_pre_key: vec![0x14; 32],
                signed_pre_key_id: 7,
                signed_pre_key_signature: vec![0x15; 64],
                signed_pre_key_private: Some(vec![0x16; 32]),
                pre_key_id_offset: 0,
                next_pre_key_id: 50,
                adv_secret_key: Some(BASE64.encode([0x17; 32])),
                adv_account_sig_key: Some(vec![0xAA; 32]),
                adv_account_sig: Some(vec![0xBB; 64]),
                adv_device_sig: Some(vec![0xCC; 64]),
                account_bytes: Some(vec![0xDD; 48]),
                platform: "whatsmeow".to_string(),
                business_name: "Test Business".to_string(),
                push_name: "TestBot".to_string(),
                edge_routing_info: Some(vec![0x19; 8]),
                props_hash: Some("hash123".to_string()),
                created_at: now,
                updated_at: now,
            },
            identity_keys: vec![crate::model::IdentityKey {
                id: None,
                device_id: 0,
                their_jid: "5511888880000@s.whatsapp.net:0".to_string(),
                their_lid: None,
                identity_key: vec![0x20; 32],
                created_at: now,
            }],
            pre_keys: vec![
                crate::model::PreKey {
                    id: None,
                    device_id: 0,
                    key_id: 100,
                    key_data: vec![0x30; 32],
                    uploaded: true,
                    created_at: now,
                },
                crate::model::PreKey {
                    id: None,
                    device_id: 0,
                    key_id: 101,
                    key_data: vec![0x31; 32],
                    uploaded: false,
                    created_at: now,
                },
            ],
            sessions: vec![crate::model::Session {
                id: None,
                device_id: 0,
                their_jid: "5511888880000@s.whatsapp.net".to_string(),
                their_device_id: 0,
                session_data: vec![0x40; 128],
                created_at: now,
                updated_at: now,
            }],
            sender_keys: vec![crate::model::SenderKey {
                id: None,
                device_id: 0,
                group_jid: "120363000000@g.us".to_string(),
                participant_jid: "5511888880000@s.whatsapp.net:0".to_string(),
                sender_key_data: vec![0x50; 64],
                created_at: now,
                updated_at: now,
            }],
            app_state_keys: vec![crate::model::AppStateKey {
                id: None,
                device_id: 0,
                key_id: vec![0x60; 8],
                key_data: vec![0x61; 32],
                timestamp: now,
                fingerprint: vec![0x62; 16],
                created_at: now,
            }],
            app_state_versions: vec![crate::model::AppStateVersion {
                id: None,
                device_id: 0,
                name: "critical_block".to_string(),
                version: 5,
                hash: vec![0x70; 128],
                state_data: None,
                created_at: now,
                updated_at: now,
            }],
            lid_mappings: vec![crate::model::LidMapping {
                id: None,
                lid: "100000012345678".to_string(),
                phone_number: "5511999990000".to_string(),
                learning_source: "usync".to_string(),
                created_at: now,
                updated_at: now,
            }],
            privacy_tokens: vec![crate::model::PrivacyToken {
                id: None,
                device_id: 0,
                their_jid: "5511888880000@s.whatsapp.net".to_string(),
                token_data: vec![0x80; 16],
                timestamp: now,
                created_at: now,
            }],
            message_secrets: vec![crate::model::MessageSecret {
                id: None,
                device_id: 0,
                chat_jid: "5511888880000@s.whatsapp.net".to_string(),
                sender_jid: "5511888880000@s.whatsapp.net".to_string(),
                message_id: "MSG001".to_string(),
                key_data: vec![0x90; 32],
                created_at: now,
            }],
            tc_tokens: vec![],
            contacts: vec![crate::model::Contact {
                id: None,
                device_id: 0,
                their_jid: "5511888880000@s.whatsapp.net".to_string(),
                first_name: "John".to_string(),
                full_name: "John Doe".to_string(),
                push_name: "JD".to_string(),
                business_name: "".to_string(),
                redacted_phone: Some("+55 ** ****-8880".to_string()),
                created_at: now,
                updated_at: now,
            }],
            chat_settings: vec![crate::model::ChatSettings {
                id: None,
                device_id: 0,
                chat_jid: "5511888880000@s.whatsapp.net".to_string(),
                muted_until: 1700001000,
                pinned: true,
                archived: false,
                created_at: now,
                updated_at: now,
            }],
            paired_devices: vec![],
        }
    }

    // ---- Export + Re-Import Roundtrip ----

    #[test]
    fn test_whatsmeow_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let original = create_test_session();

        // Export
        whatsmeow::export_to_whatsmeow(&original, &db_path).unwrap();

        // Re-import
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        // Core crypto: whatsmeow stores only private keys, so on re-import
        // both public and private will be set to the private key value.
        // The private keys must survive exactly.
        assert_eq!(
            original.device.identity_key_private, reimported.device.identity_key_private,
            "identity_key_private must survive roundtrip"
        );
        assert_eq!(
            original.device.noise_key_private, reimported.device.noise_key_private,
            "noise_key_private must survive roundtrip"
        );
        assert_eq!(
            original.device.signed_pre_key_private, reimported.device.signed_pre_key_private,
            "signed_pre_key_private must survive roundtrip"
        );
        assert_eq!(
            original.device.signed_pre_key_id,
            reimported.device.signed_pre_key_id
        );
        assert_eq!(
            original.device.signed_pre_key_signature,
            reimported.device.signed_pre_key_signature
        );
        assert_eq!(
            original.device.registration_id,
            reimported.device.registration_id
        );

        // Metadata
        assert_eq!(original.device.jid, reimported.device.jid);
        assert_eq!(original.device.lid, reimported.device.lid);
        assert_eq!(original.device.push_name, reimported.device.push_name);
        assert_eq!(
            original.device.business_name,
            reimported.device.business_name
        );
        assert_eq!(original.device.platform, reimported.device.platform);
        assert_eq!(
            original.device.adv_secret_key,
            reimported.device.adv_secret_key
        );

        // ADV fields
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

        // Collections
        assert_eq!(original.identity_keys.len(), reimported.identity_keys.len());
        assert_eq!(
            original.identity_keys[0].their_jid,
            reimported.identity_keys[0].their_jid
        );
        assert_eq!(
            original.identity_keys[0].identity_key,
            reimported.identity_keys[0].identity_key
        );

        assert_eq!(original.pre_keys.len(), reimported.pre_keys.len());
        assert_eq!(original.sessions.len(), reimported.sessions.len());
        assert_eq!(original.sender_keys.len(), reimported.sender_keys.len());
        assert_eq!(
            original.app_state_keys.len(),
            reimported.app_state_keys.len()
        );
        assert_eq!(
            original.app_state_versions.len(),
            reimported.app_state_versions.len()
        );
        assert_eq!(original.lid_mappings.len(), reimported.lid_mappings.len());
        assert_eq!(
            original.privacy_tokens.len(),
            reimported.privacy_tokens.len()
        );
        assert_eq!(
            original.message_secrets.len(),
            reimported.message_secrets.len()
        );
        assert_eq!(original.contacts.len(), reimported.contacts.len());
        assert_eq!(original.chat_settings.len(), reimported.chat_settings.len());
    }

    #[test]
    fn test_whatsmeow_db_format() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();

        // Verify raw DB format: noise_key is 32 bytes (private key only)
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let noise_key: Vec<u8> = conn
            .query_row(
                "SELECT noise_key FROM whatsmeow_device LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            noise_key.len(),
            32,
            "noise_key should be 32 bytes (private only) in whatsmeow DB"
        );
        // Should be the private key (0x11), not the public key (0x10)
        assert_eq!(
            &noise_key[..],
            &[0x11; 32],
            "noise_key should contain the private key"
        );

        let identity_key: Vec<u8> = conn
            .query_row(
                "SELECT identity_key FROM whatsmeow_device LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(identity_key.len(), 32);
        // Should be the identity private key (0x13)
        assert_eq!(
            &identity_key[..],
            &[0x13; 32],
            "identity_key should contain the private key"
        );

        let signed_pre_key: Vec<u8> = conn
            .query_row(
                "SELECT signed_pre_key FROM whatsmeow_device LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(signed_pre_key.len(), 32);
        // Should be the signed pre-key private key (0x16)
        assert_eq!(
            &signed_pre_key[..],
            &[0x16; 32],
            "signed_pre_key should contain the private key"
        );

        // adv_key should be raw 32-byte binary (not base64)
        let adv_key: Vec<u8> = conn
            .query_row("SELECT adv_key FROM whatsmeow_device LIMIT 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(adv_key.len(), 32);
        assert_eq!(&adv_key[..], &[0x17; 32]);
    }

    #[test]
    fn test_whatsmeow_pre_keys_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        assert_eq!(reimported.pre_keys.len(), 2);
        assert_eq!(reimported.pre_keys[0].key_id, 100);
        assert_eq!(reimported.pre_keys[0].key_data, vec![0x30; 32]);
        assert!(reimported.pre_keys[0].uploaded);
        assert_eq!(reimported.pre_keys[1].key_id, 101);
        assert!(!reimported.pre_keys[1].uploaded);
    }

    #[test]
    fn test_whatsmeow_sender_keys_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();

        // Verify raw DB has separate chat_id and sender_id columns
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let (chat_id, sender_id): (String, String) = conn
            .query_row(
                "SELECT chat_id, sender_id FROM whatsmeow_sender_keys LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(chat_id, "120363000000@g.us");
        assert_eq!(sender_id, "5511888880000@s.whatsapp.net:0");

        // Re-import and verify
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();
        assert_eq!(reimported.sender_keys[0].group_jid, "120363000000@g.us");
        assert_eq!(
            reimported.sender_keys[0].participant_jid,
            "5511888880000@s.whatsapp.net:0"
        );
        assert_eq!(reimported.sender_keys[0].sender_key_data, vec![0x50; 64]);
    }

    #[test]
    fn test_whatsmeow_sessions_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();

        // Verify raw DB has signal address format
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let their_id: String = conn
            .query_row(
                "SELECT their_id FROM whatsmeow_sessions LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        // device_id is 0, so no colon suffix
        assert_eq!(their_id, "5511888880000@s.whatsapp.net");

        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();
        assert_eq!(
            reimported.sessions[0].their_jid,
            "5511888880000@s.whatsapp.net"
        );
        assert_eq!(reimported.sessions[0].session_data, vec![0x40; 128]);
    }

    #[test]
    fn test_whatsmeow_app_state_keys_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        assert_eq!(reimported.app_state_keys.len(), 1);
        assert_eq!(reimported.app_state_keys[0].key_id, vec![0x60; 8]);
        assert_eq!(reimported.app_state_keys[0].key_data, vec![0x61; 32]);
        assert_eq!(reimported.app_state_keys[0].timestamp, 1700000000);
        assert_eq!(reimported.app_state_keys[0].fingerprint, vec![0x62; 16]);
    }

    #[test]
    fn test_whatsmeow_app_state_versions_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        assert_eq!(reimported.app_state_versions.len(), 1);
        assert_eq!(reimported.app_state_versions[0].name, "critical_block");
        assert_eq!(reimported.app_state_versions[0].version, 5);
        assert_eq!(reimported.app_state_versions[0].hash.len(), 128);
        assert_eq!(reimported.app_state_versions[0].hash, vec![0x70; 128]);
    }

    #[test]
    fn test_whatsmeow_contacts_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        assert_eq!(reimported.contacts.len(), 1);
        assert_eq!(
            reimported.contacts[0].their_jid,
            "5511888880000@s.whatsapp.net"
        );
        assert_eq!(reimported.contacts[0].first_name, "John");
        assert_eq!(reimported.contacts[0].full_name, "John Doe");
        assert_eq!(reimported.contacts[0].push_name, "JD");
        assert_eq!(
            reimported.contacts[0].redacted_phone,
            Some("+55 ** ****-8880".to_string())
        );
    }

    #[test]
    fn test_whatsmeow_chat_settings_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        assert_eq!(reimported.chat_settings.len(), 1);
        assert_eq!(
            reimported.chat_settings[0].chat_jid,
            "5511888880000@s.whatsapp.net"
        );
        assert_eq!(reimported.chat_settings[0].muted_until, 1700001000);
        assert!(reimported.chat_settings[0].pinned);
        assert!(!reimported.chat_settings[0].archived);
    }

    #[test]
    fn test_whatsmeow_message_secrets_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        assert_eq!(reimported.message_secrets.len(), 1);
        assert_eq!(
            reimported.message_secrets[0].chat_jid,
            "5511888880000@s.whatsapp.net"
        );
        assert_eq!(reimported.message_secrets[0].message_id, "MSG001");
        assert_eq!(reimported.message_secrets[0].key_data, vec![0x90; 32]);
    }

    #[test]
    fn test_whatsmeow_privacy_tokens_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        assert_eq!(reimported.privacy_tokens.len(), 1);
        assert_eq!(
            reimported.privacy_tokens[0].their_jid,
            "5511888880000@s.whatsapp.net"
        );
        assert_eq!(reimported.privacy_tokens[0].token_data, vec![0x80; 16]);
        assert_eq!(reimported.privacy_tokens[0].timestamp, 1700000000);
    }

    #[test]
    fn test_whatsmeow_lid_mappings_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");
        let session = create_test_session();

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();

        assert_eq!(reimported.lid_mappings.len(), 1);
        assert_eq!(reimported.lid_mappings[0].lid, "100000012345678");
        assert_eq!(reimported.lid_mappings[0].phone_number, "5511999990000");
    }

    // ---- Canonical DB Roundtrip ----

    #[test]
    fn test_whatsmeow_canonical_db_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let original = create_test_session();

        // Import into canonical DB
        let canonical_db = Database::new(temp_dir.path().join("canonical.db")).unwrap();
        canonical_db.import_canonical_session(&original).unwrap();
        let from_canonical = canonical_db
            .export_canonical_session(&original.device.jid)
            .unwrap();

        // Export to whatsmeow DB
        let wm_path = temp_dir.path().join("whatsmeow.db");
        whatsmeow::export_to_whatsmeow(&from_canonical, &wm_path).unwrap();

        // Re-import from whatsmeow DB
        let from_wm = whatsmeow::import_whatsmeow_db(&wm_path).unwrap();

        // Core keys must survive the full round trip
        // (note: whatsmeow only stores private keys, so public key info may be lost)
        assert_eq!(
            original.device.noise_key_private,
            from_wm.device.noise_key_private
        );
        assert_eq!(
            original.device.identity_key_private,
            from_wm.device.identity_key_private
        );
        assert_eq!(
            original.device.signed_pre_key_private,
            from_wm.device.signed_pre_key_private
        );
        assert_eq!(
            original.device.registration_id,
            from_wm.device.registration_id
        );
    }

    // ---- Cross-format migration: Baileys -> whatsmeow ----

    #[test]
    fn test_baileys_to_whatsmeow_migration() {
        use crate::parsers::baileys;
        use std::path::Path;

        let baileys_dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/baileys"));
        let creds_json = std::fs::read_to_string(baileys_dir.join("creds.json")).unwrap();
        let mut baileys_session = baileys::parse_baileys_credentials(&creds_json).unwrap();

        // Load additional store files
        for entry in std::fs::read_dir(baileys_dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let filename = path.file_name().unwrap().to_str().unwrap().to_string();
            if !path.is_file() || filename == "creds.json" {
                continue;
            }
            let content = std::fs::read_to_string(&path).unwrap();
            if filename.starts_with("session-") {
                if let Ok(p) = baileys::parse_baileys_session_file(&filename, &content) {
                    baileys_session.sessions.extend(p);
                }
            } else if filename.starts_with("pre-key-") {
                if let Ok(p) = baileys::parse_baileys_pre_key_file(&filename, &content) {
                    baileys_session.pre_keys.extend(p);
                }
            } else if filename.starts_with("identity-key-") {
                if let Ok(p) = baileys::parse_baileys_identity_key_file(&filename, &content) {
                    baileys_session.identity_keys.extend(p);
                }
            } else if filename.starts_with("sender-key-") {
                if let Ok(p) = baileys::parse_baileys_sender_key_file(&filename, &content) {
                    baileys_session.sender_keys.extend(p);
                }
            } else if filename.starts_with("app-state-sync-key-") {
                if let Ok(p) = baileys::parse_baileys_app_state_sync_key_file(&filename, &content) {
                    baileys_session.app_state_keys.extend(p);
                }
            }
        }

        let temp_dir = TempDir::new().unwrap();
        let wm_path = temp_dir.path().join("whatsmeow.db");

        // Export Baileys -> whatsmeow
        whatsmeow::export_to_whatsmeow(&baileys_session, &wm_path).unwrap();

        // Re-import from whatsmeow
        let wm_session = whatsmeow::import_whatsmeow_db(&wm_path).unwrap();

        // Private keys must survive (whatsmeow uses private key, Baileys has both)
        assert_eq!(
            baileys_session.device.noise_key_private, wm_session.device.noise_key_private,
            "noise_key_private lost in Baileys->whatsmeow"
        );
        assert_eq!(
            baileys_session.device.identity_key_private, wm_session.device.identity_key_private,
            "identity_key_private lost in Baileys->whatsmeow"
        );
        assert_eq!(
            baileys_session.device.signed_pre_key_signature,
            wm_session.device.signed_pre_key_signature,
            "signed_pre_key_signature lost in Baileys->whatsmeow"
        );
        assert_eq!(
            baileys_session.device.registration_id, wm_session.device.registration_id,
            "registration_id lost in Baileys->whatsmeow"
        );

        // Collections must survive
        assert_eq!(
            baileys_session.sessions.len(),
            wm_session.sessions.len(),
            "Sessions lost in Baileys->whatsmeow"
        );
        assert_eq!(
            baileys_session.pre_keys.len(),
            wm_session.pre_keys.len(),
            "Pre-keys lost in Baileys->whatsmeow"
        );
        assert_eq!(
            baileys_session.sender_keys.len(),
            wm_session.sender_keys.len(),
            "Sender keys lost in Baileys->whatsmeow"
        );
    }

    // ---- Cross-format migration: whatsmeow -> whatsapp-rust ----

    #[test]
    fn test_whatsmeow_to_whatsapp_rust_migration() {
        use crate::parsers::whatsapp_rust;

        let original = create_test_session();
        let temp_dir = TempDir::new().unwrap();

        // Export to whatsmeow
        let wm_path = temp_dir.path().join("whatsmeow.db");
        whatsmeow::export_to_whatsmeow(&original, &wm_path).unwrap();

        // Import from whatsmeow
        let wm_session = whatsmeow::import_whatsmeow_db(&wm_path).unwrap();

        // Export to whatsapp-rust
        let wr_path = temp_dir.path().join("whatsapp_rust.db");
        whatsapp_rust::export_to_whatsapp_rust(&wm_session, &wr_path).unwrap();

        // Import from whatsapp-rust
        let wr_session = whatsapp_rust::import_whatsapp_rust_db(&wr_path).unwrap();

        // Private keys must survive the full chain
        assert_eq!(
            original.device.noise_key_private, wr_session.device.noise_key_private,
            "noise_key_private lost in whatsmeow->whatsapp-rust"
        );
        assert_eq!(
            original.device.identity_key_private, wr_session.device.identity_key_private,
            "identity_key_private lost in whatsmeow->whatsapp-rust"
        );
        assert_eq!(
            original.device.registration_id, wr_session.device.registration_id,
            "registration_id lost in whatsmeow->whatsapp-rust"
        );

        // Sessions and sender keys must survive
        assert_eq!(
            original.sessions.len(),
            wr_session.sessions.len(),
            "Sessions lost in whatsmeow->whatsapp-rust"
        );
        assert_eq!(
            original.sender_keys.len(),
            wr_session.sender_keys.len(),
            "Sender keys lost in whatsmeow->whatsapp-rust"
        );
    }

    // ---- Error Cases ----

    #[test]
    fn test_empty_db_returns_error() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("empty.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE whatsmeow_device (jid TEXT PRIMARY KEY, registration_id BIGINT)",
        )
        .unwrap();

        let result = whatsmeow::import_whatsmeow_db(&db_path);
        assert!(result.is_err(), "Should fail on empty device table");
    }

    #[test]
    fn test_nonexistent_db_returns_error() {
        let result = whatsmeow::import_whatsmeow_db("/tmp/nonexistent_whatsmeow_test.db");
        // This might succeed (creating an empty db) or fail - either way the import should fail
        // because there's no device table
        assert!(result.is_err(), "Should fail on non-existent database");
    }

    #[test]
    fn test_session_with_device_id_in_address() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsmeow.db");

        let mut session = create_test_session();
        session.sessions = vec![crate::model::Session {
            id: None,
            device_id: 0,
            their_jid: "5511888880000@s.whatsapp.net".to_string(),
            their_device_id: 3,
            session_data: vec![0x40; 64],
            created_at: 1700000000,
            updated_at: 1700000000,
        }];

        whatsmeow::export_to_whatsmeow(&session, &db_path).unwrap();

        // Verify address format in DB includes device_id
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let their_id: String = conn
            .query_row(
                "SELECT their_id FROM whatsmeow_sessions LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(their_id, "5511888880000@s.whatsapp.net:3");

        // Re-import and verify parsed correctly
        let reimported = whatsmeow::import_whatsmeow_db(&db_path).unwrap();
        assert_eq!(
            reimported.sessions[0].their_jid,
            "5511888880000@s.whatsapp.net"
        );
        assert_eq!(reimported.sessions[0].their_device_id, 3);
    }

    // ---- Real whatsmeow database integration tests ----

    const REAL_WM_DB: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/whatsmeow/examplestore.db"
    );

    #[test]
    fn test_real_whatsmeow_import() {
        let session = whatsmeow::import_whatsmeow_db(REAL_WM_DB).unwrap();

        // Device crypto
        assert_eq!(session.device.noise_key_public.len(), 32);
        assert_eq!(session.device.noise_key_private.len(), 32);
        assert_eq!(session.device.identity_key_public.len(), 32);
        assert!(session.device.identity_key_private.is_some());
        assert_eq!(session.device.signed_pre_key.len(), 32);
        assert!(session.device.signed_pre_key_private.is_some());
        assert_eq!(session.device.signed_pre_key_signature.len(), 64);
        assert!(session.device.registration_id > 0);

        // Metadata
        assert!(!session.device.jid.is_empty());
        assert!(session.device.adv_secret_key.is_some());
        assert!(session.device.adv_account_sig_key.is_some());
        assert!(session.device.account_bytes.is_some());

        // Collections from real DB
        assert_eq!(session.identity_keys.len(), 2, "Expected 2 identity keys");
        assert_eq!(session.pre_keys.len(), 811, "Expected 811 pre-keys");
        assert_eq!(session.sessions.len(), 1, "Expected 1 session");
    }

    #[test]
    fn test_real_whatsmeow_roundtrip() {
        let original = whatsmeow::import_whatsmeow_db(REAL_WM_DB).unwrap();
        let temp_dir = TempDir::new().unwrap();
        let rt_path = temp_dir.path().join("roundtrip.db");

        whatsmeow::export_to_whatsmeow(&original, rt_path.as_path()).unwrap();
        let reimported = whatsmeow::import_whatsmeow_db(&rt_path).unwrap();

        assert_eq!(
            original.device.noise_key_private,
            reimported.device.noise_key_private
        );
        assert_eq!(
            original.device.identity_key_private,
            reimported.device.identity_key_private
        );
        assert_eq!(
            original.device.signed_pre_key_signature,
            reimported.device.signed_pre_key_signature
        );
        assert_eq!(
            original.device.registration_id,
            reimported.device.registration_id
        );
        assert_eq!(original.pre_keys.len(), reimported.pre_keys.len());
        assert_eq!(original.sessions.len(), reimported.sessions.len());
        assert_eq!(original.identity_keys.len(), reimported.identity_keys.len());
    }

    #[test]
    fn test_real_whatsmeow_to_whatsapp_rust() {
        use crate::parsers::whatsapp_rust;

        let wm_session = whatsmeow::import_whatsmeow_db(REAL_WM_DB).unwrap();
        let temp_dir = TempDir::new().unwrap();
        let wr_path = temp_dir.path().join("wr.db");

        whatsapp_rust::export_to_whatsapp_rust(&wm_session, &wr_path).unwrap();
        let wr_session = whatsapp_rust::import_whatsapp_rust_db(&wr_path).unwrap();

        // Keys must survive cross-library migration
        assert_eq!(
            wm_session.device.noise_key_private,
            wr_session.device.noise_key_private
        );
        assert_eq!(
            wm_session.device.registration_id,
            wr_session.device.registration_id
        );
        assert_eq!(
            wm_session.device.signed_pre_key_signature,
            wr_session.device.signed_pre_key_signature
        );
    }
}
