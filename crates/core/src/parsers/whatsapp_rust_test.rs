#[cfg(test)]
mod tests {
    use crate::database::Database;
    use crate::parsers::whatsapp_rust;
    use tempfile::TempDir;

    fn create_test_session() -> crate::model::CanonicalSession {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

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
                adv_account_sig_key: None,
                adv_account_sig: None,
                adv_device_sig: None,
                account_bytes: Some(vec![0x18; 16]),
                platform: "rust".to_string(),
                business_name: String::new(),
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
                fingerprint: vec![],
                created_at: now,
            }],
            app_state_versions: vec![crate::model::AppStateVersion {
                id: None,
                device_id: 0,
                name: "critical_block".to_string(),
                version: 5,
                hash: vec![],
                state_data: Some(vec![0x70; 16]),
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
            privacy_tokens: vec![],
            message_secrets: vec![],
            tc_tokens: vec![crate::model::TcToken {
                id: None,
                device_id: 0,
                jid: "5511888880000@lid".to_string(),
                token_data: vec![0x80; 16],
                token_timestamp: Some(now),
                sender_timestamp: Some(now - 100),
                updated_at: now,
            }],
            contacts: vec![],
            chat_settings: vec![],
            paired_devices: vec![],
        }
    }

    // ---- Export + Import Roundtrip ----

    #[test]
    fn test_whatsapp_rust_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsapp.db");
        let original = create_test_session();

        // Export
        whatsapp_rust::export_to_whatsapp_rust(&original, &db_path).unwrap();

        // Re-import
        let reimported = whatsapp_rust::import_whatsapp_rust_db(&db_path).unwrap();

        // Core crypto must survive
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
            original.device.identity_key_private,
            reimported.device.identity_key_private
        );
        assert_eq!(
            original.device.signed_pre_key,
            reimported.device.signed_pre_key
        );
        assert_eq!(
            original.device.signed_pre_key_private,
            reimported.device.signed_pre_key_private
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
        assert_eq!(original.device.push_name, reimported.device.push_name);
        assert_eq!(
            original.device.next_pre_key_id,
            reimported.device.next_pre_key_id
        );
        assert_eq!(
            original.device.edge_routing_info,
            reimported.device.edge_routing_info
        );
        assert_eq!(original.device.props_hash, reimported.device.props_hash);
        assert_eq!(
            original.device.account_bytes,
            reimported.device.account_bytes
        );
        assert_eq!(
            original.device.adv_secret_key,
            reimported.device.adv_secret_key
        );

        // Collections
        assert_eq!(original.identity_keys.len(), reimported.identity_keys.len());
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
        assert_eq!(original.tc_tokens.len(), reimported.tc_tokens.len());
    }

    #[test]
    fn test_whatsapp_rust_keypair_format() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsapp.db");
        let session = create_test_session();

        whatsapp_rust::export_to_whatsapp_rust(&session, &db_path).unwrap();

        // Verify raw DB format: keypairs are 64 bytes [private|public]
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let noise_key: Vec<u8> = conn
            .query_row("SELECT noise_key FROM device LIMIT 1", [], |row| row.get(0))
            .unwrap();
        assert_eq!(noise_key.len(), 64, "noise_key should be 64 bytes in DB");
        assert_eq!(&noise_key[0..32], &[0x11; 32], "First 32 bytes = private");
        assert_eq!(&noise_key[32..64], &[0x10; 32], "Last 32 bytes = public");
    }

    #[test]
    fn test_whatsapp_rust_identity_keys_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsapp.db");
        let session = create_test_session();

        whatsapp_rust::export_to_whatsapp_rust(&session, &db_path).unwrap();
        let reimported = whatsapp_rust::import_whatsapp_rust_db(&db_path).unwrap();

        assert_eq!(
            reimported.identity_keys[0].their_jid,
            "5511888880000@s.whatsapp.net:0"
        );
        assert_eq!(reimported.identity_keys[0].identity_key, vec![0x20; 32]);
    }

    #[test]
    fn test_whatsapp_rust_sender_key_address_format() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsapp.db");
        let session = create_test_session();

        whatsapp_rust::export_to_whatsapp_rust(&session, &db_path).unwrap();

        // Verify sender key address format in DB
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let address: String = conn
            .query_row("SELECT address FROM sender_keys LIMIT 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(address, "120363000000@g.us:5511888880000@s.whatsapp.net:0");

        // Re-import and verify parsing
        let reimported = whatsapp_rust::import_whatsapp_rust_db(&db_path).unwrap();
        assert_eq!(reimported.sender_keys[0].group_jid, "120363000000@g.us");
        assert_eq!(
            reimported.sender_keys[0].participant_jid,
            "5511888880000@s.whatsapp.net:0"
        );
    }

    #[test]
    fn test_whatsapp_rust_lid_mappings_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsapp.db");
        let session = create_test_session();

        whatsapp_rust::export_to_whatsapp_rust(&session, &db_path).unwrap();
        let reimported = whatsapp_rust::import_whatsapp_rust_db(&db_path).unwrap();

        assert_eq!(reimported.lid_mappings.len(), 1);
        assert_eq!(reimported.lid_mappings[0].lid, "100000012345678");
        assert_eq!(reimported.lid_mappings[0].phone_number, "5511999990000");
        assert_eq!(reimported.lid_mappings[0].learning_source, "usync");
    }

    #[test]
    fn test_whatsapp_rust_tc_tokens_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsapp.db");
        let session = create_test_session();

        whatsapp_rust::export_to_whatsapp_rust(&session, &db_path).unwrap();
        let reimported = whatsapp_rust::import_whatsapp_rust_db(&db_path).unwrap();

        assert_eq!(reimported.tc_tokens.len(), 1);
        assert_eq!(reimported.tc_tokens[0].jid, "5511888880000@lid");
        assert_eq!(reimported.tc_tokens[0].token_data, vec![0x80; 16]);
    }

    // ---- DB Roundtrip (canonical DB ↔ whatsapp-rust DB) ----

    #[test]
    fn test_whatsapp_rust_canonical_db_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let original = create_test_session();

        // Import into canonical DB
        let canonical_db = Database::new(temp_dir.path().join("canonical.db")).unwrap();
        canonical_db.import_canonical_session(&original).unwrap();
        let from_canonical = canonical_db
            .export_canonical_session(&original.device.jid)
            .unwrap();

        // Export to whatsapp-rust DB
        let wr_path = temp_dir.path().join("whatsapp.db");
        whatsapp_rust::export_to_whatsapp_rust(&from_canonical, &wr_path).unwrap();

        // Re-import from whatsapp-rust DB
        let from_wr = whatsapp_rust::import_whatsapp_rust_db(&wr_path).unwrap();

        // Core keys must survive the full round trip
        assert_eq!(
            original.device.noise_key_public,
            from_wr.device.noise_key_public
        );
        assert_eq!(
            original.device.noise_key_private,
            from_wr.device.noise_key_private
        );
        assert_eq!(
            original.device.identity_key_public,
            from_wr.device.identity_key_public
        );
        assert_eq!(
            original.device.identity_key_private,
            from_wr.device.identity_key_private
        );
        assert_eq!(
            original.device.registration_id,
            from_wr.device.registration_id
        );
    }

    // ---- Cross-format migration: Baileys ↔ whatsapp-rust ----

    #[test]
    fn test_baileys_to_whatsapp_rust_full_migration() {
        use crate::parsers::baileys;
        use std::path::Path;

        // Load full Baileys directory (creds + all store files)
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
        let wr_path = temp_dir.path().join("whatsapp.db");

        // Export Baileys → whatsapp-rust
        whatsapp_rust::export_to_whatsapp_rust(&baileys_session, &wr_path).unwrap();

        // Re-import from whatsapp-rust
        let wr_session = whatsapp_rust::import_whatsapp_rust_db(&wr_path).unwrap();

        // All core crypto must survive
        assert_eq!(
            baileys_session.device.noise_key_public, wr_session.device.noise_key_public,
            "noise_key_public lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.noise_key_private, wr_session.device.noise_key_private,
            "noise_key_private lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.identity_key_public, wr_session.device.identity_key_public,
            "identity_key_public lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.identity_key_private, wr_session.device.identity_key_private,
            "identity_key_private lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.signed_pre_key, wr_session.device.signed_pre_key,
            "signed_pre_key lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.signed_pre_key_private, wr_session.device.signed_pre_key_private,
            "signed_pre_key_private lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.signed_pre_key_signature,
            wr_session.device.signed_pre_key_signature,
            "signed_pre_key_signature lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.registration_id, wr_session.device.registration_id,
            "registration_id lost in Baileys→whatsapp-rust"
        );

        // Account fields must survive
        assert_eq!(
            baileys_session.device.adv_account_sig_key, wr_session.device.adv_account_sig_key,
            "adv_account_sig_key lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.adv_account_sig, wr_session.device.adv_account_sig,
            "adv_account_sig lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.adv_device_sig, wr_session.device.adv_device_sig,
            "adv_device_sig lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.device.account_bytes, wr_session.device.account_bytes,
            "account_bytes (details) lost in Baileys→whatsapp-rust"
        );

        // Metadata
        assert_eq!(
            baileys_session.device.push_name,
            wr_session.device.push_name
        );
        assert_eq!(
            baileys_session.device.props_hash,
            wr_session.device.props_hash
        );
        assert_eq!(
            baileys_session.device.edge_routing_info,
            wr_session.device.edge_routing_info
        );
        assert_eq!(
            baileys_session.device.adv_secret_key,
            wr_session.device.adv_secret_key
        );

        // Collections must survive
        assert_eq!(
            baileys_session.sessions.len(),
            wr_session.sessions.len(),
            "Sessions lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.pre_keys.len(),
            wr_session.pre_keys.len(),
            "Pre-keys lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.sender_keys.len(),
            wr_session.sender_keys.len(),
            "Sender keys lost in Baileys→whatsapp-rust"
        );
        assert_eq!(
            baileys_session.app_state_keys.len(),
            wr_session.app_state_keys.len(),
            "App state keys lost in Baileys→whatsapp-rust"
        );
    }

    #[test]
    fn test_whatsapp_rust_to_baileys_full_migration() {
        use crate::parsers::baileys;

        let original = create_test_session();
        let temp_dir = TempDir::new().unwrap();

        // Export to Baileys format
        let baileys_dir = temp_dir.path().join("baileys_out");
        baileys::export_to_baileys(&original, &baileys_dir).unwrap();

        // Re-import from Baileys
        let creds_json = std::fs::read_to_string(baileys_dir.join("creds.json")).unwrap();
        let mut reimported = baileys::parse_baileys_credentials(&creds_json).unwrap();

        // Load store files
        for entry in std::fs::read_dir(&baileys_dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let filename = path.file_name().unwrap().to_str().unwrap().to_string();
            if !path.is_file() || filename == "creds.json" {
                continue;
            }
            let content = std::fs::read_to_string(&path).unwrap();
            if filename.starts_with("session-") {
                if let Ok(p) = baileys::parse_baileys_session_file(&filename, &content) {
                    reimported.sessions.extend(p);
                }
            } else if filename.starts_with("pre-key-") {
                if let Ok(p) = baileys::parse_baileys_pre_key_file(&filename, &content) {
                    reimported.pre_keys.extend(p);
                }
            } else if filename.starts_with("identity-key-") {
                if let Ok(p) = baileys::parse_baileys_identity_key_file(&filename, &content) {
                    reimported.identity_keys.extend(p);
                }
            } else if filename.starts_with("sender-key-") {
                if let Ok(p) = baileys::parse_baileys_sender_key_file(&filename, &content) {
                    reimported.sender_keys.extend(p);
                }
            } else if filename.starts_with("app-state-sync-key-") {
                if let Ok(p) = baileys::parse_baileys_app_state_sync_key_file(&filename, &content) {
                    reimported.app_state_keys.extend(p);
                }
            }
        }

        // Core crypto must survive whatsapp-rust → Baileys
        assert_eq!(
            original.device.noise_key_public, reimported.device.noise_key_public,
            "noise_key_public lost in whatsapp-rust→Baileys"
        );
        assert_eq!(
            original.device.noise_key_private, reimported.device.noise_key_private,
            "noise_key_private lost in whatsapp-rust→Baileys"
        );
        assert_eq!(
            original.device.identity_key_public, reimported.device.identity_key_public,
            "identity_key_public lost in whatsapp-rust→Baileys"
        );
        assert_eq!(
            original.device.identity_key_private, reimported.device.identity_key_private,
            "identity_key_private lost in whatsapp-rust→Baileys"
        );
        assert_eq!(
            original.device.signed_pre_key, reimported.device.signed_pre_key,
            "signed_pre_key lost in whatsapp-rust→Baileys"
        );
        assert_eq!(
            original.device.signed_pre_key_signature, reimported.device.signed_pre_key_signature,
            "signed_pre_key_signature lost in whatsapp-rust→Baileys"
        );
        assert_eq!(
            original.device.registration_id, reimported.device.registration_id,
            "registration_id lost in whatsapp-rust→Baileys"
        );

        // Account fields must survive
        assert_eq!(
            original.device.adv_account_sig_key, reimported.device.adv_account_sig_key,
            "adv_account_sig_key lost in whatsapp-rust→Baileys"
        );
        assert_eq!(
            original.device.adv_account_sig, reimported.device.adv_account_sig,
            "adv_account_sig lost in whatsapp-rust→Baileys"
        );
        assert_eq!(
            original.device.adv_device_sig, reimported.device.adv_device_sig,
            "adv_device_sig lost in whatsapp-rust→Baileys"
        );

        // Sessions must be preserved (count matches; data is base64-wrapped for non-JSON)
        assert_eq!(
            original.sessions.len(),
            reimported.sessions.len(),
            "Session count lost in whatsapp-rust→Baileys"
        );
        if !original.sessions.is_empty() {
            assert!(
                !reimported.sessions[0].session_data.is_empty(),
                "Session data should not be empty in whatsapp-rust→Baileys"
            );
        }

        // App state keys must survive
        assert_eq!(
            original.app_state_keys.len(),
            reimported.app_state_keys.len(),
            "App state keys lost in whatsapp-rust→Baileys"
        );
    }

    #[test]
    fn test_whatsapp_rust_account_protobuf_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("whatsapp.db");

        let mut session = create_test_session();
        session.device.adv_account_sig_key = Some(vec![0xAA; 32]);
        session.device.adv_account_sig = Some(vec![0xBB; 64]);
        session.device.adv_device_sig = Some(vec![0xCC; 64]);
        session.device.account_bytes = Some(vec![0xDD; 48]);

        // Export encodes these as a protobuf blob in the `account` column
        whatsapp_rust::export_to_whatsapp_rust(&session, &db_path).unwrap();

        // Re-import decodes the protobuf back to individual fields
        let reimported = whatsapp_rust::import_whatsapp_rust_db(&db_path).unwrap();

        assert_eq!(
            reimported.device.adv_account_sig_key,
            Some(vec![0xAA; 32]),
            "adv_account_sig_key not recovered from protobuf"
        );
        assert_eq!(
            reimported.device.adv_account_sig,
            Some(vec![0xBB; 64]),
            "adv_account_sig not recovered from protobuf"
        );
        assert_eq!(
            reimported.device.adv_device_sig,
            Some(vec![0xCC; 64]),
            "adv_device_sig not recovered from protobuf"
        );
        assert_eq!(
            reimported.device.account_bytes,
            Some(vec![0xDD; 48]),
            "account_bytes (details) not recovered from protobuf"
        );
    }

    #[test]
    fn test_empty_db_returns_error() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("empty.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("CREATE TABLE device (id INTEGER PRIMARY KEY)")
            .unwrap();

        let result = whatsapp_rust::import_whatsapp_rust_db(&db_path);
        assert!(result.is_err(), "Should fail on empty device table");
    }

    // ---- Real production database integration tests ----

    const REAL_DB: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/whatsapp-rust/whatsapp.db"
    );

    #[test]
    fn test_real_db_import() {
        let session = whatsapp_rust::import_whatsapp_rust_db(REAL_DB).unwrap();

        // Device crypto keys
        assert_eq!(session.device.noise_key_public.len(), 32);
        assert_eq!(session.device.noise_key_private.len(), 32);
        assert_eq!(session.device.identity_key_public.len(), 32);
        assert!(session.device.identity_key_private.is_some());
        assert_eq!(session.device.signed_pre_key.len(), 32);
        assert!(session.device.signed_pre_key_private.is_some());
        assert_eq!(session.device.signed_pre_key_signature.len(), 64);
        assert!(session.device.registration_id > 0);

        // Device metadata
        assert!(!session.device.jid.is_empty());
        assert!(session.device.lid.is_some());
        assert!(session.device.phone_number.is_some());
        assert!(!session.device.push_name.is_empty());
        assert!(session.device.next_pre_key_id > 0);
        assert!(session.device.adv_secret_key.is_some());
        assert!(session.device.account_bytes.is_some());

        // Account protobuf fields extracted
        assert!(session.device.adv_account_sig_key.is_some());
        assert!(session.device.adv_account_sig.is_some());
        assert!(session.device.adv_device_sig.is_some());

        // Collections — minimum counts from the real DB (grows over time)
        assert!(
            session.identity_keys.len() >= 5,
            "Expected 5+ identity keys, got {}",
            session.identity_keys.len()
        );
        assert!(
            session.pre_keys.len() >= 100,
            "Expected 100+ pre-keys, got {}",
            session.pre_keys.len()
        );
        assert!(
            session.sessions.len() >= 5,
            "Expected 5+ sessions, got {}",
            session.sessions.len()
        );
        assert!(
            session.sender_keys.len() >= 3,
            "Expected 3+ sender keys, got {}",
            session.sender_keys.len()
        );
        assert!(
            session.app_state_keys.len() >= 50,
            "Expected 50+ app state keys, got {}",
            session.app_state_keys.len()
        );
        assert!(
            session.app_state_versions.len() >= 5,
            "Expected 5+ app state versions, got {}",
            session.app_state_versions.len()
        );
        assert!(
            session.lid_mappings.len() >= 4,
            "Expected 4+ LID mappings, got {}",
            session.lid_mappings.len()
        );
        assert!(
            !session.tc_tokens.is_empty(),
            "Expected tc_tokens, got {}",
            session.tc_tokens.len()
        );
    }

    #[test]
    fn test_real_db_sender_key_parsing() {
        let session = whatsapp_rust::import_whatsapp_rust_db(REAL_DB).unwrap();

        // Verify sender keys have proper parsing
        for sk in &session.sender_keys {
            // group_jid can be @g.us (groups) or status@broadcast
            assert!(
                sk.group_jid.contains('@'),
                "group_jid should be a valid JID, got: {}",
                sk.group_jid
            );
            assert!(!sk.sender_key_data.is_empty());
        }
    }

    #[test]
    fn test_real_db_session_address_parsing() {
        let session = whatsapp_rust::import_whatsapp_rust_db(REAL_DB).unwrap();

        for s in &session.sessions {
            assert!(!s.their_jid.is_empty(), "session jid should not be empty");
            assert!(
                !s.session_data.is_empty(),
                "session data should not be empty"
            );
            // JID should contain @ (proper JID format after parsing)
            assert!(
                s.their_jid.contains('@'),
                "session jid should be a proper JID, got: {}",
                s.their_jid
            );
        }
    }

    #[test]
    fn test_real_db_roundtrip_preserves_keys() {
        let original = whatsapp_rust::import_whatsapp_rust_db(REAL_DB).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let roundtrip_path = temp_dir.path().join("roundtrip.db");

        whatsapp_rust::export_to_whatsapp_rust(&original, &roundtrip_path).unwrap();
        let reimported = whatsapp_rust::import_whatsapp_rust_db(&roundtrip_path).unwrap();

        // All crypto keys must be byte-identical
        assert_eq!(
            original.device.noise_key_public, reimported.device.noise_key_public,
            "noise_key_public mismatch"
        );
        assert_eq!(
            original.device.noise_key_private, reimported.device.noise_key_private,
            "noise_key_private mismatch"
        );
        assert_eq!(
            original.device.identity_key_public, reimported.device.identity_key_public,
            "identity_key_public mismatch"
        );
        assert_eq!(
            original.device.identity_key_private, reimported.device.identity_key_private,
            "identity_key_private mismatch"
        );
        assert_eq!(
            original.device.signed_pre_key, reimported.device.signed_pre_key,
            "signed_pre_key mismatch"
        );
        assert_eq!(
            original.device.signed_pre_key_private, reimported.device.signed_pre_key_private,
            "signed_pre_key_private mismatch"
        );
        assert_eq!(
            original.device.signed_pre_key_signature, reimported.device.signed_pre_key_signature,
            "signature mismatch"
        );
        assert_eq!(
            original.device.registration_id, reimported.device.registration_id,
            "registration_id mismatch"
        );
        assert_eq!(
            original.device.adv_secret_key, reimported.device.adv_secret_key,
            "adv_secret_key mismatch"
        );

        // Account protobuf roundtrip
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

        // All collection counts must match
        assert_eq!(
            original.pre_keys.len(),
            reimported.pre_keys.len(),
            "pre_keys count mismatch"
        );
        assert_eq!(
            original.sessions.len(),
            reimported.sessions.len(),
            "sessions count mismatch"
        );
        assert_eq!(
            original.sender_keys.len(),
            reimported.sender_keys.len(),
            "sender_keys count mismatch"
        );
        assert_eq!(
            original.identity_keys.len(),
            reimported.identity_keys.len(),
            "identity_keys count mismatch"
        );
        assert_eq!(
            original.app_state_keys.len(),
            reimported.app_state_keys.len(),
            "app_state_keys count mismatch"
        );
        assert_eq!(
            original.lid_mappings.len(),
            reimported.lid_mappings.len(),
            "lid_mappings count mismatch"
        );
    }

    #[test]
    fn test_real_db_to_baileys_migration() {
        use crate::parsers::baileys;

        let original = whatsapp_rust::import_whatsapp_rust_db(REAL_DB).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let baileys_dir = temp_dir.path().join("baileys_out");

        baileys::export_to_baileys(&original, &baileys_dir).unwrap();

        // Verify creds.json exists and is valid
        let creds = std::fs::read_to_string(baileys_dir.join("creds.json")).unwrap();
        let reimported = baileys::parse_baileys_credentials(&creds).unwrap();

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
            original.device.registration_id,
            reimported.device.registration_id
        );
    }

    #[test]
    fn test_real_db_canonical_roundtrip() {
        let original = whatsapp_rust::import_whatsapp_rust_db(REAL_DB).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let db = Database::new(temp_dir.path().join("canonical.db")).unwrap();
        db.import_canonical_session(&original).unwrap();
        let exported = db.export_canonical_session(&original.device.jid).unwrap();

        // Verify all data survives canonical DB roundtrip
        assert_eq!(
            original.device.noise_key_public,
            exported.device.noise_key_public
        );
        assert_eq!(original.pre_keys.len(), exported.pre_keys.len());
        assert_eq!(original.sessions.len(), exported.sessions.len());
        assert_eq!(original.sender_keys.len(), exported.sender_keys.len());
        assert_eq!(original.identity_keys.len(), exported.identity_keys.len());
        assert_eq!(original.app_state_keys.len(), exported.app_state_keys.len());
        assert_eq!(original.lid_mappings.len(), exported.lid_mappings.len());
    }
}
