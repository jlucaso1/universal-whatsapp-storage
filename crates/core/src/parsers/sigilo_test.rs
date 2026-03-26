#[cfg(test)]
mod tests {
    use crate::database::Database;
    use crate::parsers::sigilo;
    use tempfile::TempDir;

    const TESTDATA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/sigilo");

    // ---- Import from Fixture ----

    #[test]
    fn test_import_sigilo_fixture() {
        let session = sigilo::import_sigilo_session(TESTDATA_DIR).unwrap();
        let device = &session.device;

        // Registration ID from plain format
        assert_eq!(device.registration_id, 54321);

        // Noise keys from WANoiseInfo (plain base64 strings)
        assert_eq!(device.noise_key_public.len(), 32);
        assert_eq!(device.noise_key_private.len(), 32);
        assert!(
            device.noise_key_public.iter().all(|&b| b == 0x10),
            "Expected noise_pub=0x10, got first byte=0x{:02x}",
            device.noise_key_public[0]
        );
        assert!(
            device.noise_key_private.iter().all(|&b| b == 0x11),
            "Expected noise_priv=0x11, got first byte=0x{:02x}",
            device.noise_key_private[0]
        );

        // Identity key from signal_static_pubkey (plain base64, non-encrypted)
        assert_eq!(device.identity_key_public.len(), 32);
        assert!(
            device.identity_key_public.iter().all(|&b| b == 0x12),
            "Expected identity_pub=0x12, got first byte=0x{:02x}",
            device.identity_key_public[0]
        );

        // Identity private from signal_static_privkey (plain base64, non-encrypted)
        assert!(
            device.identity_key_private.is_some(),
            "identity_key_private should be extracted from signal_static_privkey"
        );
        let id_priv = device.identity_key_private.as_ref().unwrap();
        assert_eq!(id_priv.len(), 32);
        assert!(
            id_priv.iter().all(|&b| b == 0x13),
            "Expected identity_priv=0x13, got first byte=0x{:02x}",
            id_priv[0]
        );

        // Signed pre-key from signed-prekey-store (_b format)
        assert_eq!(device.signed_pre_key.len(), 32);
        assert!(
            device.signed_pre_key.iter().all(|&b| b == 0x14),
            "Expected signed_pre_key=0x14, got first byte=0x{:02x}",
            device.signed_pre_key[0]
        );
        assert_eq!(device.signed_pre_key_id, 7);

        // Signed pre-key private
        assert!(
            device.signed_pre_key_private.is_some(),
            "signed_pre_key_private should be extracted"
        );
        let spk_priv = device.signed_pre_key_private.as_ref().unwrap();
        assert!(
            spk_priv.iter().all(|&b| b == 0x15),
            "Expected signed_pre_key_priv=0x15, got first byte=0x{:02x}",
            spk_priv[0]
        );

        // Signature
        assert_eq!(device.signed_pre_key_signature.len(), 64);
        assert!(
            device.signed_pre_key_signature.iter().all(|&b| b == 0x16),
            "Expected signature=0x16, got first byte=0x{:02x}",
            device.signed_pre_key_signature[0]
        );

        // JID derived from localstorage phone number
        assert!(
            device.jid.contains("5511999990000"),
            "JID should contain phone from localstorage"
        );
    }

    #[test]
    fn test_sigilo_pre_keys_parsed() {
        let session = sigilo::import_sigilo_session(TESTDATA_DIR).unwrap();

        assert_eq!(session.pre_keys.len(), 1, "Should parse 1 pre-key");
        assert_eq!(session.pre_keys[0].key_id, 1);
        assert_eq!(session.pre_keys[0].key_data.len(), 32);
        assert!(session.pre_keys[0].key_data.iter().all(|&b| b == 0x17));
    }

    #[test]
    fn test_sigilo_sessions_parsed() {
        let session = sigilo::import_sigilo_session(TESTDATA_DIR).unwrap();

        assert_eq!(session.sessions.len(), 1, "Should parse 1 session");
        assert!(session.sessions[0].their_jid.contains("5511999990000"));
    }

    #[test]
    fn test_sigilo_sender_keys_parsed() {
        let session = sigilo::import_sigilo_session(TESTDATA_DIR).unwrap();

        assert_eq!(session.sender_keys.len(), 1, "Should parse 1 sender key");
        assert!(
            session.sender_keys[0]
                .group_jid
                .contains("120363000000@g.us")
                || !session.sender_keys[0].sender_key_data.is_empty()
        );
    }

    // ---- Export + Re-Import Roundtrip ----

    #[test]
    fn test_sigilo_roundtrip() {
        let original = sigilo::import_sigilo_session(TESTDATA_DIR).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let export_path = temp_dir.path();

        // Export
        sigilo::export_to_sigilo(&original, export_path).unwrap();

        // Verify files created
        assert!(export_path.join("signal-storage.json").exists());
        assert!(export_path.join("localstorage.json").exists());
        assert!(export_path.join("hkdf-keys.json").exists());

        // Re-import
        let reimported = sigilo::import_sigilo_session(export_path).unwrap();

        // Critical fields must survive roundtrip
        assert_eq!(
            original.device.registration_id, reimported.device.registration_id,
            "Registration ID must survive roundtrip"
        );
        assert_eq!(
            original.device.noise_key_public, reimported.device.noise_key_public,
            "Noise key public must survive roundtrip"
        );
        assert_eq!(
            original.device.noise_key_private, reimported.device.noise_key_private,
            "Noise key private must survive roundtrip"
        );
        assert_eq!(
            original.device.identity_key_public, reimported.device.identity_key_public,
            "Identity key public must survive roundtrip"
        );
        assert_eq!(
            original.device.signed_pre_key, reimported.device.signed_pre_key,
            "Signed pre-key must survive roundtrip"
        );
        assert_eq!(
            original.device.signed_pre_key_signature, reimported.device.signed_pre_key_signature,
            "Signature must survive roundtrip"
        );
    }

    // ---- Database Roundtrip ----

    #[test]
    fn test_sigilo_db_roundtrip() {
        let original = sigilo::import_sigilo_session(TESTDATA_DIR).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let db = Database::new(temp_dir.path().join("test.db")).unwrap();

        let device_id = db.import_canonical_session(&original).unwrap();
        assert!(device_id > 0);

        let exported = db.export_canonical_session(&original.device.jid).unwrap();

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

        // Verify sub-collections survived
        assert_eq!(original.pre_keys.len(), exported.pre_keys.len());
        assert_eq!(original.sessions.len(), exported.sessions.len());
        assert_eq!(original.sender_keys.len(), exported.sender_keys.len());
    }

    // ---- Fix #4: Sigilo export includes identity_keys, sender_keys, app_state_keys ----

    #[test]
    fn test_sigilo_export_includes_collections() {
        let original = sigilo::import_sigilo_session(TESTDATA_DIR).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let export_path = temp_dir.path();

        sigilo::export_to_sigilo(&original, export_path).unwrap();

        // Read exported signal-storage.json
        let content = std::fs::read_to_string(export_path.join("signal-storage.json")).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        let stores = parsed.get("stores").unwrap();

        // Verify identity-store is present and non-empty (if we had identity keys)
        assert!(
            stores.get("identity-store").is_some(),
            "identity-store should be exported"
        );

        // Verify senderkey-store is present
        assert!(
            stores.get("senderkey-store").is_some(),
            "senderkey-store should be exported"
        );

        // Verify sync-keys is present
        assert!(
            stores.get("sync-keys").is_some(),
            "sync-keys (app_state_keys) should be exported"
        );

        // Re-import and verify collections survive
        let reimported = sigilo::import_sigilo_session(export_path).unwrap();
        assert_eq!(
            original.pre_keys.len(),
            reimported.pre_keys.len(),
            "Pre-keys must survive roundtrip"
        );
        assert_eq!(
            original.sessions.len(),
            reimported.sessions.len(),
            "Sessions must survive roundtrip"
        );
    }

    // ---- Cross-Format Migration ----

    #[test]
    fn test_sigilo_to_baileys_migration() {
        use crate::parsers::baileys;

        let sigilo_session = sigilo::import_sigilo_session(TESTDATA_DIR).unwrap();

        let temp_dir = TempDir::new().unwrap();
        let baileys_dir = temp_dir.path().join("baileys_out");

        // Export sigilo session as baileys format
        baileys::export_to_baileys(&sigilo_session, &baileys_dir).unwrap();

        // Re-import as baileys
        let creds_json = std::fs::read_to_string(baileys_dir.join("creds.json")).unwrap();
        let baileys_session = baileys::parse_baileys_credentials(&creds_json).unwrap();

        // Key material must be preserved across formats
        assert_eq!(
            sigilo_session.device.noise_key_public, baileys_session.device.noise_key_public,
            "Noise key public must survive sigilo→baileys migration"
        );
        assert_eq!(
            sigilo_session.device.noise_key_private, baileys_session.device.noise_key_private,
            "Noise key private must survive sigilo→baileys migration"
        );
        assert_eq!(
            sigilo_session.device.identity_key_public, baileys_session.device.identity_key_public,
            "Identity key public must survive sigilo→baileys migration"
        );
        assert_eq!(
            sigilo_session.device.registration_id, baileys_session.device.registration_id,
            "Registration ID must survive sigilo→baileys migration"
        );
    }

    // ---- Error Cases ----

    #[test]
    fn test_sigilo_missing_signal_storage() {
        let temp_dir = TempDir::new().unwrap();
        // Write only hkdf-keys.json, no signal-storage.json
        std::fs::write(temp_dir.path().join("hkdf-keys.json"), r#"["", ""]"#).unwrap();

        let result = sigilo::import_sigilo_session(temp_dir.path());
        assert!(
            result.is_err(),
            "Should fail when signal-storage.json is missing"
        );
    }

    #[test]
    fn test_sigilo_missing_hkdf_keys() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(
            temp_dir.path().join("signal-storage.json"),
            r#"{"stores": {}}"#,
        )
        .unwrap();

        let result = sigilo::import_sigilo_session(temp_dir.path());
        assert!(
            result.is_err(),
            "Should fail when hkdf-keys.json is missing"
        );
    }

    // ---- Real sigilo session integration tests ----

    const REAL_SIGILO_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/sigilo-real");

    #[test]
    fn test_real_sigilo_import() {
        let session = sigilo::import_sigilo_session(REAL_SIGILO_DIR).unwrap();

        // Device
        assert!(!session.device.jid.is_empty());
        assert_eq!(session.device.noise_key_public.len(), 32);
        assert_eq!(session.device.noise_key_private.len(), 32);
        assert_eq!(session.device.identity_key_public.len(), 32);
        assert_eq!(session.device.signed_pre_key.len(), 32);
        assert_eq!(session.device.signed_pre_key_signature.len(), 64);

        // Real data counts
        assert!(
            session.identity_keys.len() >= 20,
            "Expected 20+ identity keys, got {}",
            session.identity_keys.len()
        );
        assert!(
            session.pre_keys.len() >= 100,
            "Expected 100+ pre-keys, got {}",
            session.pre_keys.len()
        );
        assert!(
            session.sessions.len() >= 10,
            "Expected 10+ sessions, got {}",
            session.sessions.len()
        );
        assert!(
            session.sender_keys.len() >= 5,
            "Expected 5+ sender keys, got {}",
            session.sender_keys.len()
        );

        // Contacts and LID mappings from model-storage.json
        assert!(
            session.contacts.len() >= 50,
            "Expected 50+ contacts, got {}",
            session.contacts.len()
        );
        assert!(
            session.lid_mappings.len() >= 20,
            "Expected 20+ LID mappings, got {}",
            session.lid_mappings.len()
        );
    }

    #[test]
    fn test_real_sigilo_to_whatsapp_rust() {
        use crate::parsers::whatsapp_rust;

        let sigilo = sigilo::import_sigilo_session(REAL_SIGILO_DIR).unwrap();
        let temp_dir = TempDir::new().unwrap();
        let wr_path = temp_dir.path().join("wr.db");

        whatsapp_rust::export_to_whatsapp_rust(&sigilo, &wr_path).unwrap();
        let wr = whatsapp_rust::import_whatsapp_rust_db(&wr_path).unwrap();

        assert_eq!(sigilo.device.noise_key_public, wr.device.noise_key_public);
        assert_eq!(sigilo.device.noise_key_private, wr.device.noise_key_private);
        assert_eq!(sigilo.device.registration_id, wr.device.registration_id);
        assert_eq!(sigilo.sessions.len(), wr.sessions.len());
        assert_eq!(sigilo.pre_keys.len(), wr.pre_keys.len());
        assert_eq!(sigilo.lid_mappings.len(), wr.lid_mappings.len());
    }

    #[test]
    fn test_real_sigilo_canonical_db_roundtrip() {
        let original = sigilo::import_sigilo_session(REAL_SIGILO_DIR).unwrap();
        let temp_dir = TempDir::new().unwrap();
        let db = Database::new(temp_dir.path().join("canonical.db")).unwrap();

        db.import_canonical_session(&original).unwrap();
        let exported = db.export_canonical_session(&original.device.jid).unwrap();

        assert_eq!(
            original.device.noise_key_public,
            exported.device.noise_key_public
        );
        assert_eq!(original.pre_keys.len(), exported.pre_keys.len());
        assert_eq!(original.sessions.len(), exported.sessions.len());
        assert_eq!(original.identity_keys.len(), exported.identity_keys.len());
        assert_eq!(original.contacts.len(), exported.contacts.len());
        assert_eq!(original.lid_mappings.len(), exported.lid_mappings.len());
    }
}
