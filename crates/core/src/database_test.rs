use tempfile::TempDir;
use universal_whatsapp_core::database::Database;
use universal_whatsapp_core::model::{Device, IdentityKey, PreKey};

#[test]
fn test_create_database() {
    let temp_dir = TempDir::new().unwrap();
    let db = Database::new(temp_dir.path()).unwrap();

    let devices = db.list_devices().unwrap();
    assert!(devices.is_empty());
}

#[test]
fn test_insert_and_get_device() {
    let temp_dir = TempDir::new().unwrap();
    let db = Database::new(temp_dir.path()).unwrap();

    let device = Device {
        id: None,
        jid: "test@s.whatsapp.net".to_string(),
        lid: Some("testLID".to_string()),
        phone_number: Some("+1234567890".to_string()),
        registration_id: 12345,
        noise_key_public: vec![0u8; 32],
        noise_key_private: vec![0u8; 32],
        identity_key_public: vec![0u8; 32],
        signed_pre_key: vec![0u8; 32],
        signed_pre_key_id: 1,
        signed_pre_key_signature: vec![0u8; 64],
        pre_key_id_offset: 0,
        next_pre_key_id: 100,
        adv_secret_key: None,
        adv_account_sig_key: None,
        adv_account_sig: None,
        adv_device_sig: None,
        account_bytes: None,
        platform: "web".to_string(),
        business_name: "".to_string(),
        push_name: "testuser".to_string(),
        edge_routing_info: None,
        props_hash: None,
        created_at: 1000,
        updated_at: 1000,
    };

    let id = db.insert_device(&device).unwrap();
    assert!(id > 0);

    let retrieved = db.get_device("test@s.whatsapp.net").unwrap();
    assert!(retrieved.is_some());

    let retrieved_device = retrieved.unwrap();
    assert_eq!(retrieved_device.jid, "test@s.whatsapp.net");
    assert_eq!(retrieved_device.registration_id, 12345);
}

#[test]
fn test_list_devices() {
    let temp_dir = TempDir::new().unwrap();
    let db = Database::new(temp_dir.path()).unwrap();

    let device1 = Device {
        id: None,
        jid: "test1@s.whatsapp.net".to_string(),
        lid: None,
        phone_number: None,
        registration_id: 1,
        noise_key_public: vec![0u8; 32],
        noise_key_private: vec![0u8; 32],
        identity_key_public: vec![0u8; 32],
        signed_pre_key: vec![0u8; 32],
        signed_pre_key_id: 1,
        signed_pre_key_signature: vec![0u8; 64],
        pre_key_id_offset: 0,
        next_pre_key_id: 100,
        adv_secret_key: None,
        adv_account_sig_key: None,
        adv_account_sig: None,
        adv_device_sig: None,
        account_bytes: None,
        platform: "web".to_string(),
        business_name: "".to_string(),
        push_name: "".to_string(),
        edge_routing_info: None,
        props_hash: None,
        created_at: 1000,
        updated_at: 1000,
    };

    let device2 = Device {
        id: None,
        jid: "test2@s.whatsapp.net".to_string(),
        lid: None,
        phone_number: None,
        registration_id: 2,
        noise_key_public: vec![0u8; 32],
        noise_key_private: vec![0u8; 32],
        identity_key_public: vec![0u8; 32],
        signed_pre_key: vec![0u8; 32],
        signed_pre_key_id: 1,
        signed_pre_key_signature: vec![0u8; 64],
        pre_key_id_offset: 0,
        next_pre_key_id: 100,
        adv_secret_key: None,
        adv_account_sig_key: None,
        adv_account_sig: None,
        adv_device_sig: None,
        account_bytes: None,
        platform: "web".to_string(),
        business_name: "".to_string(),
        push_name: "".to_string(),
        edge_routing_info: None,
        props_hash: None,
        created_at: 1000,
        updated_at: 1000,
    };

    db.insert_device(&device1).unwrap();
    db.insert_device(&device2).unwrap();

    let devices = db.list_devices().unwrap();
    assert_eq!(devices.len(), 2);
}

#[test]
fn test_delete_device() {
    let temp_dir = TempDir::new().unwrap();
    let db = Database::new(temp_dir.path()).unwrap();

    let device = Device {
        id: None,
        jid: "delete@s.whatsapp.net".to_string(),
        lid: None,
        phone_number: None,
        registration_id: 1,
        noise_key_public: vec![0u8; 32],
        noise_key_private: vec![0u8; 32],
        identity_key_public: vec![0u8; 32],
        signed_pre_key: vec![0u8; 32],
        signed_pre_key_id: 1,
        signed_pre_key_signature: vec![0u8; 64],
        pre_key_id_offset: 0,
        next_pre_key_id: 100,
        adv_secret_key: None,
        adv_account_sig_key: None,
        adv_account_sig: None,
        adv_device_sig: None,
        account_bytes: None,
        platform: "web".to_string(),
        business_name: "".to_string(),
        push_name: "".to_string(),
        edge_routing_info: None,
        props_hash: None,
        created_at: 1000,
        updated_at: 1000,
    };

    db.insert_device(&device).unwrap();
    db.delete_device("delete@s.whatsapp.net").unwrap();

    let retrieved = db.get_device("delete@s.whatsapp.net").unwrap();
    assert!(retrieved.is_none());
}
