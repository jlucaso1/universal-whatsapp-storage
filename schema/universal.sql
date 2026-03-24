-- Universal WhatsApp Storage Layer - Canonical SQLite Schema
-- Version: 1.0.0
-- Based on whatsmeow schema with extensions for multi-library compatibility

-- Enable WAL mode for concurrent access
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

-- Core device/credentials table
CREATE TABLE IF NOT EXISTS device (
    id INTEGER PRIMARY KEY,
    jid TEXT UNIQUE NOT NULL,
    lid TEXT,
    phone_number TEXT,
    
    -- Core cryptographic identity
    registration_id INTEGER NOT NULL CHECK (registration_id >= 0 AND registration_id < 4294967296),
    
    noise_key_public BLOB NOT NULL CHECK (length(noise_key_public) = 32),
    noise_key_private BLOB NOT NULL CHECK (length(noise_key_private) = 32),
    
    identity_key_public BLOB NOT NULL CHECK (length(identity_key_public) = 32),
    identity_key_private BLOB CHECK (length(identity_key_private) = 32 OR identity_key_private IS NULL),

    -- Signed pre-key
    signed_pre_key BLOB NOT NULL CHECK (length(signed_pre_key) = 32),
    signed_pre_key_id INTEGER NOT NULL CHECK (signed_pre_key_id >= 0 AND signed_pre_key_id < 16777216),
    signed_pre_key_signature BLOB NOT NULL CHECK (length(signed_pre_key_signature) = 64),
    signed_pre_key_private BLOB CHECK (length(signed_pre_key_private) = 32 OR signed_pre_key_private IS NULL),
    
    -- Pre-keys (batch)
    pre_key_id_offset INTEGER NOT NULL DEFAULT 0,
    next_pre_key_id INTEGER NOT NULL DEFAULT 0,
    
    -- Account info
    adv_secret_key TEXT,
    adv_account_sig_key BLOB CHECK (length(adv_account_sig_key) = 32 OR adv_account_sig_key IS NULL),
    adv_account_sig BLOB CHECK (length(adv_account_sig) = 64 OR adv_account_sig IS NULL),
    adv_device_sig BLOB CHECK (length(adv_device_sig) = 64 OR adv_device_sig IS NULL),
    account_bytes BLOB,
    
    -- Device info
    platform TEXT DEFAULT '',
    business_name TEXT DEFAULT '',
    push_name TEXT DEFAULT '',
    
    -- Routing info (for anti-ban)
    edge_routing_info BLOB,
    props_hash TEXT,
    
    -- Metadata
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

-- Identity keys (other users' keys)
CREATE TABLE IF NOT EXISTS identity_keys (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    their_jid TEXT NOT NULL,
    their_lid TEXT,
    identity_key BLOB NOT NULL CHECK (length(identity_key) = 32),
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, their_jid)
);

-- Pre-keys (our pre-keys for other devices to use)
CREATE TABLE IF NOT EXISTS pre_keys (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    key_id INTEGER NOT NULL CHECK (key_id >= 0 AND key_id < 16777216),
    key_data BLOB NOT NULL,
    uploaded INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, key_id)
);

-- Signal sessions (per-recipient session state)
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    their_jid TEXT NOT NULL,
    their_device_id INTEGER NOT NULL DEFAULT 0,
    session_data BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, their_jid, their_device_id)
);

-- Sender keys (group encryption state)
CREATE TABLE IF NOT EXISTS sender_keys (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    group_jid TEXT NOT NULL,
    participant_jid TEXT NOT NULL,
    sender_key_data BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, group_jid, participant_jid)
);

-- App state sync keys
CREATE TABLE IF NOT EXISTS app_state_keys (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    key_id BLOB NOT NULL,
    key_data BLOB NOT NULL,
    timestamp INTEGER NOT NULL,
    fingerprint BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, key_id)
);

-- App state version tracking
CREATE TABLE IF NOT EXISTS app_state_versions (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    hash BLOB NOT NULL CHECK (length(hash) = 128),
    state_data BLOB,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, name)
);

-- App state mutation MACs (for conflict resolution)
CREATE TABLE IF NOT EXISTS app_state_mutation_macs (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    index_mac BLOB CHECK (length(index_mac) = 32 OR index_mac IS NULL),
    value_mac BLOB NOT NULL CHECK (length(value_mac) = 32),
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id, name) REFERENCES app_state_versions(device_id, name) ON DELETE CASCADE,
    UNIQUE(device_id, name, version, index_mac)
);

-- LID (Legacy ID) to Phone Number mapping
CREATE TABLE IF NOT EXISTS lid_mapping (
    id INTEGER PRIMARY KEY,
    lid TEXT UNIQUE NOT NULL,
    phone_number TEXT NOT NULL,
    learning_source TEXT DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

-- Privacy tokens
CREATE TABLE IF NOT EXISTS privacy_tokens (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    their_jid TEXT NOT NULL,
    token_data BLOB NOT NULL,
    timestamp INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, their_jid)
);

-- Message secrets (for secret chats)
CREATE TABLE IF NOT EXISTS message_secrets (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    chat_jid TEXT NOT NULL,
    sender_jid TEXT NOT NULL,
    message_id TEXT NOT NULL,
    key_data BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, chat_jid, sender_jid, message_id)
);

-- TC Tokens (token-based authentication)
CREATE TABLE IF NOT EXISTS tc_tokens (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    jid TEXT NOT NULL,
    token_data BLOB NOT NULL,
    token_timestamp INTEGER,
    sender_timestamp INTEGER,
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, jid)
);

-- Contacts
CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    their_jid TEXT NOT NULL,
    first_name TEXT DEFAULT '',
    full_name TEXT DEFAULT '',
    push_name TEXT DEFAULT '',
    business_name TEXT DEFAULT '',
    redacted_phone TEXT,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, their_jid)
);

-- Chat settings
CREATE TABLE IF NOT EXISTS chat_settings (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    chat_jid TEXT NOT NULL,
    muted_until INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, chat_jid)
);

-- Device list (paired devices)
CREATE TABLE IF NOT EXISTS paired_devices (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    device_jid TEXT NOT NULL,
    device_name TEXT,
    is_primary INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE,
    UNIQUE(device_id, device_jid)
);

-- Source tracking (for migration metadata)
CREATE TABLE IF NOT EXISTS migration_source (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    source_library TEXT NOT NULL,
    source_version TEXT,
    original_jid TEXT,
    migrated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    
    FOREIGN KEY (device_id) REFERENCES device(id) ON DELETE CASCADE
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_identity_keys_jid ON identity_keys(their_jid);
CREATE INDEX IF NOT EXISTS idx_sessions_jid ON sessions(their_jid);
CREATE INDEX IF NOT EXISTS idx_sender_keys_group ON sender_keys(group_jid);
CREATE INDEX IF NOT EXISTS idx_app_state_keys_name ON app_state_keys(key_id);
CREATE INDEX IF NOT EXISTS idx_lid_mapping_lid ON lid_mapping(lid);
CREATE INDEX IF NOT EXISTS idx_lid_mapping_phone ON lid_mapping(phone_number);

-- Version tracking
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);
INSERT OR IGNORE INTO schema_version (version) VALUES (1);
