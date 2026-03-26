use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::{error, info, Level};
use tracing_subscriber::fmt::format::FmtSpan;

use universal_whatsapp_core::model::*;
use universal_whatsapp_core::{init_database, parsers::baileys, Database};

enum SidecarType {
    PrivacyTokens(Vec<PrivacyToken>),
    MessageSecrets(Vec<MessageSecret>),
    TcTokens(Vec<TcToken>),
    ChatSettings(Vec<ChatSettings>),
    PairedDevices(Vec<PairedDevice>),
}

#[derive(Parser)]
#[command(name = "whatsapp-migrate")]
#[command(about = "Universal WhatsApp Storage Layer - Migrate sessions between libraries", long_about = None)]
struct Cli {
    #[arg(short, long, default_value = "info")]
    verbose: Level,

    #[arg(short, long)]
    output: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    ImportBaileys {
        #[arg(help = "Path to Baileys auth_info directory")]
        auth_info_dir: PathBuf,
    },

    ImportWhatsmeow {
        #[arg(help = "Path to whatsmeow SQLite database")]
        database: PathBuf,
    },

    ImportSigilo {
        #[arg(help = "Path to sigilo session directory")]
        session_dir: PathBuf,
    },

    ImportWhatsappRust {
        #[arg(help = "Path to whatsapp-rust SQLite database")]
        database: PathBuf,
    },

    Export {
        #[arg(help = "JID of the device to export")]
        jid: String,

        #[arg(
            short,
            long,
            help = "Output format: json, whatsmeow, baileys, sigilo, whatsapp-rust"
        )]
        format: Option<String>,

        #[arg(short, long, help = "Output path")]
        out: Option<PathBuf>,
    },

    ExportSigilo {
        #[arg(help = "JID of the device to export")]
        jid: String,

        #[arg(help = "Output directory for sigilo session")]
        output: PathBuf,
    },

    ExportBaileys {
        #[arg(help = "JID of the device to export")]
        jid: String,

        #[arg(help = "Output directory for Baileys auth_info")]
        output: PathBuf,
    },

    List,

    Validate {
        #[arg(help = "Path to database to validate")]
        database: PathBuf,
    },

    /// Show compatibility report for all supported libraries
    Compat,
}

fn setup_logging(verbose: Level) {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(verbose)
        .with_span_events(FmtSpan::CLOSE)
        .with_target(true)
        .with_thread_ids(true)
        .finish();

    tracing::subscriber::set_global_default(subscriber).expect("Failed to set tracing subscriber");
}

/// Import all Baileys files from a directory
fn import_baileys_directory(
    auth_info_dir: &PathBuf,
) -> anyhow::Result<universal_whatsapp_core::model::CanonicalSession> {
    use tracing::warn;

    // First, parse credentials
    let creds_path = auth_info_dir.join("creds.json");
    let creds_content = std::fs::read_to_string(&creds_path)?;
    let mut session_data = baileys::parse_baileys_credentials(&creds_content)?;

    // Auto-discover and parse all store files
    let entries = std::fs::read_dir(auth_info_dir)?;
    let mut sessions = Vec::new();
    let mut pre_keys = Vec::new();
    let mut identity_keys = Vec::new();
    let mut sender_keys = Vec::new();
    let mut app_state_keys = Vec::new();
    let mut app_state_versions = Vec::new();
    let mut contacts = Vec::new();
    let mut lid_mappings = Vec::new();
    let mut privacy_tokens = Vec::new();
    let mut message_secrets = Vec::new();
    let mut tc_tokens = Vec::new();
    let mut chat_settings = Vec::new();
    let mut paired_devices = Vec::new();

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();

        if !path.is_file() {
            continue;
        }

        let file_content = std::fs::read_to_string(&path)?;

        // Parse based on filename pattern
        if filename.starts_with("session-") && filename.ends_with(".json") {
            match baileys::parse_baileys_session_file(&filename, &file_content) {
                Ok(parsed) => sessions.extend(parsed),
                Err(e) => warn!("Failed to parse {}: {}", filename, e),
            }
        } else if filename.starts_with("pre-key-") && filename.ends_with(".json") {
            match baileys::parse_baileys_pre_key_file(&filename, &file_content) {
                Ok(parsed) => pre_keys.extend(parsed),
                Err(e) => warn!("Failed to parse {}: {}", filename, e),
            }
        } else if filename.starts_with("identity-key-") && filename.ends_with(".json") {
            match baileys::parse_baileys_identity_key_file(&filename, &file_content) {
                Ok(parsed) => identity_keys.extend(parsed),
                Err(e) => warn!("Failed to parse {}: {}", filename, e),
            }
        } else if filename.starts_with("sender-key-") && filename.ends_with(".json") {
            match baileys::parse_baileys_sender_key_file(&filename, &file_content) {
                Ok(parsed) => sender_keys.extend(parsed),
                Err(e) => warn!("Failed to parse {}: {}", filename, e),
            }
        } else if filename.starts_with("app-state-sync-key-") && filename.ends_with(".json") {
            match baileys::parse_baileys_app_state_sync_key_file(&filename, &file_content) {
                Ok(parsed) => app_state_keys.extend(parsed),
                Err(e) => warn!("Failed to parse {}: {}", filename, e),
            }
        } else if filename.starts_with("app-state-sync-version-") && filename.ends_with(".json") {
            match baileys::parse_baileys_app_state_version_file(&filename, &file_content) {
                Ok(parsed) => app_state_versions.push(parsed),
                Err(e) => warn!("Failed to parse {}: {}", filename, e),
            }
        } else if filename == "contacts.json" || filename == "store.contacts.json" {
            match baileys::parse_baileys_contacts_file(&file_content) {
                Ok(parsed) => contacts.extend(parsed),
                Err(e) => warn!("Failed to parse {}: {}", filename, e),
            }
        } else if filename == "lid-mapping.json" {
            match baileys::parse_baileys_lid_mapping_file(&file_content) {
                Ok(parsed) => lid_mappings.extend(parsed),
                Err(e) => warn!("Failed to parse {}: {}", filename, e),
            }
        } else if let Some(collection) = match filename.as_str() {
            "privacy-tokens.json" => serde_json::from_str(&file_content)
                .ok()
                .map(SidecarType::PrivacyTokens),
            "message-secrets.json" => serde_json::from_str(&file_content)
                .ok()
                .map(SidecarType::MessageSecrets),
            "tc-tokens.json" => serde_json::from_str(&file_content)
                .ok()
                .map(SidecarType::TcTokens),
            "chat-settings.json" => serde_json::from_str(&file_content)
                .ok()
                .map(SidecarType::ChatSettings),
            "paired-devices.json" => serde_json::from_str(&file_content)
                .ok()
                .map(SidecarType::PairedDevices),
            _ => None,
        } {
            match collection {
                SidecarType::PrivacyTokens(v) => privacy_tokens = v,
                SidecarType::MessageSecrets(v) => message_secrets = v,
                SidecarType::TcTokens(v) => tc_tokens = v,
                SidecarType::ChatSettings(v) => chat_settings = v,
                SidecarType::PairedDevices(v) => paired_devices = v,
            }
        }
    }

    session_data.sessions = sessions;
    session_data.pre_keys = pre_keys;
    session_data.identity_keys.extend(identity_keys);
    session_data.sender_keys = sender_keys;
    session_data.app_state_keys = app_state_keys;
    session_data.app_state_versions = app_state_versions;
    session_data.lid_mappings = lid_mappings;
    session_data.privacy_tokens = privacy_tokens;
    session_data.message_secrets = message_secrets;
    session_data.tc_tokens = tc_tokens;
    session_data.chat_settings = chat_settings;
    session_data.paired_devices = paired_devices;
    // Merge contacts, dedup by JID (creds contact takes priority)
    let existing_jids: std::collections::HashSet<String> = session_data
        .contacts
        .iter()
        .map(|c| c.their_jid.clone())
        .collect();
    for c in contacts {
        if !existing_jids.contains(&c.their_jid) {
            session_data.contacts.push(c);
        }
    }

    Ok(session_data)
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    setup_logging(cli.verbose);

    let output_path = cli.output.unwrap_or_else(|| PathBuf::from("universal.db"));

    match cli.command {
        Commands::ImportBaileys { auth_info_dir } => {
            info!("Importing Baileys session from {:?}", auth_info_dir);

            // Import all Baileys files from the directory
            let session_data = import_baileys_directory(&auth_info_dir)?;

            let db = init_database(&output_path)?;
            db.import_canonical_session(&session_data)?;

            info!("Successfully imported Baileys session to {:?}", output_path);
            info!("Device JID: {}", session_data.device.jid);
            info!(
                "Imported {} sessions, {} pre-keys, {} sender keys, {} identity keys",
                session_data.sessions.len(),
                session_data.pre_keys.len(),
                session_data.sender_keys.len(),
                session_data.identity_keys.len()
            );
        }

        Commands::ImportWhatsmeow { database } => {
            info!("Importing whatsmeow session from {:?}", database);

            let db = init_database(&output_path)?;
            let session =
                universal_whatsapp_core::parsers::whatsmeow::import_whatsmeow_db(&database)?;

            db.import_canonical_session(&session)?;

            info!(
                "Successfully imported whatsmeow session to {:?}",
                output_path
            );
            info!("Device JID: {}", session.device.jid);
        }

        Commands::ImportSigilo { session_dir } => {
            info!("Importing sigilo session from {:?}", session_dir);

            let db = init_database(&output_path)?;
            let session =
                universal_whatsapp_core::parsers::sigilo::import_sigilo_session(&session_dir)?;

            db.import_canonical_session(&session)?;

            info!("Successfully imported sigilo session to {:?}", output_path);
            info!("Device JID: {}", session.device.jid);
        }

        Commands::ImportWhatsappRust { database } => {
            info!("Importing whatsapp-rust session from {:?}", database);

            let session = universal_whatsapp_core::parsers::whatsapp_rust::import_whatsapp_rust_db(
                &database,
            )?;

            let db = init_database(&output_path)?;
            db.import_canonical_session(&session)?;

            info!(
                "Successfully imported whatsapp-rust session to {:?}",
                output_path
            );
            info!("Device JID: {}", session.device.jid);
        }

        Commands::Export { jid, format, out } => {
            info!("Exporting session for {}", jid);

            let db = Database::new(&output_path)?;
            let session = db.export_canonical_session(&jid)?;

            match format.as_deref() {
                Some("baileys") => {
                    let output = out.unwrap_or_else(|| PathBuf::from("baileys_auth_info"));
                    universal_whatsapp_core::parsers::baileys::export_to_baileys(
                        &session, &output,
                    )?;
                    info!("Exported session to baileys format at {:?}", output);
                }
                Some("sigilo") => {
                    let output = out.unwrap_or_else(|| PathBuf::from("sigilo_session"));
                    universal_whatsapp_core::parsers::sigilo::export_to_sigilo(&session, &output)?;
                    info!("Exported session to sigilo format at {:?}", output);
                }
                Some("whatsapp-rust") => {
                    let output = out.unwrap_or_else(|| PathBuf::from("whatsapp-rust.db"));
                    universal_whatsapp_core::parsers::whatsapp_rust::export_to_whatsapp_rust(
                        &session, &output,
                    )?;
                    info!("Exported session to whatsapp-rust format at {:?}", output);
                }
                Some("whatsmeow") => {
                    let output = out.unwrap_or_else(|| PathBuf::from("whatsmeow.db"));
                    universal_whatsapp_core::parsers::whatsmeow::export_to_whatsmeow(
                        &session, &output,
                    )?;
                    info!("Exported session to whatsmeow format at {:?}", output);
                }
                Some("json") | None => {
                    let output = out.unwrap_or_else(|| {
                        PathBuf::from(format!("{}.json", jid.replace('@', "_at_")))
                    });
                    let content = serde_json::to_string_pretty(&session)?;
                    std::fs::write(&output, content)?;
                    info!("Exported session to {:?}", output);
                }
                Some(other) => {
                    error!("Unsupported export format: {}. Use: json, baileys, sigilo, whatsapp-rust, whatsmeow", other);
                    std::process::exit(1);
                }
            }
        }

        Commands::ExportSigilo { jid, output } => {
            info!("Exporting session {} to sigilo format", jid);

            let db = Database::new(&output_path)?;
            let session = db.export_canonical_session(&jid)?;

            universal_whatsapp_core::parsers::sigilo::export_to_sigilo(&session, &output)?;

            info!("Exported session to sigilo format at {:?}", output);
        }

        Commands::ExportBaileys { jid, output } => {
            info!("Exporting session {} to baileys format", jid);

            let db = Database::new(&output_path)?;
            let session = db.export_canonical_session(&jid)?;

            universal_whatsapp_core::parsers::baileys::export_to_baileys(&session, &output)?;

            info!("Exported session to baileys format at {:?}", output);
        }

        Commands::List => {
            let db = Database::new(&output_path)?;
            let devices = db.list_devices()?;

            if devices.is_empty() {
                println!("No devices found in database");
            } else {
                println!("Devices in database:");
                for device in devices {
                    println!("  - {} (platform: {})", device.jid, device.platform);
                }
            }
        }

        Commands::Validate { database } => {
            info!("Validating database {:?}", database);

            let db = Database::new(&database)?;
            let devices = db.list_devices()?;

            if devices.is_empty() {
                error!("Database is empty or invalid");
                std::process::exit(1);
            }

            for device in &devices {
                info!("Validating device: {}", device.jid);

                if device.noise_key_public.len() != 32 {
                    error!("Invalid noise_key_public length for {}", device.jid);
                }
                if device.identity_key_public.len() != 32 {
                    error!("Invalid identity_key_public length for {}", device.jid);
                }
                if device.signed_pre_key.len() != 32 {
                    error!("Invalid signed_pre_key length for {}", device.jid);
                }
                if device.signed_pre_key_signature.len() != 64 {
                    error!("Invalid signed_pre_key_signature length for {}", device.jid);
                }
            }

            info!("Validation complete");
        }

        Commands::Compat => {
            let report = universal_whatsapp_core::compat::generate_report();
            println!("{}", report);
        }
    }

    Ok(())
}
