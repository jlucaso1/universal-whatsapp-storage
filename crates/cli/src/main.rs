use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::{error, info, Level};
use tracing_subscriber::fmt::format::FmtSpan;

use universal_whatsapp_core::{init_database, parsers::baileys, Database};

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
        #[arg(help = "Path to Baileys credentials.json")]
        creds: PathBuf,

        #[arg(help = "Path to Baileys session store (session.json)")]
        session: Option<PathBuf>,

        #[arg(help = "Path to Baileys pre-key store")]
        prekeys: Option<PathBuf>,

        #[arg(help = "Path to Baileys sender-key store")]
        senderkeys: Option<PathBuf>,
    },

    ImportWhatsmeow {
        #[arg(help = "Path to whatsmeow SQLite database")]
        database: PathBuf,
    },

    ImportSigilo {
        #[arg(help = "Path to sigilo session directory")]
        session_dir: PathBuf,
    },

    Export {
        #[arg(help = "JID of the device to export")]
        jid: String,

        #[arg(short, long, help = "Output format: json, whatsmeow, baileys, sigilo")]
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

    List,

    Validate {
        #[arg(help = "Path to database to validate")]
        database: PathBuf,
    },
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

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    setup_logging(cli.verbose);

    let output_path = cli.output.unwrap_or_else(|| PathBuf::from("universal.db"));

    match cli.command {
        Commands::ImportBaileys {
            creds,
            session,
            prekeys,
            senderkeys,
        } => {
            info!("Importing Baileys session from {:?}", creds);

            let db = init_database(&output_path)?;

            let creds_content = std::fs::read_to_string(&creds)?;
            let mut session_data = baileys::parse_baileys_credentials(&creds_content)?;

            if let Some(session_path) = session {
                let session_content = std::fs::read_to_string(&session_path)?;
                let sessions = baileys::parse_baileys_session_store(&session_content)?;
                session_data.sessions = sessions;
            }

            if let Some(prekeys_path) = prekeys {
                let prekeys_content = std::fs::read_to_string(&prekeys_path)?;
                let pre_keys = baileys::parse_baileys_pre_key_store(&prekeys_content)?;
                session_data.pre_keys = pre_keys;
            }

            if let Some(senderkeys_path) = senderkeys {
                let senderkeys_content = std::fs::read_to_string(&senderkeys_path)?;
                let sender_keys = baileys::parse_baileys_sender_key_store(&senderkeys_content)?;
                session_data.sender_keys = sender_keys;
            }

            db.import_canonical_session(&session_data)?;

            info!("Successfully imported Baileys session to {:?}", output_path);
            info!("Device JID: {}", session_data.device.jid);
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

        Commands::Export { jid, format, out } => {
            info!("Exporting session for {}", jid);

            let db = Database::new(&output_path)?;
            let session = db.export_canonical_session(&jid)?;

            let output =
                out.unwrap_or_else(|| PathBuf::from(format!("{}.json", jid.replace('@', "_at_"))));

            let content = serde_json::to_string_pretty(&session)?;
            std::fs::write(&output, content)?;

            info!("Exported session to {:?}", output);
        }

        Commands::ExportSigilo { jid, output } => {
            info!("Exporting session {} to sigilo format", jid);

            let db = Database::new(&output_path)?;
            let session = db.export_canonical_session(&jid)?;

            universal_whatsapp_core::parsers::sigilo::export_to_sigilo(&session, &output)?;

            info!("Exported session to sigilo format at {:?}", output);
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
    }

    Ok(())
}
