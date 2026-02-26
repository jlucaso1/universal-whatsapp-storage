use std::path::Path;
use tracing::{debug, info};

use crate::model::*;
use crate::{Result, StorageError};

pub fn import_whatsapp_rust_db<P: AsRef<Path>>(_path: P) -> Result<CanonicalSession> {
    info!("whatsapp-rust adapter not yet implemented");
    Err(StorageError::UnsupportedLibrary(
        "whatsapp-rust".to_string(),
    ))
}

pub fn export_to_whatsapp_rust(_session: &CanonicalSession, _path: &Path) -> Result<()> {
    info!("whatsapp-rust export not yet implemented");
    Err(StorageError::UnsupportedLibrary(
        "whatsapp-rust".to_string(),
    ))
}
