use rusqlite::Connection;
use std::path::Path;
use tracing::info;

use crate::model::*;
use crate::{Result, StorageError};

pub fn import_whatsmeow_db<P: AsRef<Path>>(path: P) -> Result<CanonicalSession> {
    let conn = Connection::open(path.as_ref())?;

    import_whatsmeow_connection(&conn)
}

pub fn import_whatsmeow_connection(_conn: &Connection) -> Result<CanonicalSession> {
    info!("whatsapp-rust adapter not yet implemented");
    Err(StorageError::UnsupportedLibrary(
        "whatsmeow (basic implementation)".to_string(),
    ))
}
