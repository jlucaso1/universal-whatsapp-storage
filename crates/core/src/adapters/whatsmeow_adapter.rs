use std::path::Path;
use tracing::info;

use crate::database::Database;
use crate::{Result, StorageError};

pub struct WhatsmeowRuntimeAdapter {
    db: Database,
}

impl WhatsmeowRuntimeAdapter {
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self> {
        let db = Database::new(path)?;
        Ok(Self { db })
    }

    pub fn in_memory() -> Result<Self> {
        let db = Database::in_memory()?;
        Ok(Self { db })
    }

    pub fn get_db(&self) -> &Database {
        &self.db
    }
}
