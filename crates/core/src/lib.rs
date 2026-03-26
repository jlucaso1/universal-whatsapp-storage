use thiserror::Error;

pub mod adapters;
pub mod compat;
pub mod interchange;
pub mod interchange_convert;
pub mod model;
pub mod validators;

// SQLite-dependent modules (parsers, database) require the "sqlite" feature
#[cfg(feature = "sqlite")]
pub mod database;
#[cfg(feature = "sqlite")]
pub mod parsers;

#[cfg(feature = "sqlite")]
pub use database::Database;
pub use model::*;
pub use validators::{CryptoValidator, ValidationError};

#[derive(Error, Debug)]
pub enum StorageError {
    #[cfg(feature = "sqlite")]
    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("Validation error: {0}")]
    Validation(#[from] ValidationError),

    #[error("Parse error: {0}")]
    Parse(String),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Unsupported library: {0}")]
    UnsupportedLibrary(String),
}

pub type Result<T> = std::result::Result<T, StorageError>;

#[cfg(feature = "sqlite")]
pub fn init_database<P: AsRef<std::path::Path>>(path: P) -> Result<Database> {
    Database::new(path)
}

#[cfg(test)]
#[cfg(feature = "sqlite")]
mod database_test;
#[cfg(test)]
mod validators_test;
#[cfg(test)]
mod interchange_test;
