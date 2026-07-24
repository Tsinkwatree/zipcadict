//! Checkpoint — save/load cracking progress for resume support.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

/// A checkpoint record: enough info to resume a cracking session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Path to the target archive
    pub target_file: String,
    /// Path to the dictionary
    pub dict_file: String,
    /// Total passwords in dictionary
    pub total: u64,
    /// Number of passwords already tried
    pub tried: u64,
    /// ISO 8601 timestamp of last save
    pub timestamp: String,
}

impl Checkpoint {
    /// Load a checkpoint from disk.
    pub fn load(path: &std::path::Path) -> Result<Self, anyhow::Error> {
        let data = fs::read_to_string(path)?;
        let ckpt: Checkpoint = serde_json::from_str(&data)?;
        Ok(ckpt)
    }

    /// Save checkpoint to disk (atomic write: write to temp, then rename).
    pub fn save(&self, path: &std::path::Path) -> Result<(), anyhow::Error> {
        let json = serde_json::to_string_pretty(self)?;
        let tmp_path = path.with_extension("ckpt.tmp");
        fs::write(&tmp_path, &json)?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }
}

/// Thread-safe checkpoint handle for periodic saves during cracking.
pub struct CheckpointHandle {
    path: PathBuf,
    lock: Mutex<()>,
}

impl CheckpointHandle {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    /// Save a checkpoint. Lock ensures no concurrent writes.
    pub fn save(&self, ckpt: &Checkpoint) -> Result<(), anyhow::Error> {
        let _guard = self.lock.lock().unwrap();
        ckpt.save(&self.path)
    }
}
