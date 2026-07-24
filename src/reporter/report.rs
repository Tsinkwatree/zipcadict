//! Attack report — structured result output in JSON format.

use crate::dict::loader::DictStats;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Result of a cracking attack.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum AttackResult {
    Success {
        password: String,
        output_dir: String,
    },
    NotFound,
}

/// Performance summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrackSummary {
    pub tried_passwords: u64,
    pub total_passwords: u64,
    /// Passwords tried per second
    pub speed_pwd_per_sec: f64,
}

/// Full attack report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackReport {
    pub target_file: String,
    pub format: String,
    pub dict_file: String,
    pub dict_stats: DictStats,
    pub start_time: String,
    pub end_time: String,
    pub elapsed_secs: f64,
    pub summary: CrackSummary,
    pub result: AttackResult,
}

impl AttackReport {
    /// Save the report to a JSON file.
    pub fn save(&self, path: &Path) -> Result<(), anyhow::Error> {
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, &json)?;
        Ok(())
    }
}
