//! Dictionary loader — reads plain-text password lists, one per line.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// Statistics about the loaded dictionary.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DictStats {
    /// Total passwords loaded (after dedup)
    pub total: u64,
    /// Password length range: (min, max)
    pub len_range: (usize, usize),
    /// File size in bytes
    pub file_size: u64,
}

/// Load a dictionary file, deduplicate entries, and return the list.
///
/// Each non-empty line is a candidate password.
/// Whitespace is trimmed; encoding is assumed UTF-8.
pub fn load_dict(path: &Path) -> Result<(Vec<String>, DictStats), std::io::Error> {
    let file = File::open(path)?;
    let file_size = file.metadata()?.len();
    let reader = BufReader::new(file);

    let mut seen = HashSet::new();
    let mut passwords = Vec::new();
    let mut min_len = usize::MAX;
    let mut max_len = 0;

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let password = trimmed.to_string();
        if !seen.insert(password.clone()) {
            continue; // duplicate, skip
        }

        let len = password.len();
        if len < min_len {
            min_len = len;
        }
        if len > max_len {
            max_len = len;
        }

        passwords.push(password);
    }

    let stats = DictStats {
        total: passwords.len() as u64,
        len_range: (if min_len == usize::MAX { 0 } else { min_len }, max_len),
        file_size,
    };

    Ok((passwords, stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_load_dict_basic() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(f, "password1").unwrap();
        writeln!(f, "password2").unwrap();
        writeln!(f, "password1").unwrap(); // duplicate
        writeln!(f, "").unwrap(); // empty
        writeln!(f, "  trimmed  ").unwrap();

        let (passwords, stats) = load_dict(f.path()).unwrap();
        assert_eq!(passwords.len(), 3);
        assert!(passwords.contains(&"password1".to_string()));
        assert!(passwords.contains(&"password2".to_string()));
        assert!(passwords.contains(&"trimmed".to_string()));
        assert_eq!(stats.total, 3);
    }
}
