use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct SessionLedger {
    pub target: String,
    pub created_at: String,
    pub updated_at: String,
    pub completed_steps: HashMap<String, bool>,
    pub metadata: HashMap<String, String>,
}

impl SessionLedger {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Self {
        if path.as_ref().exists() {
            if let Ok(content) = fs::read_to_string(path) {
                if let Ok(ledger) = serde_json::from_str(&content) {
                    return ledger;
                }
            }
        }
        Self::default()
    }

    /// Atomic write: write temp file -> fsync -> rename so mid-write crashes never corrupt state.
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), Box<dyn std::error::Error>> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = path.with_extension("json.tmp");
        let content = serde_json::to_string_pretty(self)?;
        let mut file = fs::File::create(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn is_step_done(&self, step_name: &str) -> bool {
        *self.completed_steps.get(step_name).unwrap_or(&false)
    }

    pub fn mark_step_done(&mut self, step_name: &str) {
        self.completed_steps.insert(step_name.to_string(), true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("spectre_sess_test_{}", std::process::id()));
        let path = dir.join(".session.json");
        let mut s = SessionLedger::default();
        s.target = "example.com".to_string();
        s.mark_step_done("scope_intel");
        s.save_to_file(&path).unwrap();

        assert!(path.exists());
        assert!(!path.with_extension("json.tmp").exists());

        let loaded = SessionLedger::load_from_file(&path);
        assert_eq!(loaded.target, "example.com");
        assert!(loaded.is_step_done("scope_intel"));
        assert!(!loaded.is_step_done("nuclei_scan"));

        let _ = fs::remove_dir_all(&dir);
    }
}
