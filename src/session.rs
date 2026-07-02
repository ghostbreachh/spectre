use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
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
    /// Loads the session ledger from file if it exists, otherwise returning default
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

    /// Serializes and writes state data cleanly to disk
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), Box<dyn std::error::Error>> {
        let content = serde_json::to_string_pretty(self)?;
        fs::write(path, content)?;
        Ok(())
    }

    /// Checks if a module step is marked complete
    pub fn is_step_done(&self, step_name: &str) -> bool {
        *self.completed_steps.get(step_name).unwrap_or(&false)
    }

    /// Appends a module step checkpoint to the ledger map
    pub fn mark_step_done(&mut self, step_name: &str) {
        self.completed_steps.insert(step_name.to_string(), true);
    }
}
