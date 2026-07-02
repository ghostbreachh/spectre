use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct GeneralConfig {
    pub output_dir: String,
    pub default_threads: usize,
    pub default_timeout_secs: u64,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ScopeConfig {
    pub global_blacklist: String,
    pub project_blacklist: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ToolsConfig {
    pub subfinder: Option<String>,
    pub amass: Option<String>,
    pub assetfinder: Option<String>,
    pub httpx: Option<String>,
    pub whatweb: Option<String>,
    pub naabu: Option<String>,
    pub nmap: Option<String>,
    pub searchsploit: Option<String>,
    pub feroxbuster: Option<String>,
    pub nuclei: Option<String>,
    pub gowitness: Option<String>,
    pub pandoc: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ScannersConfig {
    pub naabu_rate: usize,
    pub feroxbuster_threads: usize,
    pub nuclei_severity: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Config {
    pub general: GeneralConfig,
    pub scope: ScopeConfig,
    pub tools: ToolsConfig,
    pub scanners: ScannersConfig,
}

impl Config {
    /// Loads and parses the configuration file
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let content = fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)?;
        Ok(config)
    }

    /// Resolves the absolute path to a tool, checking the configuration first,
    /// and falling back to resolving the path via the system environment PATH.
    pub fn get_tool_path(&self, name: &str) -> Option<PathBuf> {
        let configured_path = match name {
            "subfinder" => &self.tools.subfinder,
            "amass" => &self.tools.amass,
            "assetfinder" => &self.tools.assetfinder,
            "httpx" => &self.tools.httpx,
            "whatweb" => &self.tools.whatweb,
            "naabu" => &self.tools.naabu,
            "nmap" => &self.tools.nmap,
            "searchsploit" => &self.tools.searchsploit,
            "feroxbuster" => &self.tools.feroxbuster,
            "nuclei" => &self.tools.nuclei,
            "gowitness" => &self.tools.gowitness,
            "pandoc" => &self.tools.pandoc,
            _ => &None,
        };

        if let Some(path_str) = configured_path {
            if !path_str.trim().is_empty() {
                // Resolve tilde representation
                let expanded_path = if path_str.starts_with("~/") {
                    if let Some(home) = dirs_home_dir() {
                        home.join(&path_str[2..])
                    } else {
                        PathBuf::from(path_str)
                    }
                } else {
                    PathBuf::from(path_str)
                };

                if expanded_path.exists() {
                    return Some(expanded_path);
                }
            }
        }

        // Fallback to checking the OS PATH environment
        which::which(name).ok()
    }
}

/// Helper function to retrieve the user's home directory
fn dirs_home_dir() -> Option<PathBuf> {
    dirs::home_dir()
}
