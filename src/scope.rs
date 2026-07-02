use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use regex::Regex;
use colored::Colorize;

pub struct ScopeEngine {
    global_blacklist: Vec<String>,
    project_blacklist: Vec<String>,
    fqdn_regex: Regex,
}

impl ScopeEngine {
    pub fn new(global_path: &Path, project_path: &Path) -> Self {
        let global_blacklist = Self::load_blacklist(global_path);
        let project_blacklist = Self::load_blacklist(project_path);
        
        // Strict regex representing standard FQDN structures
        let fqdn_regex = Regex::new(r"^[a-zA-Z0-9][-a-zA-Z0-9._]{0,253}[a-zA-Z0-9]\.[a-zA-Z]{2,63}$").unwrap();

        Self {
            global_blacklist,
            project_blacklist,
            fqdn_regex,
        }
    }

    /// Loads list from configuration paths and cleans comments/empty lines
    fn load_blacklist(path: &Path) -> Vec<String> {
        let mut list = Vec::new();
        if path.exists() {
            if let Ok(file) = File::open(path) {
                let reader = BufReader::new(file);
                for line in reader.lines().map_while(Result::ok) {
                    let cleaned = line.trim().to_lowercase();
                    if cleaned.is_empty() || cleaned.starts_with('#') {
                        continue;
                    }
                    list.push(cleaned);
                }
            }
        }
        list
    }

    /// Sanitizes target inputs down to lowercased domain names (removes protocols, ports, and trailing paths)
    pub fn sanitize_target(&self, raw_target: &str) -> String {
        let clean = raw_target
            .trim()
            .to_lowercase();
        
        // Strip http:// or https:// prefix
        let clean = if clean.starts_with("https://") {
            &clean[8..]
        } else if clean.starts_with("http://") {
            &clean[7..]
        } else {
            &clean
        };

        // Split on trailing paths or port declarations
        let clean = clean.split('/').next().unwrap_or(clean);
        let clean = clean.split(':').next().unwrap_or(clean);

        clean.to_string()
    }

    /// Checks if a target conforms to a valid FQDN
    pub fn is_valid_fqdn(&self, domain: &str) -> bool {
        self.fqdn_regex.is_match(domain)
    }

    /// Core evaluation engine. Checks blocklists and drops back to console prompt on matching violations.
    pub fn verify_scope_interactive(&self, raw_target: &str) -> bool {
        let clean_domain = self.sanitize_target(raw_target);

        if !self.is_valid_fqdn(&clean_domain) {
            println!("{} '{}' is not a valid FQDN domain signature.", "[-] Error:".red(), raw_target.bold());
            return false;
        }

        // Check global blacklist (such as gov, mil, etc.)
        if self.is_blacklisted(&clean_domain, &self.global_blacklist) {
            println!(
                "{} Target '{}' matches a pattern in the GLOBAL out-of-scope blacklist.",
                "[!] SCOPE WARNING:".yellow().bold(),
                clean_domain.red()
            );
            return self.prompt_user_override();
        }

        // Check project-specific out-of-scope records
        if self.is_blacklisted(&clean_domain, &self.project_blacklist) {
            println!(
                "{} Target '{}' is marked as OUT OF SCOPE for this project.",
                "[!] SCOPE WARNING:".yellow().bold(),
                clean_domain.red()
            );
            return self.prompt_user_override();
        }

        true
    }

    /// Checks direct match or sub-domain matching structures
    fn is_blacklisted(&self, domain: &str, blacklist: &[String]) -> bool {
        for blocked in blacklist {
            if domain == blocked || domain.ends_with(&format!(".{}", blocked)) {
                return true;
            }
        }
        false
    }

    /// Interactive prompt to override scope blocks manually
    fn prompt_user_override(&self) -> bool {
        print!("    Do you want to override scope protection and scan this host anyway? (y/N): ");
        let _ = io::stdout().flush();

        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_ok() {
            let choice = input.trim().to_lowercase();
            if choice == "y" || choice == "yes" {
                println!("{} Manual bypass logged. Proceeding with target scan.", "[+] Override:".green());
                return true;
            }
        }
        println!("{} Scope protection upheld. Dropping target.", "[-] Dropped:".red());
        false
    }
}
