use colored::Colorize;
use regex::Regex;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::path::Path;

pub struct ScopeEngine {
    global_blacklist: Vec<String>,
    project_blacklist: Vec<String>,
    fqdn_regex: Regex,
}

impl ScopeEngine {
    pub fn new(global_path: &Path, project_path: &Path) -> Self {
        if !global_path.exists() {
            crate::ui::print_warn(&format!(
                "No global blacklist found at {}",
                global_path.display()
            ));
        }
        let global_blacklist = Self::load_blacklist(global_path);
        let project_blacklist = Self::load_blacklist(project_path);
        // Allows single-character labels such as x.com and t.co
        let fqdn_regex =
            Regex::new(r"^([a-zA-Z0-9_]([-a-zA-Z0-9_]*[a-zA-Z0-9_])?\.)+[a-zA-Z]{2,63}$").unwrap();

        Self {
            global_blacklist,
            project_blacklist,
            fqdn_regex,
        }
    }

    fn load_blacklist(path: &Path) -> Vec<String> {
        let mut list = Vec::new();
        if path.exists() {
            if let Ok(file) = File::open(path) {
                for line in BufReader::new(file).lines().map_while(Result::ok) {
                    let line = line.trim().to_lowercase();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let cleaned = line.strip_prefix("*.").unwrap_or(&line);
                    if !cleaned.is_empty() {
                        list.push(cleaned.to_string());
                    }
                }
            }
        }
        list
    }

    pub fn sanitize_target_str(raw_target: &str) -> String {
        let clean = raw_target.trim().to_lowercase();
        let clean = clean
            .strip_prefix("https://")
            .or_else(|| clean.strip_prefix("http://"))
            .unwrap_or(&clean);
        let clean = clean.split('/').next().unwrap_or(clean);
        let clean = clean.split(':').next().unwrap_or(clean);
        clean.trim_end_matches('.').to_string()
    }

    pub fn sanitize_target(&self, raw_target: &str) -> String {
        Self::sanitize_target_str(raw_target)
    }

    pub fn is_valid_fqdn(&self, domain: &str) -> bool {
        domain == "localhost"
            || domain.parse::<Ipv4Addr>().is_ok()
            || self.fqdn_regex.is_match(domain)
    }

    pub fn is_in_target_scope(&self, raw_host: &str, root_target: &str) -> bool {
        let host = self.sanitize_target(raw_host);
        let root = self.sanitize_target(root_target);
        host == root || host.ends_with(&format!(".{}", root))
    }

    pub fn is_blacklisted_any(&self, raw_target: &str) -> bool {
        let d = self.sanitize_target(raw_target);
        self.is_blacklisted(&d, &self.global_blacklist)
            || self.is_blacklisted(&d, &self.project_blacklist)
    }

    /// Evaluates scope; in non-interactive (--sweep) mode, blacklisted targets fail closed.
    pub fn verify_scope(&self, raw_target: &str, interactive: bool) -> bool {
        let clean_domain = self.sanitize_target(raw_target);

        if !self.is_valid_fqdn(&clean_domain) {
            println!(
                "{} '{}' is not a valid domain or IPv4 target.",
                "[✖ FAIL]".red().bold(),
                raw_target.bold()
            );
            return false;
        }

        if self.is_blacklisted(&clean_domain, &self.global_blacklist) {
            println!(
                "{} Target '{}' matched GLOBAL out-of-scope blacklist.",
                "[! SCOPE]".yellow().bold(),
                clean_domain.red()
            );
            return interactive && self.prompt_user_override();
        }

        if self.is_blacklisted(&clean_domain, &self.project_blacklist) {
            println!(
                "{} Target '{}' is marked OUT OF SCOPE for this project.",
                "[! SCOPE]".yellow().bold(),
                clean_domain.red()
            );
            return interactive && self.prompt_user_override();
        }

        true
    }

    fn is_blacklisted(&self, domain: &str, blacklist: &[String]) -> bool {
        blacklist
            .iter()
            .any(|b| domain == b || domain.ends_with(&format!(".{}", b)))
    }

    fn prompt_user_override(&self) -> bool {
        print!("    Override scope protection and scan anyway? (y/N): ");
        let _ = io::stdout().flush();

        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_ok() {
            let choice = input.trim().to_lowercase();
            if choice == "y" || choice == "yes" {
                println!("{} Manual bypass logged. Proceeding.", "[+ OVERRIDE]".green());
                return true;
            }
        }
        println!("{} Scope protection upheld. Dropping target.", "[- DROPPED]".red());
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn wildcard_blacklist_blocks_subdomains_and_parent() {
        let dir = std::env::temp_dir().join(format!("spectre_scope_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let g = dir.join("global.txt");
        let p = dir.join("project.txt");
        fs::write(&g, "# comment\n*.dev.example.com\nblocked.test\n").unwrap();
        fs::write(&p, "").unwrap();

        let engine = ScopeEngine::new(&g, &p);
        assert!(engine.is_blacklisted_any("api.dev.example.com"));
        assert!(engine.is_blacklisted_any("dev.example.com"));
        assert!(engine.is_blacklisted_any("blocked.test"));
        assert!(!engine.is_blacklisted_any("prod.example.com"));
        // Non-interactive (--sweep) must fail closed on blacklisted targets
        assert!(!engine.verify_scope("blocked.test", false));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fqdn_and_target_boundary_checks() {
        let engine = ScopeEngine::new(Path::new("/nonexistent_g"), Path::new("/nonexistent_p"));
        assert!(engine.is_valid_fqdn("x.com"));
        assert!(engine.is_valid_fqdn("t.co"));
        assert!(engine.is_valid_fqdn("localhost"));
        assert!(engine.is_valid_fqdn("127.0.0.1"));
        assert!(engine.is_valid_fqdn("testphp.vulnweb.com"));
        assert!(!engine.is_valid_fqdn("-bad.com"));
        assert!(!engine.is_valid_fqdn("bad-.com"));
        assert!(!engine.is_valid_fqdn("notadomain"));

        assert!(engine.is_in_target_scope("https://api.example.com:8443/v1", "example.com"));
        assert!(!engine.is_in_target_scope("notexample.com", "example.com"));
    }
}
