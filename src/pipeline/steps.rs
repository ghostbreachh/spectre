use crate::config::Config;
use crate::scope::ScopeEngine;
use crate::session::SessionLedger;
use crate::pipeline::command;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use colored::Colorize;

pub struct PipelineContext<'a> {
    pub target: String,
    pub base_dir: PathBuf,
    pub recon_dir: PathBuf,
    pub config: &'a Config,
    pub scope_engine: &'a ScopeEngine,
    pub session: &'a mut SessionLedger,
    pub session_file: PathBuf,
}

impl<'a> PipelineContext<'a> {
    pub fn new(
        target: &str,
        config: &'a Config,
        scope_engine: &'a ScopeEngine,
        session: &'a mut SessionLedger,
        session_file: PathBuf,
    ) -> Self {
        // Expand the base directory path
        let out_dir_str = &config.general.output_dir;
        let expanded_base = if out_dir_str.starts_with("~/") {
            if let Some(home) = dirs::home_dir() {
                home.join(&out_dir_str[2..]).join(target)
            } else {
                PathBuf::from(out_dir_str).join(target)
            }
        } else {
            PathBuf::from(out_dir_str).join(target)
        };

        let recon_dir = expanded_base.join("recon");

        Self {
            target: target.to_string(),
            base_dir: expanded_base,
            recon_dir,
            config,
            scope_engine,
            session,
            session_file,
        }
    }

    /// Sets up necessary directories for outputs
    pub fn initialize_workspace(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.base_dir)?;
        fs::create_dir_all(&self.recon_dir)?;
        fs::create_dir_all(self.base_dir.join("notes"))?;
        fs::create_dir_all(self.base_dir.join("scans"))?;
        fs::create_dir_all(self.base_dir.join("vulns"))?;
        fs::create_dir_all(self.base_dir.join("reports"))?;
        fs::create_dir_all(self.base_dir.join("screenshots"))?;
        Ok(())
    }

    pub fn save_session(&self) {
        if let Err(e) = self.session.save_to_file(&self.session_file) {
            println!("{} Failed to save session checkpoint ledger: {}", "[-] Warning:".yellow(), e);
        }
    }
}

// ==============================================================================
// PIPELINE RUNNERS
// ==============================================================================

/// Step 1: Scope Intelligence & Infrastructure Footprinting
pub async fn run_scope_intel(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("scope_intel") {
        println!("{} Step 1 (Scope Intel) checkpoint exists. Skipping.", "[*] Info:".cyan());
        return Ok(());
    }

    crate::ui::print_phase_header(1, 9, "Scope Intelligence & Footprinting");

    // Discovery directories
    let notes_dir = ctx.base_dir.join("notes");
    let dorks_file = notes_dir.join("dorks.md");
    
    // Resolve tools
    let curl_bin = ctx.config.get_tool_path("curl").ok_or("curl dependency missing")?;
    
    let spinner = crate::ui::create_spinner("Querying crt.sh certificate logs passively...");
    let crt_url = format!("https://crt.sh/?q=%.{}&output=json", ctx.target);
    
    let curl_res = command::execute_safe(
        curl_bin.to_str().unwrap(),
        &["-s", "--connect-timeout", "10", "-m", "45", &crt_url],
        60,
    ).await;
    spinner.finish_and_clear();

    let discovered_hosts_path = ctx.recon_dir.join("crt_discovered_hosts.txt");
    let mut discovered_hosts = fs::File::create(&discovered_hosts_path)?;

    match curl_res {
        Ok(curl_out) if curl_out.exit_code == Some(0) && !curl_out.stdout.is_empty() => {
            if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&curl_out.stdout) {
                if let Some(arr) = json_val.as_array() {
                    let mut hosts = Vec::new();
                    for entry in arr {
                        if let Some(name) = entry.get("name_value").and_then(|v| v.as_str()) {
                            let cleaned = name.replace("*.", "");
                            hosts.push(cleaned);
                        }
                    }
                    hosts.sort();
                    hosts.dedup();
                    for host in &hosts {
                        writeln!(discovered_hosts, "{}", host)?;
                    }
                    crate::ui::print_info(&format!("Extracted {} passive subdomains from crt.sh", hosts.len().to_string().bold()));
                }
            }
        }
        _ => {
            crate::ui::print_warn("crt.sh query timed out or failed. Skipping passive certificate harvest.");
        }
    }

    // Write basic OSINT links matrix
    let mut dorks = File::create(dorks_file)?;
    writeln!(dorks, "# SPECTRE OSINT Matrix for {}\n", ctx.target)?;
    writeln!(dorks, "## 🏢 Reverse Footprinting Utilities")?;
    writeln!(dorks, "* [ViewDNS Reverse WHOIS](https://viewdns.info/reversewhois/?q={})", ctx.target)?;
    
    crate::ui::print_success("Scope Intelligence completed.");
    ctx.session.mark_step_done("scope_intel");
    ctx.save_session();

    Ok(())
}

/// Step 2: Concurrent Subdomain Enumeration
pub async fn run_sub_enum(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("sub_enum") {
        crate::ui::print_info("Step 2 (Sub Enum) checkpoint exists. Skipping.");
        return Ok(());
    }

    crate::ui::print_phase_header(2, 9, "Concurrent Subdomain Enumeration");

    let mut handles = Vec::new();
    let target = ctx.target.clone();

    // Spawn Subfinder thread
    if let Some(bin) = ctx.config.get_tool_path("subfinder") {
        let subfinder_out = ctx.recon_dir.join("subfinder_raw.txt");
        let spinner = crate::ui::create_spinner("Spawning Subfinder multi-threaded subdomain engine...");
        let handle = tokio::spawn(async move {
            let res = command::execute_safe(
                bin.to_str().unwrap(),
                &["-all", "-silent", "-d", &target, "-o", subfinder_out.to_str().unwrap()],
                300,
            ).await;
            spinner.finish_and_clear();
            res
        });
        handles.push(handle);
    } else {
        crate::ui::print_warn("subfinder binary missing. Skipping active subdomain gathering.");
    }

    // Wait for jobs
    for h in handles {
        let _ = h.await;
    }

    // Consolidation
    let all_subs_path = ctx.recon_dir.join("all_subs.txt");
    let mut all_subs = File::create(&all_subs_path)?;
    
    writeln!(all_subs, "{}", ctx.target)?;
    
    let subfinder_raw = ctx.recon_dir.join("subfinder_raw.txt");
    if subfinder_raw.exists() {
        if let Ok(content) = fs::read_to_string(&subfinder_raw) {
            let count = content.lines().count();
            crate::ui::print_info(&format!("Aggregated {} unique subdomains", count.to_string().bold()));
            all_subs.write_all(content.as_bytes())?;
        }
        let _ = fs::remove_file(subfinder_raw);
    }

    crate::ui::print_success("Subdomain gathering sync completed successfully.");
    ctx.session.mark_step_done("sub_enum");
    ctx.save_session();

    Ok(())
}

/// Step 3: Probing & Wildcard Noise Filtration
pub async fn run_noise_filter(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("noise_filter") {
        crate::ui::print_info("Step 3 (Noise Filter) checkpoint exists. Skipping.");
        return Ok(());
    }

    crate::ui::print_phase_header(3, 9, "Service Probing & Wildcard Noise Filtration");

    let all_subs_path = ctx.recon_dir.join("all_subs.txt");
    if !all_subs_path.exists() {
        crate::ui::print_warn("Input files missing. Skipping filter step.");
        return Ok(());
    }

    let httpx_bin = match ctx.config.get_tool_path("httpx") {
        Some(b) => b,
        None => {
            crate::ui::print_warn("httpx dependency missing. Falling back to base domain.");
            let mut to_fuzz = File::create(ctx.recon_dir.join("to_fuzz.txt"))?;
            writeln!(to_fuzz, "http://{}", ctx.target)?;
            ctx.session.mark_step_done("noise_filter");
            ctx.save_session();
            return Ok(());
        }
    };

    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");

    let spinner = crate::ui::create_spinner("Running httpx surface analysis & status-code filtration...");
    let httpx_res = command::execute_safe(
        httpx_bin.to_str().unwrap(),
        &["-l", all_subs_path.to_str().unwrap(), "-silent", "-status-code", "-content-length"],
        300,
    ).await;
    spinner.finish_and_clear();

    let mut to_fuzz = File::create(to_fuzz_path)?;
    match httpx_res {
        Ok(httpx_out) if httpx_out.exit_code == Some(0) => {
            let mut live_count = 0;
            for line in httpx_out.stdout.lines() {
                if let Some(url) = line.split_whitespace().next() {
                    if ctx.scope_engine.verify_scope_interactive(url) {
                        writeln!(to_fuzz, "{}", url)?;
                        live_count += 1;
                    }
                }
            }
            crate::ui::print_info(&format!("Verified {} responsive endpoints ready for fuzzing", live_count.to_string().bold()));
        }
        _ => {
            crate::ui::print_warn("httpx probing timed out or returned error. Falling back to base target.");
            writeln!(to_fuzz, "http://{}", ctx.target)?;
        }
    }

    crate::ui::print_success("Wildcard filtration completed.");
    ctx.session.mark_step_done("noise_filter");
    ctx.save_session();

    Ok(())
}

// ==============================================================================
// Phase 4: Application Technology Stack Profiling
// ==============================================================================
pub async fn run_tech_profile(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("tech_profile") {
        crate::ui::print_info("Step 4 (Tech Profile) checkpoint exists. Skipping.");
        return Ok(());
    }

    crate::ui::print_phase_header(4, 9, "Application Technology Stack Profiling");

    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");
    if !to_fuzz_path.exists() || fs::metadata(&to_fuzz_path)?.len() == 0 {
        crate::ui::print_warn("No targets located in to_fuzz.txt. Skipping tech profile.");
        ctx.session.mark_step_done("tech_profile");
        ctx.save_session();
        return Ok(());
    }

    let output_profile = ctx.base_dir.join("notes").join("tech_fingerprints.txt");
    let mut out_file = File::create(&output_profile)?;
    writeln!(out_file, "=== SPECTRE Tech Stack Fingerprint Log ===")?;
    writeln!(out_file, "Generated on: {}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"))?;
    writeln!(out_file, "------------------------------------------------")?;

    // Engine 1: httpx tech-detect
    if let Some(httpx_bin) = ctx.config.get_tool_path("httpx") {
        let raw_httpx_tech = ctx.recon_dir.join("httpx_tech_raw.txt");
        let spinner = crate::ui::create_spinner("Deploying Engine 1: httpx passive signature analysis...");
        let res = command::execute_safe(
            httpx_bin.to_str().unwrap(),
            &["-l", to_fuzz_path.to_str().unwrap(), "-silent", "-tech-detect", "-o", raw_httpx_tech.to_str().unwrap()],
            300,
        ).await;
        spinner.finish_and_clear();

        if let Ok(out) = res {
            if out.exit_code == Some(0) && raw_httpx_tech.exists() {
                writeln!(out_file, "\n[+] Engine 1 (httpx) Signatures:")?;
                if let Ok(content) = fs::read_to_string(&raw_httpx_tech) {
                    for line in content.lines() {
                        crate::ui::print_info(&format!("Tech Tracked: {}", line.bold()));
                        writeln!(out_file, "{}", line)?;
                    }
                }
                let _ = fs::remove_file(raw_httpx_tech);
            }
        }
    } else {
        crate::ui::print_warn("httpx binary not found. Skipping Engine 1.");
    }

    // Engine 2: WhatWeb
    if let Some(whatweb_bin) = ctx.config.get_tool_path("whatweb") {
        let spinner = crate::ui::create_spinner("Deploying Engine 2: WhatWeb deep metadata triage...");
        writeln!(out_file, "\n[+] Engine 2 (WhatWeb) Signatures:")?;
        if let Ok(targets) = fs::read_to_string(&to_fuzz_path) {
            for url in targets.lines() {
                let u = url.trim();
                if u.is_empty() { continue; }
                if let Ok(ww_out) = command::execute_safe(whatweb_bin.to_str().unwrap(), &["--color=never", "-no-errors", u], 60).await {
                    if !ww_out.stdout.is_empty() {
                        writeln!(out_file, "\nTarget: {}\n{}", u, ww_out.stdout.trim())?;
                    }
                }
            }
        }
        spinner.finish_and_clear();
    }

    crate::ui::print_success("Technology profiling completed.");
    ctx.session.mark_step_done("tech_profile");
    ctx.save_session();
    Ok(())
}

// ==============================================================================
// Phase 5: Fast Port Discovery & Exploit Vulnerability Mapping
// ==============================================================================
pub async fn run_port_scan(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("port_scan") {
        crate::ui::print_info("Step 5 (Port Scan) checkpoint exists. Skipping.");
        return Ok(());
    }

    crate::ui::print_phase_header(5, 9, "Port Discovery & Vulnerability Exploit Correlation");

    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");
    if !to_fuzz_path.exists() {
        crate::ui::print_warn("Target list missing. Skipping scan phase.");
        return Ok(());
    }

    let naabu_bin = ctx.config.get_tool_path("naabu");
    let nmap_bin = ctx.config.get_tool_path("nmap");
    let searchsploit_bin = ctx.config.get_tool_path("searchsploit");

    if naabu_bin.is_none() || nmap_bin.is_none() {
        crate::ui::print_warn("Critical port scanning tools (naabu/nmap) missing. Skipping port discovery phase.");
        ctx.session.mark_step_done("port_scan");
        ctx.save_session();
        return Ok(());
    }

    let targets = fs::read_to_string(&to_fuzz_path)?;
    for target_url in targets.lines() {
        let u = target_url.trim();
        if u.is_empty() { continue; }

        let host_clean = ctx.scope_engine.sanitize_target(u);
        crate::ui::print_info(&format!("Processing network mapping for host: {}", host_clean.bold()));

        // Step 1: Naabu
        let spinner = crate::ui::create_spinner(&format!("Sweeping open ports via Naabu on {}...", host_clean));
        let naabu_res = command::execute_safe(
            naabu_bin.as_ref().unwrap().to_str().unwrap(),
            &["-host", &host_clean, "-silent"],
            180,
        ).await;
        spinner.finish_and_clear();

        let open_ports = match naabu_res {
            Ok(out) if !out.stdout.trim().is_empty() => {
                let ports: Vec<&str> = out.stdout.lines().filter_map(|l| l.split(':').last()).collect();
                ports.join(",")
            }
            _ => {
                crate::ui::print_warn(&format!("Naabu reported no open external ports on {}. Skipping intensive scan.", host_clean));
                continue;
            }
        };

        // Step 2: Nmap
        let nmap_xml = ctx.base_dir.join("scans").join(format!("{}_nmap.xml", host_clean));
        let nmap_txt = ctx.base_dir.join("scans").join(format!("{}_nmap.txt", host_clean));

        let spinner = crate::ui::create_spinner(&format!("Fingerprinting service versions on ports [{}] via Nmap...", open_ports));
        let _ = command::execute_safe(
            nmap_bin.as_ref().unwrap().to_str().unwrap(),
            &["-sV", "-p", &open_ports, "-oX", nmap_xml.to_str().unwrap(), "-oN", nmap_txt.to_str().unwrap(), "--", &host_clean],
            300,
        ).await;
        spinner.finish_and_clear();

        // Render sleek terminal table!
        crate::ui::render_port_table(&host_clean, &open_ports, &nmap_txt);

        // Step 3: Searchsploit
        if let Some(ss_bin) = &searchsploit_bin {
            if nmap_xml.exists() {
                let vuln_out = ctx.base_dir.join("vulns").join(format!("{}_exploits.txt", host_clean));
                if let Ok(ss_res) = command::execute_safe(ss_bin.to_str().unwrap(), &["--nmap", nmap_xml.to_str().unwrap(), "--www"], 60).await {
                    let clean_lines: Vec<&str> = ss_res.stdout.lines().filter(|l| !l.contains("Exploit Title") && !l.contains("---")).collect();
                    if !clean_lines.is_empty() {
                        let mut vf = File::create(&vuln_out)?;
                        for l in &clean_lines {
                            writeln!(vf, "{}", l)?;
                        }
                        crate::ui::print_critical(&format!("Searchsploit matched {} potential exploit vectors!", clean_lines.len()));
                    }
                }
            }
        }
    }

    crate::ui::print_success("Network scanning completed.");
    ctx.session.mark_step_done("port_scan");
    ctx.save_session();
    Ok(())
}

// ==============================================================================
// Phase 6: High-Velocity Directory & Path Fuzzing
// ==============================================================================
pub async fn run_dir_fuzz(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("dir_fuzz") {
        crate::ui::print_info("Step 6 (Dir Fuzz) checkpoint exists. Skipping.");
        return Ok(());
    }

    crate::ui::print_phase_header(6, 9, "High-Velocity Path Enumeration & Directory Fuzzing");

    let ferox_bin = match ctx.config.get_tool_path("feroxbuster") {
        Some(b) => b,
        None => {
            crate::ui::print_warn("feroxbuster binary missing. Skipping directory fuzzing.");
            ctx.session.mark_step_done("dir_fuzz");
            ctx.save_session();
            return Ok(());
        }
    };

    // Locate wordlist
    let possible_lists = [
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/dirb/wordlists/common.txt",
        "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-directories.txt",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
    ];

    let wordlist = possible_lists
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .unwrap_or_else(|| {
            let fb = ctx.base_dir.join("notes").join("fallback_wordlist.txt");
            let _ = fs::write(&fb, "admin\napi\nv1\nv2\nconfig\ndev\nstaging\nwp-admin\nlogin\nrobots.txt\n.git\n.env\n");
            fb
        });

    crate::ui::print_info(&format!("Wordlist locked: {}", wordlist.display()));

    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");
    if let Ok(targets) = fs::read_to_string(&to_fuzz_path) {
        let threads_str = ctx.config.scanners.feroxbuster_threads.to_string();
        for target_url in targets.lines() {
            let u = target_url.trim();
            if u.is_empty() { continue; }
            let host_clean = ctx.scope_engine.sanitize_target(u);
            let fuzz_out = ctx.recon_dir.join(format!("fuzz_results_{}.txt", host_clean));

            let spinner = crate::ui::create_spinner(&format!("Launching Feroxbuster path enumeration against {}...", u));
            let _ = command::execute_safe(
                ferox_bin.to_str().unwrap(),
                &["--url", u, "--wordlist", wordlist.to_str().unwrap(), "--threads", &threads_str, "--status-codes", "200,204,301,302,307,308,403", "--silent", "--output", fuzz_out.to_str().unwrap()],
                300,
            ).await;
            spinner.finish_and_clear();

            if fuzz_out.exists() {
                if let Ok(fuzz_content) = fs::read_to_string(&fuzz_out) {
                    let paths: Vec<&str> = fuzz_content.lines().filter(|l| l.starts_with("http")).collect();
                    if !paths.is_empty() {
                        crate::ui::print_warn(&format!("Found {} active paths on {}", paths.len().to_string().bold(), host_clean));
                    }
                }
            }
        }
    }

    crate::ui::print_success("Content routing sweep completed.");
    ctx.session.mark_step_done("dir_fuzz");
    ctx.save_session();
    Ok(())
}

// ==============================================================================
// Phase 7: Universal Template Vulnerability Scanning (Nuclei)
// ==============================================================================
pub async fn run_nuclei_scan(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("nuclei_scan") {
        crate::ui::print_info("Step 7 (Nuclei Scan) checkpoint exists. Skipping.");
        return Ok(());
    }

    crate::ui::print_phase_header(7, 9, "Universal Template Vulnerability Scanning");

    let nuclei_bin = match ctx.config.get_tool_path("nuclei") {
        Some(b) => b,
        None => {
            crate::ui::print_warn("nuclei binary missing. Skipping vulnerability scan.");
            ctx.session.mark_step_done("nuclei_scan");
            ctx.save_session();
            return Ok(());
        }
    };

    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");
    let nuclei_out = ctx.base_dir.join("vulns").join("nuclei_findings.txt");

    let spinner = crate::ui::create_spinner("Deploying target array to Nuclei high-severity template scanner...");
    let _ = command::execute_safe(
        nuclei_bin.to_str().unwrap(),
        &["-l", to_fuzz_path.to_str().unwrap(), "-as", "-severity", &ctx.config.scanners.nuclei_severity, "-silent", "-o", nuclei_out.to_str().unwrap()],
        300,
    ).await;
    spinner.finish_and_clear();

    if nuclei_out.exists() && fs::metadata(&nuclei_out)?.len() > 0 {
        if let Ok(findings) = fs::read_to_string(&nuclei_out) {
            let count = findings.lines().count();
            crate::ui::print_critical(&format!("Nuclei exposed {} verified vulnerabilities!", count));
            for f in findings.lines() {
                println!("  └─ {}", f.red());
            }
        }
    } else {
        crate::ui::print_success("Zero explicit high-severity template flaws detected.");
        let _ = fs::remove_file(nuclei_out);
    }

    crate::ui::print_success("Vulnerability scan completed.");
    ctx.session.mark_step_done("nuclei_scan");
    ctx.save_session();
    Ok(())
}

// ==============================================================================
// Phase 8: Consolidated Visual Capture Matrix (GoWitness)
// ==============================================================================
pub async fn run_visual_matrix(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("visual_matrix") {
        crate::ui::print_info("Step 8 (Visual Matrix) checkpoint exists. Skipping.");
        return Ok(());
    }

    crate::ui::print_phase_header(8, 9, "Visual Interface Capture Matrix");

    let gowitness_bin = match ctx.config.get_tool_path("gowitness") {
        Some(b) => b,
        None => {
            crate::ui::print_warn("gowitness binary missing. Skipping screenshot capture.");
            ctx.session.mark_step_done("visual_matrix");
            ctx.save_session();
            return Ok(());
        }
    };

    let screenshot_queue = ctx.recon_dir.join("screenshot_queue.txt");
    let mut queue_file = File::create(&screenshot_queue)?;

    // Add base targets
    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");
    if let Ok(targets) = fs::read_to_string(&to_fuzz_path) {
        queue_file.write_all(targets.as_bytes())?;
    }

    // Add discovered fuzz paths
    if let Ok(entries) = fs::read_dir(&ctx.recon_dir) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("fuzz_results_") {
                if let Ok(fuzz_content) = fs::read_to_string(entry.path()) {
                    for line in fuzz_content.lines() {
                        if line.starts_with("http") {
                            writeln!(queue_file, "{}", line)?;
                        }
                    }
                }
            }
        }
    }

    let screenshot_dir = ctx.base_dir.join("screenshots");
    let spinner = crate::ui::create_spinner("Launching GoWitness multi-threaded screenshot engine...");
    let _ = command::execute_safe(
        gowitness_bin.to_str().unwrap(),
        &["scan", "file", "-f", screenshot_queue.to_str().unwrap(), "--screenshot-path", screenshot_dir.to_str().unwrap(), "--threads", "6"],
        180,
    ).await;
    spinner.finish_and_clear();

    let _ = fs::remove_file(screenshot_queue);
    crate::ui::print_success("Visual triage matrix completed.");
    ctx.session.mark_step_done("visual_matrix");
    ctx.save_session();
    Ok(())
}

// ==============================================================================
// Phase 9: Comprehensive Note-Taking Export Matrix
// ==============================================================================
pub async fn run_summary_export(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.session.is_step_done("summary_export") {
        crate::ui::print_info("Step 9 (Summary Export) checkpoint exists. Skipping.");
        return Ok(());
    }

    crate::ui::print_phase_header(9, 9, "Note-Taking Markdown Matrix Exporter");

    let summary_file = ctx.base_dir.join("reports").join("summary.md");
    let mut file = File::create(&summary_file)?;

    writeln!(file, "```text")?;
    writeln!(file, "   _____ _____  ______ _____ _______ _____  ______ ")?;
    writeln!(file, "  / ____|  __ \\|  ____/ ____|__   __|  __ \\|  ____|")?;
    writeln!(file, " | (___ | |__) | |__ | |       | |  | |__) | |__   ")?;
    writeln!(file, "  \\___ \\|  ___/|  __|| |       | |  |  _  /|  __|  ")?;
    writeln!(file, "  ____) | |    | |___| |____   | |  | | \\ \\| |____ ")?;
    writeln!(file, " |_____/|_|    |______\\_____|  |_|  |_|  \\_\\______|")?;
    writeln!(file, "             TACTICAL RECONNAISSANCE ENGINE v0.1.0")?;
    writeln!(file, "               [ Created by Team ghostbreachh ]")?;
    writeln!(file, "```\n")?;

    writeln!(file, "# ⚡ SPECTRE Intelligence Summary (by Team ghostbreachh)\n")?;
    writeln!(file, "Generated on: **{}**", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"))?;
    writeln!(file, "Target Domain: **{}**\n", ctx.target)?;

    let subs_count = fs::read_to_string(ctx.recon_dir.join("all_subs.txt")).map(|s| s.lines().count()).unwrap_or(0);
    let live_count = fs::read_to_string(ctx.recon_dir.join("to_fuzz.txt")).map(|s| s.lines().count()).unwrap_or(0);

    writeln!(file, "## 📊 Executive Metrics")?;
    writeln!(file, "- **Total Subdomains Enumerated:** `{}`", subs_count)?;
    writeln!(file, "- **Verified Live Targets:** `{}`\n", live_count)?;

    writeln!(file, "## 🗺️ Network Topology Map\n```mermaid")?;
    writeln!(file, "graph TD")?;
    writeln!(file, "    main[Target: {}]", ctx.target)?;
    if let Ok(targets) = fs::read_to_string(ctx.recon_dir.join("to_fuzz.txt")) {
        for url in targets.lines() {
            let u = url.trim();
            if u.is_empty() { continue; }
            let safe_node = ctx.scope_engine.sanitize_target(u).replace('.', "_").replace('-', "_");
            writeln!(file, "    main --> host_{}[{}]", safe_node, u)?;
        }
    }
    writeln!(file, "```\n---")?;

    // Vulnerability ledger
    writeln!(file, "## ⚡ Active Target Vulnerabilities")?;
    let nuclei_report = ctx.base_dir.join("vulns").join("nuclei_findings.txt");
    if nuclei_report.exists() && fs::metadata(&nuclei_report)?.len() > 0 {
        writeln!(file, "🔴 **CRITICAL FLAWS EXPOSED:**\n```text")?;
        if let Ok(findings) = fs::read_to_string(&nuclei_report) {
            writeln!(file, "{}", findings.trim())?;
        }
        writeln!(file, "```")?;
    } else {
        writeln!(file, "🟢 **Universal scanning engine reported 0 verified high-severity vulnerabilities.**")?;
    }

    crate::ui::print_success(&format!("Summary report compiled at: {}", summary_file.display()));
    ctx.session.mark_step_done("summary_export");
    ctx.save_session();
    Ok(())
}
