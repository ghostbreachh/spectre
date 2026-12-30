use crate::config::Config;
use crate::pipeline::command;
use crate::scope::ScopeEngine;
use crate::session::SessionLedger;
use colored::Colorize;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

fn succeeded(r: &Result<command::CommandOutput, std::io::Error>) -> bool {
    matches!(r, Ok(o) if o.exit_code == Some(0))
}

fn non_empty_lines(path: &PathBuf) -> Vec<String> {
    fs::read_to_string(path)
        .map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
        .unwrap_or_default()
}

pub struct PipelineContext<'a> {
    pub target: String,
    pub base_dir: PathBuf,
    pub recon_dir: PathBuf,
    pub config: &'a Config,
    pub scope_engine: &'a ScopeEngine,
    pub session: &'a mut SessionLedger,
    pub session_file: PathBuf,
    pub skipped_steps: usize,
    pub interactive: bool,
    pub fresh: bool,
}

impl<'a> PipelineContext<'a> {
    pub fn new(
        target: &str,
        config: &'a Config,
        scope_engine: &'a ScopeEngine,
        session: &'a mut SessionLedger,
        session_file: PathBuf,
        interactive: bool,
    ) -> Self {
        let out_dir_str = &config.general.output_dir;
        let expanded_base = if let Some(rest) = out_dir_str.strip_prefix("~/") {
            dirs::home_dir()
                .map(|h| h.join(rest).join(target))
                .unwrap_or_else(|| PathBuf::from(out_dir_str).join(target))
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
            skipped_steps: 0,
            interactive,
            fresh: false,
        }
    }

    pub fn initialize_workspace(&self) -> std::io::Result<()> {
        for sub in ["", "recon", "notes", "scans", "vulns", "reports", "screenshots"] {
            fs::create_dir_all(if sub.is_empty() {
                self.base_dir.clone()
            } else {
                self.base_dir.join(sub)
            })?;
        }
        Ok(())
    }

    pub fn save_session(&mut self) {
        self.session.updated_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        if let Err(e) = self.session.save_to_file(&self.session_file) {
            crate::ui::print_warn(&format!("Failed to save .session.json: {}", e));
        }
    }

    /// If an earlier phase produced fresh results in this run, downstream cached phases invalidate.
    pub fn is_cached(&mut self, step: &str) -> bool {
        if self.fresh && self.session.completed_steps.remove(step).is_some() {
            self.save_session();
        }
        self.session.is_step_done(step)
    }

    pub fn complete(&mut self, step: &str) {
        self.fresh = true;
        self.session.mark_step_done(step);
        self.save_session();
    }
}

/// Phase 1: Passive Scope Intelligence (crt.sh)
pub async fn run_scope_intel(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.is_cached("scope_intel") {
        crate::ui::print_cached(1, 9, "Scope Intelligence & Footprinting");
        return Ok(());
    }
    crate::ui::print_phase_header(1, 9, "Scope Intelligence & Footprinting");

    let curl_bin = match ctx.config.get_tool_path("curl") {
        Some(b) => b,
        None => {
            crate::ui::print_skip("curl binary missing — skipping crt.sh harvest.");
            ctx.skipped_steps += 1;
            return Ok(());
        }
    };

    let spinner = crate::ui::create_spinner("Querying crt.sh certificate logs...");
    let crt_url = format!("https://crt.sh/?q=%.{}&output=json", ctx.target);
    let curl_res = command::execute_safe(
        curl_bin.to_str().unwrap(),
        &["-sf", "--connect-timeout", "8", "-m", "20", &crt_url],
        25,
    )
    .await;
    spinner.finish_and_clear();

    let mut hosts = BTreeSet::new();
    let mut ok = false;

    if succeeded(&curl_res) {
        let stdout = &curl_res.as_ref().unwrap().stdout;
        if !stdout.trim().is_empty() {
            if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(stdout) {
                if let Some(arr) = json_val.as_array() {
                    for entry in arr {
                        if let Some(nv) = entry.get("name_value").and_then(|v| v.as_str()) {
                            for sub in nv.lines() {
                                let clean = ctx.scope_engine.sanitize_target(&sub.replace("*.", ""));
                                if ctx.scope_engine.is_valid_fqdn(&clean)
                                    && ctx.scope_engine.is_in_target_scope(&clean, &ctx.target)
                                    && !ctx.scope_engine.is_blacklisted_any(&clean)
                                {
                                    hosts.insert(clean);
                                }
                            }
                        }
                    }
                    ok = true;
                }
            }
        }
    } else if matches!(curl_res, Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut) {
        crate::ui::print_error("crt.sh timed out after 25s (not cached — will retry next run).");
    } else {
        crate::ui::print_warn("crt.sh returned empty/invalid response (not cached).");
    }

    if !ok && succeeded(&curl_res) {
        crate::ui::print_warn("crt.sh returned empty or non-JSON response (not cached).");
    }

    let mut discovered = File::create(ctx.recon_dir.join("crt_discovered_hosts.txt"))?;
    for h in &hosts {
        writeln!(discovered, "{}", h)?;
    }

    let mut dorks = File::create(ctx.base_dir.join("notes").join("dorks.md"))?;
    writeln!(dorks, "# SPECTRE OSINT Matrix for {}\n", ctx.target)?;
    writeln!(dorks, "* [ViewDNS Reverse WHOIS](https://viewdns.info/reversewhois/?q={})", ctx.target)?;

    if ok {
        crate::ui::print_info(&format!("Extracted {} in-scope subdomains from crt.sh", hosts.len().to_string().bold()));
        crate::ui::print_success("Scope Intelligence completed.");
        ctx.complete("scope_intel");
    } else {
        ctx.skipped_steps += 1;
    }
    Ok(())
}

/// Phase 2: Subdomain Enumeration (merges root + crt.sh + subfinder)
pub async fn run_sub_enum(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.is_cached("sub_enum") {
        crate::ui::print_cached(2, 9, "Concurrent Subdomain Enumeration");
        return Ok(());
    }
    crate::ui::print_phase_header(2, 9, "Concurrent Subdomain Enumeration");

    let mut merged = BTreeSet::new();
    merged.insert(ctx.target.clone());

    for line in non_empty_lines(&ctx.recon_dir.join("crt_discovered_hosts.txt")) {
        if ctx.scope_engine.is_in_target_scope(&line, &ctx.target)
            && !ctx.scope_engine.is_blacklisted_any(&line)
        {
            merged.insert(line);
        }
    }

    let mut subfinder_ok = false;
    if let Some(bin) = ctx.config.get_tool_path("subfinder") {
        let out_file = ctx.recon_dir.join("subfinder_raw.txt");
        let spinner = crate::ui::create_spinner("Running subfinder passive sources...");
        let res = command::execute_safe(
            bin.to_str().unwrap(),
            &["-all", "-silent", "-d", &ctx.target, "-o", out_file.to_str().unwrap()],
            180,
        )
        .await;
        spinner.finish_and_clear();

        if succeeded(&res) {
            for line in non_empty_lines(&out_file) {
                let clean = ctx.scope_engine.sanitize_target(&line);
                if ctx.scope_engine.is_valid_fqdn(&clean)
                    && ctx.scope_engine.is_in_target_scope(&clean, &ctx.target)
                    && !ctx.scope_engine.is_blacklisted_any(&clean)
                {
                    merged.insert(clean);
                }
            }
            let _ = fs::remove_file(out_file);
            subfinder_ok = true;
        } else if matches!(res, Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut) {
            crate::ui::print_error("subfinder timed out after 180s (not cached).");
        } else {
            crate::ui::print_error("subfinder exited with error (not cached).");
        }
    } else {
        crate::ui::print_skip("subfinder missing — kept root + crt.sh hosts.");
    }

    let mut all_subs = File::create(ctx.recon_dir.join("all_subs.txt"))?;
    for h in &merged {
        writeln!(all_subs, "{}", h)?;
    }
    crate::ui::print_info(&format!("Unified {} unique in-scope subdomains", merged.len().to_string().bold()));

    if subfinder_ok {
        crate::ui::print_success("Subdomain enumeration completed.");
        ctx.complete("sub_enum");
    } else {
        ctx.skipped_steps += 1;
    }
    Ok(())
}

/// Phase 3: Service Probing & Live Host Filtration (httpx)
pub async fn run_noise_filter(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.is_cached("noise_filter") {
        crate::ui::print_cached(3, 9, "Service Probing & Wildcard Filtration");
        return Ok(());
    }
    crate::ui::print_phase_header(3, 9, "Service Probing & Wildcard Filtration");

    let all_subs_path = ctx.recon_dir.join("all_subs.txt");
    if non_empty_lines(&all_subs_path).is_empty() {
        crate::ui::print_skip("all_subs.txt missing or empty — skipping probing.");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");
    let httpx_bin = match ctx.config.get_tool_path("httpx") {
        Some(b) => b,
        None => {
            crate::ui::print_skip("httpx missing — seeding base target into to_fuzz.txt.");
            let mut tf = File::create(&to_fuzz_path)?;
            writeln!(tf, "http://{}", ctx.target)?;
            ctx.skipped_steps += 1;
            return Ok(());
        }
    };

    let spinner = crate::ui::create_spinner("Probing live HTTP/HTTPS hosts via httpx...");
    let res = command::execute_safe(
        httpx_bin.to_str().unwrap(),
        &["-l", all_subs_path.to_str().unwrap(), "-silent", "-status-code", "-content-length"],
        240,
    )
    .await;
    spinner.finish_and_clear();

    let mut to_fuzz = File::create(&to_fuzz_path)?;
    if succeeded(&res) {
        let mut live_count = 0;
        for line in res.as_ref().unwrap().stdout.lines() {
            if let Some(url) = line.split_whitespace().next() {
                if ctx.scope_engine.is_in_target_scope(url, &ctx.target)
                    && ctx.scope_engine.verify_scope(url, ctx.interactive)
                {
                    writeln!(to_fuzz, "{}", url)?;
                    live_count += 1;
                }
            }
        }
        crate::ui::print_info(&format!("Verified {} live endpoints", live_count.to_string().bold()));
        crate::ui::print_success("Live surface probing completed.");
        ctx.complete("noise_filter");
    } else if matches!(res, Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut) {
        crate::ui::print_error("httpx timed out after 240s — seeded base target (not cached).");
        writeln!(to_fuzz, "http://{}", ctx.target)?;
        ctx.skipped_steps += 1;
    } else {
        crate::ui::print_error("httpx failed — seeded base target (not cached).");
        writeln!(to_fuzz, "http://{}", ctx.target)?;
        ctx.skipped_steps += 1;
    }
    Ok(())
}

/// Phase 4: Technology Stack Profiling (httpx -tech-detect + WhatWeb)
pub async fn run_tech_profile(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.is_cached("tech_profile") {
        crate::ui::print_cached(4, 9, "Application Technology Stack Profiling");
        return Ok(());
    }
    crate::ui::print_phase_header(4, 9, "Application Technology Stack Profiling");

    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");
    let targets = non_empty_lines(&to_fuzz_path);
    if targets.is_empty() {
        crate::ui::print_skip("No live targets in to_fuzz.txt — skipping tech profile.");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    let mut out_file = File::create(ctx.base_dir.join("notes").join("tech_fingerprints.txt"))?;
    writeln!(out_file, "=== SPECTRE Tech Stack Fingerprint Log ===")?;
    writeln!(out_file, "Generated: {}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"))?;
    let mut ran_ok = false;
    let mut failed = false;

    if let Some(httpx_bin) = ctx.config.get_tool_path("httpx") {
        let raw_tech = ctx.recon_dir.join("httpx_tech_raw.txt");
        let spinner = crate::ui::create_spinner("Fingerprinting stack via httpx -tech-detect...");
        let res = command::execute_safe(
            httpx_bin.to_str().unwrap(),
            &["-l", to_fuzz_path.to_str().unwrap(), "-silent", "-tech-detect", "-o", raw_tech.to_str().unwrap()],
            240,
        )
        .await;
        spinner.finish_and_clear();
        if succeeded(&res) && raw_tech.exists() {
            ran_ok = true;
            writeln!(out_file, "\n[+] Engine 1 (httpx):")?;
            if let Ok(content) = fs::read_to_string(&raw_tech) {
                for line in content.lines() {
                    crate::ui::print_info(&format!("Tech: {}", line.bold()));
                    writeln!(out_file, "{}", line)?;
                }
            }
            let _ = fs::remove_file(raw_tech);
        } else {
            crate::ui::print_error("httpx -tech-detect failed.");
            failed = true;
        }
    } else {
        crate::ui::print_skip("httpx missing — skipping Engine 1.");
    }

    if let Some(ww_bin) = ctx.config.get_tool_path("whatweb") {
        let spinner = crate::ui::create_spinner("Running WhatWeb metadata triage...");
        writeln!(out_file, "\n[+] Engine 2 (WhatWeb):")?;
        for u in &targets {
            let ww_res = command::execute_safe(ww_bin.to_str().unwrap(), &["--color=never", "-no-errors", u], 60).await;
            if succeeded(&ww_res) {
                ran_ok = true;
                let stdout = ww_res.unwrap().stdout;
                if !stdout.trim().is_empty() {
                    let preview: String = stdout.trim().lines().next().unwrap_or("").chars().take(60).collect();
                    crate::ui::print_info(&format!("WhatWeb: {}", preview));
                    writeln!(out_file, "\nTarget: {}\n{}", u, stdout.trim())?;
                }
            } else {
                crate::ui::print_error(&format!("WhatWeb failed on {}.", u));
                failed = true;
            }
        }
        spinner.finish_and_clear();
    } else {
        crate::ui::print_skip("whatweb missing — skipping Engine 2.");
    }

    if ran_ok && !failed {
        crate::ui::print_success("Technology profiling completed.");
        ctx.complete("tech_profile");
    } else {
        ctx.skipped_steps += 1;
    }
    Ok(())
}

/// Phase 5: Port Discovery & Exploit Mapping (naabu + nmap + optional searchsploit)
pub async fn run_port_scan(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.is_cached("port_scan") {
        crate::ui::print_cached(5, 9, "Port Discovery & Exploit Correlation");
        return Ok(());
    }
    crate::ui::print_phase_header(5, 9, "Port Discovery & Exploit Correlation");

    let targets = non_empty_lines(&ctx.recon_dir.join("to_fuzz.txt"));
    if targets.is_empty() {
        crate::ui::print_skip("to_fuzz.txt missing or empty — skipping port scan.");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    let naabu_bin = ctx.config.get_tool_path("naabu");
    let nmap_bin = ctx.config.get_tool_path("nmap");
    let ss_bin = ctx.config.get_tool_path("searchsploit");

    if naabu_bin.is_none() || nmap_bin.is_none() {
        crate::ui::print_skip("naabu/nmap missing — skipping port discovery.");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    let mut failed = false;
    for target_url in &targets {
        let host = ctx.scope_engine.sanitize_target(target_url);
        crate::ui::print_info(&format!("Scanning ports on {}", host.bold()));

        let sp1 = crate::ui::create_spinner(&format!("Sweeping ports via naabu on {}...", host));
        let naabu_res = command::execute_safe(naabu_bin.as_ref().unwrap().to_str().unwrap(), &["-host", &host, "-silent"], 180).await;
        sp1.finish_and_clear();

        if !succeeded(&naabu_res) {
            crate::ui::print_error(&format!("naabu failed or timed out on {} (not cached).", host));
            failed = true;
            continue;
        }

        let naabu_stdout = naabu_res.unwrap().stdout;
        let mut port_set: BTreeSet<u16> = BTreeSet::new();
        for l in naabu_stdout.lines() {
            if let Some(p) = l.trim().split(':').last().and_then(|s| s.parse::<u16>().ok()) {
                port_set.insert(p);
            }
        }
        if port_set.is_empty() {
            crate::ui::print_info(&format!("naabu exited cleanly with 0 open ports on {}.", host));
            continue;
        }
        let open_ports = port_set.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");

        let nmap_xml = ctx.base_dir.join("scans").join(format!("{}_nmap.xml", host));
        let nmap_txt = ctx.base_dir.join("scans").join(format!("{}_nmap.txt", host));
        let sp2 = crate::ui::create_spinner(&format!("Versioning [{}] via nmap -sV...", open_ports));
        let nmap_res = command::execute_safe(
            nmap_bin.as_ref().unwrap().to_str().unwrap(),
            &["-sV", "-p", &open_ports, "-oX", nmap_xml.to_str().unwrap(), "-oN", nmap_txt.to_str().unwrap(), "--", &host],
            300,
        )
        .await;
        sp2.finish_and_clear();

        if !succeeded(&nmap_res) {
            crate::ui::print_error(&format!("nmap failed or timed out on {} (not cached).", host));
            failed = true;
            continue;
        }

        crate::ui::render_port_table(&host, &open_ports, &nmap_txt);

        if let Some(ss) = &ss_bin {
            if nmap_xml.exists() {
                let vuln_out = ctx.base_dir.join("vulns").join(format!("{}_exploits.txt", host));
                let ss_res = command::execute_safe(ss.to_str().unwrap(), &["--nmap", nmap_xml.to_str().unwrap(), "--www"], 60).await;
                if succeeded(&ss_res) {
                    let hits: Vec<String> = ss_res
                        .unwrap()
                        .stdout
                        .lines()
                        .filter(|l| !l.trim().is_empty() && !l.contains("Exploit Title") && !l.contains("---"))
                        .map(String::from)
                        .collect();
                    if !hits.is_empty() {
                        let mut vf = File::create(&vuln_out)?;
                        for h in &hits {
                            writeln!(vf, "{}", h)?;
                        }
                        crate::ui::print_critical(&format!("Searchsploit matched {} potential exploit refs!", hits.len()));
                    }
                } else {
                    crate::ui::print_warn(&format!("searchsploit failed on {} (optional module).", host));
                }
            }
        }
    }

    if failed {
        ctx.skipped_steps += 1;
        return Ok(());
    }

    crate::ui::print_success("Port discovery & exploit mapping completed.");
    ctx.complete("port_scan");
    Ok(())
}

/// Phase 6: Directory & Path Fuzzing (feroxbuster)
pub async fn run_dir_fuzz(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.is_cached("dir_fuzz") {
        crate::ui::print_cached(6, 9, "High-Velocity Path Enumeration");
        return Ok(());
    }
    crate::ui::print_phase_header(6, 9, "High-Velocity Path Enumeration");

    let ferox_bin = match ctx.config.get_tool_path("feroxbuster") {
        Some(b) => b,
        None => {
            crate::ui::print_skip("feroxbuster missing — skipping path fuzzing.");
            ctx.skipped_steps += 1;
            return Ok(());
        }
    };

    let targets = non_empty_lines(&ctx.recon_dir.join("to_fuzz.txt"));
    if targets.is_empty() {
        crate::ui::print_skip("to_fuzz.txt missing or empty — skipping path fuzzing.");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    let possible_lists = [
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/dirb/wordlists/common.txt",
        "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-directories.txt",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
    ];
    let wordlist = possible_lists.iter().map(PathBuf::from).find(|p| p.exists()).unwrap_or_else(|| {
        let fb = ctx.base_dir.join("notes").join("fallback_wordlist.txt");
        let _ = fs::write(&fb, "admin\napi\nv1\nv2\nconfig\ndev\nstaging\nwp-admin\nlogin\nrobots.txt\n.git\n.env\n");
        fb
    });
    crate::ui::print_info(&format!("Wordlist: {}", wordlist.display()));

    let threads_str = ctx.config.scanners.feroxbuster_threads.to_string();
    let mut failed = false;
    for target_url in &targets {
        let host = ctx.scope_engine.sanitize_target(target_url);
        let fuzz_out = ctx.recon_dir.join(format!("fuzz_results_{}.txt", host));
        let sp = crate::ui::create_spinner(&format!("Fuzzing {} via feroxbuster...", target_url));
        let res = command::execute_safe(
            ferox_bin.to_str().unwrap(),
            &[
                "--url", target_url,
                "--wordlist", wordlist.to_str().unwrap(),
                "--threads", &threads_str,
                "--status-codes", "200,204,301,302,307,308,403",
                "--no-state",
                "--silent",
                "--output", fuzz_out.to_str().unwrap(),
            ],
            300,
        )
        .await;
        sp.finish_and_clear();

        if !succeeded(&res) {
            crate::ui::print_error(&format!("feroxbuster failed or timed out on {} (not cached).", host));
            failed = true;
            continue;
        }

        if fuzz_out.exists() {
            if let Ok(content) = fs::read_to_string(&fuzz_out) {
                let count = content
                    .lines()
                    .filter_map(|l| l.split_whitespace().find(|t| t.starts_with("http://") || t.starts_with("https://")))
                    .count();
                if count > 0 {
                    crate::ui::print_warn(&format!("Discovered {} active paths on {}", count.to_string().bold(), host));
                }
            }
        }
    }

    if failed {
        ctx.skipped_steps += 1;
        return Ok(());
    }

    crate::ui::print_success("Path enumeration completed.");
    ctx.complete("dir_fuzz");
    Ok(())
}

/// Phase 7: Template Vulnerability Scanning (nuclei)
pub async fn run_nuclei_scan(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.is_cached("nuclei_scan") {
        crate::ui::print_cached(7, 9, "Template Vulnerability Scanning");
        return Ok(());
    }
    crate::ui::print_phase_header(7, 9, "Template Vulnerability Scanning");

    let nuclei_bin = match ctx.config.get_tool_path("nuclei") {
        Some(b) => b,
        None => {
            crate::ui::print_skip("nuclei missing — skipping template scan.");
            ctx.skipped_steps += 1;
            return Ok(());
        }
    };

    let to_fuzz_path = ctx.recon_dir.join("to_fuzz.txt");
    if non_empty_lines(&to_fuzz_path).is_empty() {
        crate::ui::print_skip("No live targets — skipping nuclei.");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    let nuclei_out = ctx.base_dir.join("vulns").join("nuclei_findings.txt");
    let sp = crate::ui::create_spinner("Scanning targets with Nuclei templates...");
    let res = command::execute_safe(
        nuclei_bin.to_str().unwrap(),
        &[
            "-l", to_fuzz_path.to_str().unwrap(),
            "-as",
            "-severity", &ctx.config.scanners.nuclei_severity,
            "-silent",
            "-o", nuclei_out.to_str().unwrap(),
        ],
        300,
    )
    .await;
    sp.finish_and_clear();

    if !succeeded(&res) {
        crate::ui::print_error("nuclei failed or timed out (not cached).");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    if nuclei_out.exists() && fs::metadata(&nuclei_out)?.len() > 0 {
        let findings = fs::read_to_string(&nuclei_out)?;
        crate::ui::print_critical(&format!("Nuclei reported {} finding(s)!", findings.lines().count()));
        for f in findings.lines().take(15) {
            println!("    └─ {}", f.red());
        }
    } else {
        crate::ui::print_info("No findings at the configured severity.");
        let _ = fs::remove_file(&nuclei_out);
    }

    crate::ui::print_success("Vulnerability scan completed.");
    ctx.complete("nuclei_scan");
    Ok(())
}

/// Phase 8: Visual Capture Matrix (gowitness)
pub async fn run_visual_matrix(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.is_cached("visual_matrix") {
        crate::ui::print_cached(8, 9, "Visual Interface Capture Matrix");
        return Ok(());
    }
    crate::ui::print_phase_header(8, 9, "Visual Interface Capture Matrix");

    let gowitness_bin = match ctx.config.get_tool_path("gowitness") {
        Some(b) => b,
        None => {
            crate::ui::print_skip("gowitness missing — skipping screenshot matrix.");
            ctx.skipped_steps += 1;
            return Ok(());
        }
    };

    let mut urls = BTreeSet::new();
    for l in non_empty_lines(&ctx.recon_dir.join("to_fuzz.txt")) {
        urls.insert(l);
    }
    if let Ok(entries) = fs::read_dir(&ctx.recon_dir) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("fuzz_results_") {
                if let Ok(txt) = fs::read_to_string(entry.path()) {
                    for l in txt.lines() {
                        if let Some(u) = l.split_whitespace().find(|t| t.starts_with("http://") || t.starts_with("https://")) {
                            urls.insert(u.to_string());
                        }
                    }
                }
            }
        }
    }

    if urls.is_empty() {
        crate::ui::print_skip("No URLs queued for screenshots.");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    let queue_path = ctx.recon_dir.join("screenshot_queue.txt");
    let mut qf = File::create(&queue_path)?;
    for u in &urls {
        writeln!(qf, "{}", u)?;
    }

    let shot_dir = ctx.base_dir.join("screenshots");
    let sp = crate::ui::create_spinner(&format!("Capturing {} UI screenshot(s)...", urls.len()));
    let res = command::execute_safe(
        gowitness_bin.to_str().unwrap(),
        &["scan", "file", "-f", queue_path.to_str().unwrap(), "--screenshot-path", shot_dir.to_str().unwrap(), "--threads", "6"],
        180,
    )
    .await;
    sp.finish_and_clear();
    let _ = fs::remove_file(queue_path);

    if !succeeded(&res) {
        crate::ui::print_error("gowitness failed or timed out (not cached).");
        ctx.skipped_steps += 1;
        return Ok(());
    }

    crate::ui::print_success("Visual capture matrix completed.");
    ctx.complete("visual_matrix");
    Ok(())
}

/// Phase 9: Markdown + Mermaid Report (ALWAYS rebuilt so resumed runs never leave stale reports!)
pub async fn run_summary_export(ctx: &mut PipelineContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
    crate::ui::print_phase_header(9, 9, "Markdown & Mermaid Report Exporter");

    let summary_file = ctx.base_dir.join("reports").join("summary.md");
    let mut f = File::create(&summary_file)?;

    let subs_count = non_empty_lines(&ctx.recon_dir.join("all_subs.txt")).len();
    let live_lines = non_empty_lines(&ctx.recon_dir.join("to_fuzz.txt"));
    let live_count = live_lines.len();

    let port_done = ctx.session.is_step_done("port_scan");
    let fuzz_done = ctx.session.is_step_done("dir_fuzz");
    let nuclei_done = ctx.session.is_step_done("nuclei_scan");

    let nuclei_report = ctx.base_dir.join("vulns").join("nuclei_findings.txt");
    let vuln_count = if nuclei_done && nuclei_report.exists() {
        non_empty_lines(&nuclei_report).len()
    } else {
        0
    };

    let vuln_metric = if !nuclei_done {
        "`NOT SCANNED`".to_string()
    } else {
        format!("`{}`", vuln_count)
    };

    writeln!(f, "# SPECTRE Intelligence Summary — `{}`\n", ctx.target)?;
    writeln!(f, "_Generated by Team ghostbreachh on {}_\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"))?;
    writeln!(f, "## Executive Metrics\n")?;
    writeln!(f, "| Metric | Value |")?;
    writeln!(f, "| :--- | :---: |")?;
    writeln!(f, "| Subdomains Enumerated | `{}` |", subs_count)?;
    writeln!(f, "| Verified Live Endpoints | `{}` |", live_count)?;
    writeln!(f, "| Port Scan (`naabu` + `nmap`) | `{}` |", if port_done { "COMPLETED" } else { "NOT SCANNED" })?;
    writeln!(f, "| Path Enumeration (`feroxbuster`) | `{}` |", if fuzz_done { "COMPLETED" } else { "NOT SCANNED" })?;
    writeln!(f, "| Nuclei High/Crit Findings | {} |\n", vuln_metric)?;

    writeln!(f, "## Attack Surface Topology\n```mermaid\ngraph TD")?;
    writeln!(f, "    main[\"Target: {}\"]", ctx.target)?;
    for (i, url) in live_lines.iter().take(40).enumerate() {
        writeln!(f, "    main --> host_{}[\"{}\"]", i, url.replace('"', ""))?;
    }
    writeln!(f, "```\n")?;

    writeln!(f, "## Discovered Services (Nmap)")?;
    if !port_done {
        writeln!(f, "**NOT SCANNED**: Port scanning did not complete.\n")?;
    } else {
        writeln!(f, "```text")?;
        let mut wrote_scan = false;
        if let Ok(entries) = fs::read_dir(ctx.base_dir.join("scans")) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().ends_with("_nmap.txt") {
                    if let Ok(txt) = fs::read_to_string(e.path()) {
                        writeln!(f, "{}", txt.trim())?;
                        wrote_scan = true;
                    }
                }
            }
        }
        if !wrote_scan {
            writeln!(f, "No open TCP ports recorded.")?;
        }
        writeln!(f, "```\n")?;
    }

    writeln!(f, "## Active Vulnerabilities")?;
    if !nuclei_done {
        writeln!(f, "**NOT SCANNED**: Nuclei did not complete. This is not a clean result.")?;
    } else if vuln_count > 0 {
        writeln!(f, "```text\n{}\n```", fs::read_to_string(&nuclei_report)?.trim())?;
    } else {
        writeln!(f, "No findings at the configured severity.")?;
    }

    crate::ui::print_success(&format!("Compiled report: {}", summary_file.display()));
    ctx.session.mark_step_done("summary_export");
    ctx.save_session();
    Ok(())
}
