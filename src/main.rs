mod config;
mod pipeline;
mod scope;
mod session;
mod ui;

use clap::Parser;
use colored::Colorize;
use config::Config;
use pipeline::steps::{self, PipelineContext};
use scope::ScopeEngine;
use session::SessionLedger;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(name = "spectre")]
#[command(author = "Team ghostbreachh")]
#[command(version = "0.1.0")]
#[command(about = "SPECTRE: Tactical Reconnaissance Engine by Team ghostbreachh")]
struct Cli {
    /// Target root domain or local lab IPv4 (e.g., example.com, 127.0.0.1)
    #[arg(short, long)]
    target: String,

    /// Non-interactive full sweep mode (blacklisted targets fail closed)
    #[arg(short, long)]
    sweep: bool,

    /// Custom config.toml path
    #[arg(short, long, default_value = "config.toml")]
    config: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let started = Instant::now();
    let target = ScopeEngine::sanitize_target_str(&cli.target);

    ui::print_banner();

    ui::print_info(&format!("Config: {}", cli.config.bold()));
    let config = match Config::load_from_file(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            ui::print_error(&format!("Failed to load config: {}", e));
            std::process::exit(1);
        }
    };

    let tool_names = [
        "curl", "subfinder", "httpx", "whatweb",
        "naabu", "nmap", "searchsploit", "feroxbuster",
        "nuclei", "gowitness",
    ];
    let preflight: Vec<(&str, bool)> = tool_names
        .iter()
        .map(|&name| (name, config.get_tool_path(name).is_some()))
        .collect();
    ui::print_preflight(&preflight);

    let out_dir_str = &config.general.output_dir;
    let expanded_base = if let Some(rest) = out_dir_str.strip_prefix("~/") {
        dirs::home_dir()
            .map(|h| h.join(rest).join(&target))
            .unwrap_or_else(|| PathBuf::from(out_dir_str).join(&target))
    } else {
        PathBuf::from(out_dir_str).join(&target)
    };
    fs::create_dir_all(&expanded_base)?;

    let session_file = expanded_base.join(".session.json");
    let mut session = SessionLedger::load_from_file(&session_file);
    if session.target.is_empty() {
        session.target = target.clone();
        session.created_at = chrono::Local::now().to_string();
        session.save_to_file(&session_file)?;
    } else if !session.completed_steps.is_empty() && !cli.sweep {
        ui::print_warn(&format!(
            "Session ledger found — {} phase(s) cached for {}. Resuming…",
            session.completed_steps.len().to_string().bold(),
            session.target.bold()
        ));
    }

    let script_root = std::env::current_dir()?;
    let scope_engine = ScopeEngine::new(
        &script_root.join(&config.scope.global_blacklist),
        &expanded_base.join("notes").join(&config.scope.project_blacklist),
    );
    if !scope_engine.verify_scope(&target, !cli.sweep) {
        ui::print_error("Target failed scope gate. Aborting.");
        std::process::exit(1);
    }

    let mut ctx = PipelineContext::new(
        &target,
        &config,
        &scope_engine,
        &mut session,
        session_file,
        !cli.sweep,
    );
    ctx.initialize_workspace()?;

    steps::run_scope_intel(&mut ctx).await?;
    steps::run_sub_enum(&mut ctx).await?;
    steps::run_noise_filter(&mut ctx).await?;
    steps::run_tech_profile(&mut ctx).await?;
    steps::run_port_scan(&mut ctx).await?;
    steps::run_dir_fuzz(&mut ctx).await?;
    steps::run_nuclei_scan(&mut ctx).await?;
    steps::run_visual_matrix(&mut ctx).await?;
    steps::run_summary_export(&mut ctx).await?;

    let subs = fs::read_to_string(ctx.recon_dir.join("all_subs.txt"))
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0);
    let live = fs::read_to_string(ctx.recon_dir.join("to_fuzz.txt"))
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0);
    let nuclei_scanned = ctx.session.is_step_done("nuclei_scan");
    let nfile = ctx.base_dir.join("vulns").join("nuclei_findings.txt");
    let vulns = if nuclei_scanned && nfile.exists() {
        fs::read_to_string(&nfile)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    } else {
        0
    };

    ui::print_final_summary(
        &target,
        started.elapsed().as_secs(),
        ctx.session.completed_steps.len(),
        ctx.skipped_steps,
        subs,
        live,
        nuclei_scanned,
        vulns,
        &ctx.base_dir.join("reports").join("summary.md"),
    );

    Ok(())
}
