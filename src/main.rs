mod config;
mod scope;
mod session;
mod pipeline;
mod ui;

use clap::Parser;
use config::Config;
use scope::ScopeEngine;
use session::SessionLedger;
use pipeline::steps::{self, PipelineContext};
use std::path::PathBuf;
use colored::Colorize;

#[derive(Parser, Debug)]
#[command(name = "spectre")]
#[command(author = "Team ghostbreachh")]
#[command(version = "0.1.0")]
#[command(about = "SPECTRE: Tactical Reconnaissance Engine by Team ghostbreachh", long_about = None)]
struct Cli {
    /// Target root domain (e.g., example.com)
    #[arg(short, long)]
    target: String,

    /// Execution profile: full sweep mode (non-interactive)
    #[arg(short, long)]
    sweep: bool,

    /// Custom config.toml path
    #[arg(short, long, default_value = "config.toml")]
    config: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    // 1. Branding Header
    ui::print_banner();

    // 2. Load Configuration File
    println!("{} Loading configuration from: {}", "[*] Info:".cyan(), cli.config.bold());
    let config = match Config::load_from_file(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            println!("{} Failed to parse configuration file: {}", "[-] Error:".red(), e);
            std::process::exit(1);
        }
    };

    // 3. Setup Directories & Ledger path
    let out_dir_str = &config.general.output_dir;
    let expanded_base = if out_dir_str.starts_with("~/") {
        if let Some(home) = dirs::home_dir() {
            home.join(&out_dir_str[2..]).join(&cli.target)
        } else {
            PathBuf::from(out_dir_str).join(&cli.target)
        }
    } else {
        PathBuf::from(out_dir_str).join(&cli.target)
    };

    let session_file = expanded_base.join(".session.json");

    // Pre-create directory to allow session ledger bootstrapping
    if let Err(e) = std::fs::create_dir_all(&expanded_base) {
        println!("{} Failed to initialize output root directory: {}", "[-] Error:".red(), e);
        std::process::exit(1);
    }

    // 4. Load Session Ledger
    let mut session = SessionLedger::load_from_file(&session_file);
    if session.target.is_empty() {
        session.target = cli.target.clone();
        session.created_at = chrono::Local::now().to_string();
        session.save_to_file(&session_file)?;
    } else if !cli.sweep {
        println!(
            "{} Existing scan signature identified. Resuming session for target: {}",
            "[!] Resume:".yellow().bold(),
            session.target.bold()
        );
    }

    // 5. Initialize Scope Engine
    let script_root = std::env::current_dir()?;
    let global_blacklist_path = script_root.join(&config.scope.global_blacklist);
    let project_blacklist_path = expanded_base.join("notes").join(&config.scope.project_blacklist);

    let scope_engine = ScopeEngine::new(&global_blacklist_path, &project_blacklist_path);

    // Initial Scope Enforcement gate
    if !scope_engine.verify_scope_interactive(&cli.target) {
        println!("{} FQDN target domain is marked OUT OF SCOPE. Aborting.", "[-] Fatal:".red());
        std::process::exit(1);
    }

    // 6. Setup Pipeline Execution Context
    let mut ctx = PipelineContext::new(
        &cli.target,
        &config,
        &scope_engine,
        &mut session,
        session_file,
    );

    ctx.initialize_workspace()?;

    // 7. Pipeline Execution Register
    steps::run_scope_intel(&mut ctx).await?;
    steps::run_sub_enum(&mut ctx).await?;
    steps::run_noise_filter(&mut ctx).await?;
    steps::run_tech_profile(&mut ctx).await?;
    steps::run_port_scan(&mut ctx).await?;
    steps::run_dir_fuzz(&mut ctx).await?;
    steps::run_nuclei_scan(&mut ctx).await?;
    steps::run_visual_matrix(&mut ctx).await?;
    steps::run_summary_export(&mut ctx).await?;

    println!("\n{}", "======================================================================".red());
    println!("{} Framework task sequencing completed successfully for: {}", "[+] Success:".green(), cli.target.bold());
    println!("{}", "======================================================================".red());

    Ok(())
}
