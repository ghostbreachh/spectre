use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use std::path::Path;
use std::time::Duration;
use comfy_table::{Table, presets::UTF8_FULL, Cell, Color, Attribute};

pub fn print_banner() {
    println!("\n{}", "────────────────────────────────────────────────────────────────────────".bright_black());
    println!("{}", "   _____ _____  ______ _____ _______ _____  ______ ".bright_cyan().bold());
    println!("{}", "  / ____|  __ \\|  ____/ ____|__   __|  __ \\|  ____|".bright_cyan().bold());
    println!("{}", " | (___ | |__) | |__ | |       | |  | |__) | |__   ".cyan().bold());
    println!("{}", "  \\___ \\|  ___/|  __|| |       | |  |  _  /|  __|  ".cyan().bold());
    println!("{}", "  ____) | |    | |___| |____   | |  | | \\ \\| |____ ".blue().bold());
    println!("{}", " |_____/|_|    |______\\_____|  |_|  |_|  \\_\\______|".blue().bold());
    println!();
    println!("{}", "             TACTICAL RECONNAISSANCE ENGINE v0.1.0              ".white().bold());
    println!("{}", "               [ Created by Team ghostbreachh ]                 ".cyan());
    println!("{}", "────────────────────────────────────────────────────────────────────────".bright_black());
}

pub fn print_phase_header(step: u8, total: u8, title: &str) {
    println!("\n{}", "╭──────────────────────────────────────────────────────────────────────────╮".truecolor(100, 100, 100));
    let header_text = format!("  ⚡ PHASE {}/{} ── {}", step, total, title);
    println!("│ {:<72} │", header_text.cyan().bold());
    println!("{}", "╰──────────────────────────────────────────────────────────────────────────╯".truecolor(100, 100, 100));
}

pub fn create_spinner(msg: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.enable_steady_tick(Duration::from_millis(80));
    pb.set_style(
        ProgressStyle::with_template("{spinner:.cyan.bold} {prefix:.yellow.bold} [{elapsed_precise}] {msg:.white}")
            .unwrap()
            .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏✔"),
    );
    pb.set_prefix("EXEC");
    pb.set_message(msg.to_string());
    pb
}

pub fn print_info(msg: &str) {
    println!("{} {}", "[ℹ INFO]".cyan().bold(), msg);
}

pub fn print_success(msg: &str) {
    println!("{} {}", "[✔ SUCCESS]".green().bold(), msg);
}

pub fn print_warn(msg: &str) {
    println!("{} {}", "[⚠ WARNING]".yellow().bold(), msg);
}

#[allow(dead_code)]
pub fn print_error(msg: &str) {
    println!("{} {}", "[✖ ERROR]".red().bold(), msg);
}

#[allow(dead_code)]
pub fn print_critical(msg: &str) {
    println!("{} {}", "[💀 CRITICAL]".bright_red().bold().underline(), msg);
}

pub fn render_port_table(host: &str, open_ports: &str, nmap_txt: &Path) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        Cell::new("HOST").add_attribute(Attribute::Bold).fg(Color::Cyan),
        Cell::new("PORT").add_attribute(Attribute::Bold).fg(Color::Yellow),
        Cell::new("STATE").add_attribute(Attribute::Bold).fg(Color::Green),
        Cell::new("SERVICE / VERSION").add_attribute(Attribute::Bold).fg(Color::White),
    ]);

    let mut added = false;
    if nmap_txt.exists() {
        if let Ok(content) = std::fs::read_to_string(nmap_txt) {
            for line in content.lines() {
                if line.contains("/tcp") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 3 {
                        let port = parts[0];
                        let state = parts[1];
                        let service = parts[2];
                        let version = if parts.len() > 3 { parts[3..].join(" ") } else { "-".to_string() };
                        let full_svc = format!("{} ({})", service, version);
                        table.add_row(vec![
                            Cell::new(host),
                            Cell::new(port).fg(Color::Yellow),
                            Cell::new(state).fg(Color::Green),
                            Cell::new(full_svc),
                        ]);
                        added = true;
                    }
                }
            }
        }
    }

    if !added {
        for port in open_ports.split(',') {
            if !port.is_empty() {
                table.add_row(vec![
                    Cell::new(host),
                    Cell::new(port).fg(Color::Yellow),
                    Cell::new("OPEN").fg(Color::Green),
                    Cell::new("Service unversioned"),
                ]);
            }
        }
    }

    println!("\n{}", table);
}
