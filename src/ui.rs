use colored::Colorize;
use comfy_table::{presets::UTF8_FULL, Attribute, Cell, Color, Table};
use indicatif::{ProgressBar, ProgressStyle};
use std::path::Path;
use std::time::Duration;

const INNER_W: usize = 70;

fn rule() -> String {
    "─".repeat(INNER_W + 4)
}

fn pad_plain(text: &str, width: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() > width {
        let mut s: String = chars[..width.saturating_sub(1)].iter().collect();
        s.push('…');
        s
    } else {
        format!("{}{}", text, " ".repeat(width - chars.len()))
    }
}

pub fn print_banner() {
    let border = rule();
    let logo = [
        "   _____ _____  ______ _____ _______ _____  ______",
        "  / ____|  __ \\|  ____/ ____|__   __|  __ \\|  ____|",
        " | (___ | |__) | |__ | |       | |  | |__) | |__  ",
        "  \\___ \\|  ___/|  __|| |       | |  |  _  /|  __| ",
        "  ____) | |    | |___| |____   | |  | | \\ \\| |____",
        " |_____/|_|    |______\\_____|  |_|  |_|  \\_\\______|",
    ];

    println!("\n{}", border.bright_black());
    for (i, line) in logo.iter().enumerate() {
        let padded = format!("{:^width$}", line, width = INNER_W + 4);
        match i {
            0..=1 => println!("{}", padded.bright_cyan().bold()),
            2..=3 => println!("{}", padded.cyan().bold()),
            _ => println!("{}", padded.blue().bold()),
        }
    }
    println!();
    println!(
        "{}",
        format!("{:^width$}", "TACTICAL RECONNAISSANCE ENGINE v0.1.0", width = INNER_W + 4)
            .white()
            .bold()
    );
    println!(
        "{}",
        format!("{:^width$}", "[ Created by Team ghostbreachh ]", width = INNER_W + 4).cyan()
    );
    println!("{}", border.bright_black());
}

pub fn print_preflight(tools: &[(&str, bool)]) {
    let label = "─ TOOLCHAIN PREFLIGHT ";
    let fill = (INNER_W + 2).saturating_sub(label.chars().count());
    println!(
        "\n{}{}{}",
        "╭".bright_black(),
        format!("{}{}", label, "─".repeat(fill)).bright_black(),
        "╮".bright_black()
    );

    let cols = 4;
    let cell_w = INNER_W / cols;
    for chunk in tools.chunks(cols) {
        print!("{}", "│ ".bright_black());
        for &(name, ok) in chunk {
            let icon = if ok { "✔".green().bold() } else { "○".bright_black() };
            let txt = if ok {
                pad_plain(name, cell_w - 2).white()
            } else {
                pad_plain(name, cell_w - 2).bright_black()
            };
            print!("{} {}", icon, txt);
        }
        let missing = cols - chunk.len();
        if missing > 0 {
            print!("{}", " ".repeat(missing * cell_w));
        }
        print!("{}", " ".repeat(INNER_W - cols * cell_w));
        println!("{}", " │".bright_black());
    }

    println!(
        "{}{}{}",
        "╰".bright_black(),
        "─".repeat(INNER_W + 2).bright_black(),
        "╯".bright_black()
    );
}

pub fn print_phase_header(step: u8, total: u8, title: &str) {
    let raw = format!("▸ PHASE {}/{} ── {}", step, total, title);
    let padded = pad_plain(&raw, INNER_W);
    println!(
        "\n{}{}{}",
        "╭".bright_black(),
        "─".repeat(INNER_W + 2).bright_black(),
        "╮".bright_black()
    );
    println!(
        "{} {} {}",
        "│".bright_black(),
        padded.cyan().bold(),
        "│".bright_black()
    );
    println!(
        "{}{}{}",
        "╰".bright_black(),
        "─".repeat(INNER_W + 2).bright_black(),
        "╯".bright_black()
    );
}

pub fn print_cached(step: u8, total: u8, title: &str) {
    let raw = format!("  ↺ [CACHED]  PHASE {}/{} ── {}", step, total, title);
    println!("{}", pad_plain(&raw, INNER_W + 4).bright_green().dimmed());
}

pub fn create_spinner(msg: &str) -> ProgressBar {
    let short = pad_plain(msg, 52);
    let pb = ProgressBar::new_spinner();
    pb.enable_steady_tick(Duration::from_millis(80));
    pb.set_style(
        ProgressStyle::with_template("{spinner:.cyan.bold} {prefix:.yellow.bold} [{elapsed_precise}] {msg:.white}")
            .unwrap()
            .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"),
    );
    pb.set_prefix("EXEC");
    pb.set_message(short.trim_end().to_string());
    pb
}

pub fn print_info(msg: &str) {
    println!("  {} {}", "[i]".cyan().bold(), msg);
}

pub fn print_success(msg: &str) {
    println!("  {} {}", "[✔ DONE]".green().bold(), msg);
}

pub fn print_skip(msg: &str) {
    println!("  {} {}", "[↷ SKIP]".bright_black().bold(), msg.bright_black());
}

pub fn print_warn(msg: &str) {
    println!("  {} {}", "[! WARN]".yellow().bold(), msg);
}

pub fn print_error(msg: &str) {
    println!("  {} {}", "[✖ FAIL]".red().bold(), msg);
}

pub fn print_critical(msg: &str) {
    println!("  {} {}", "[! CRIT]".bright_red().bold().underline(), msg);
}

#[allow(clippy::too_many_arguments)]
pub fn print_final_summary(
    target: &str,
    elapsed_secs: u64,
    completed: usize,
    skipped: usize,
    subs: usize,
    live: usize,
    nuclei_scanned: bool,
    vulns: usize,
    report_path: &Path,
) {
    let label = "─ SCAN SUMMARY ";
    let fill = (INNER_W + 2).saturating_sub(label.chars().count());
    println!(
        "\n{}{}{}",
        "╭".green(),
        format!("{}{}", label, "─".repeat(fill)).green(),
        "╮".green()
    );

    let findings_line = if !nuclei_scanned {
        "Findings     : NOT SCANNED (nuclei did not complete)".to_string()
    } else if vulns > 0 {
        format!("Findings     : {} Nuclei high/crit alert(s)", vulns)
    } else {
        "Findings     : 0 findings at configured severity".to_string()
    };

    let rows = [
        format!("Target       : {}", target),
        format!("Elapsed      : {}m {:02}s", elapsed_secs / 60, elapsed_secs % 60),
        format!("Phases       : {} completed / {} skipped (of 9)", completed, skipped),
        format!("Surface      : {} subdomains  |  {} live endpoints", subs, live),
        findings_line,
        format!("Report       : {}", report_path.display()),
    ];
    for r in &rows {
        let styled = if !nuclei_scanned && r.starts_with("Findings") {
            pad_plain(r, INNER_W).yellow().bold()
        } else {
            pad_plain(r, INNER_W).white().bold()
        };
        println!("{} {} {}", "│".green(), styled, "│".green());
    }

    println!(
        "{}{}{}",
        "╰".green(),
        "─".repeat(INNER_W + 2).green(),
        "╯".green()
    );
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
                if line.contains("/tcp") && line.contains("open") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 3 {
                        let version = if parts.len() > 3 {
                            parts[3..].join(" ")
                        } else {
                            "-".to_string()
                        };
                        table.add_row(vec![
                            Cell::new(host),
                            Cell::new(parts[0]).fg(Color::Yellow),
                            Cell::new(parts[1]).fg(Color::Green),
                            Cell::new(format!("{} ({})", parts[2], version)),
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
                    Cell::new("open").fg(Color::Green),
                    Cell::new("unversioned"),
                ]);
            }
        }
    }

    println!("\n{}", table);
}
