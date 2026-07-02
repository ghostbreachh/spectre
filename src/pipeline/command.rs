use std::process::Stdio;
use tokio::process::Command;
use tokio::time::{timeout, Duration};
use colored::Colorize;

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    #[allow(dead_code)]
    pub stderr: String,
}

/// Executes a tool safely, preventing command injection and enforcing timeouts
pub async fn execute_safe(
    binary: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<CommandOutput, std::io::Error> {
    // Spawns process directly via OS - bypasses shell parsing entirely
    let mut child = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // Await execution with a strict timeout guard
    match timeout(Duration::from_secs(timeout_secs), child.wait()).await {
        Ok(status_result) => {
            let status = status_result?;
            let output = child.wait_with_output().await?;
            Ok(CommandOutput {
                exit_code: status.code(),
                stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            })
        }
        Err(_) => {
            // Process timed out, terminate it immediately
            let _ = child.kill().await;
            println!(
                "{} Process execution of '{}' exceeded timeout limit of {} seconds.",
                "[!] TIMEOUT:".red().bold(),
                binary.yellow(),
                timeout_secs
            );
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("Process execution of {} timed out.", binary),
            ))
        }
    }
}
