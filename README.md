# ⚡ SPECTRE Tactical Reconnaissance Engine
**Developed by Team ghostbreachh**

```text
   _____ _____  ______ _____ _______ _____  ______ 
  / ____|  __ \|  ____/ ____|__   __|  __ \|  ____|
 | (___ | |__) | |__ | |       | |  | |__) | |__   
  \___ \|  ___/|  __|| |       | |  |  _  /|  __|  
  ____) | |    | |___| |____   | |  | | \ \| |____ 
 |_____/|_|    |______\_____|  |_|  |_|  \_\______|
             TACTICAL RECONNAISSANCE ENGINE v0.1.0
               [ Created by Team ghostbreachh ]
```

[![Language: Rust](https://img.shields.io/badge/Language-Rust-orange.svg)](https://www.rust-lang.org/)
[![Team: ghostbreachh](https://img.shields.io/badge/Team-ghostbreachh-cyan.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**SPECTRE** is an enterprise-grade, asynchronous tactical reconnaissance and attack surface orchestration framework built in native **Rust**. Designed by **Team ghostbreachh**, it replaces brittle shell script chains with a concurrent, memory-safe engine capable of coordinating 9 distinct offensive security phases into a unified deliverable.

---

## 🔥 Key Architectural Advantages

* **🛡️ Safe Execution Architecture:** All child subprocesses are invoked via vector argument arrays (`Command`), completely eliminating shell injection vulnerabilities (`sh -c` bypasses).
* **⚡ Asynchronous Concurrency:** Built on the `tokio` multi-threaded runtime to orchestrate external scanners, handle timeouts non-fatally, and sync I/O streams at high speeds.
* **💾 Fault-Tolerant Session Ledger:** Every target scan maintains a local JSON state ledger (`.session.json`). If your network drops or a phase times out, re-running the command resumes execution instantly from the exact checkpoint without re-doing completed work.
* **🎯 Interactive Scope Engine:** Automatically checks domain wildcards against blacklist patterns (`out_of_scope.txt`). If an ambiguous domain is encountered, the engine prompts the operator in real-time for manual verification or bypass confirmation.
* **📊 Automated Executive Reporting:** Compiles a final Markdown intelligence matrix complete with Mermaid network topology charts, service inventories, and vulnerability ledgers.

---

## 🗺️ The 9-Phase Reconnaissance Pipeline

| Phase | Module Name | Primary Utilities | Description |
| :---: | :--- | :--- | :--- |
| **1** | **Scope Intelligence** | `curl` (`crt.sh`) | Passive SSL/TLS Certificate Transparency log harvesting & deduplication. |
| **2** | **Subdomain Enumeration** | `subfinder` | Active & passive asynchronous multi-source subdomain discovery. |
| **3** | **Service Probing** | `httpx` | Live host validation, HTTP response profiling, and wildcard filtration. |
| **4** | **Technology Profiling** | `httpx -tech-detect`, `whatweb` | Deep WAF, server, framework, and JavaScript stack fingerprinting. |
| **5** | **Port & Exploit Mapping** | `naabu`, `nmap -sV`, `searchsploit` | High-speed port sweeps chained into service versioning and CVE lookup. |
| **6** | **Path Enumeration** | `feroxbuster` | Concurrent directory fuzzing utilizing standard or fallback wordlists. |
| **7** | **Vulnerability Scanning** | `nuclei` | Automated template scanning targeting medium, high, and critical flaws. |
| **8** | **Visual Matrix** | `gowitness` | Headless browser capture queue generating UI mockup matrices. |
| **9** | **Summary Exporter** | Built-in Rust Engine | Compiles findings into `reports/summary.md` with Mermaid diagrams. |

---

## 🛠️ Installation & Setup

### Prerequisites
Make sure you have the standard bug bounty binary suite installed on your system (`subfinder`, `httpx`, `naabu`, `nmap`, `feroxbuster`, `nuclei`, `gowitness`).

### 1. Install Rust Toolchain
If you do not have Cargo installed:
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

### 2. Build & Compile
Clone this repository and compile the release binary:
```bash
git clone https://github.com/ghostbreachh/ghost-breach.git
cd ghost-breach
cargo build --release
```
The optimized executable will be generated at `./target/release/ghost-breach`.

### 3. Configuration
Copy the template configuration file to customize output directories, threads, and binary paths:
```bash
cp config.example.toml config.toml
```

---

## 🚀 Usage

### Standard Interactive Scan
Runs the full 9-phase orchestration against a target domain. Will prompt interactively if suspicious out-of-scope subdomains are identified:
```bash
./target/release/ghost-breach --target example.com
```

### Headless Automation Mode (CI/CD & Cron)
Bypasses interactive scope prompts for automated server or VPS executions:
```bash
./target/release/ghost-breach --target example.com --sweep
```

### Custom Configuration Path
```bash
./target/release/ghost-breach --target example.com --config /path/to/my_config.toml
```

---

## 📁 Output Directory Structure
After running a scan, your workspace (`~/bugbounty/<target>/`) will be organized as follows:
```text
~/bugbounty/example.com/
├── .session.json               # State ledger tracking completed steps
├── recon/
│   ├── all_subs.txt            # Unified subdomain list
│   ├── to_fuzz.txt             # Verified live HTTP/HTTPS endpoints
│   └── fuzz_results_*.txt      # Feroxbuster directory fuzzing outputs
├── scans/
│   ├── *_nmap.xml / .txt       # Nmap service version mapping
├── notes/
│   └── tech_fingerprints.txt   # WhatWeb & httpx technology stack profiles
├── vulns/
│   ├── *_exploits.txt          # Searchsploit matched exploit titles
│   └── nuclei_findings.txt     # High & critical vulnerability alerts
├── screenshots/                # GoWitness visual UI captures (.png)
└── reports/
    └── summary.md              # Executive deliverable report + Mermaid topology
```

---

## ⚠️ Legal & Ethical Disclaimer
This tool is designed specifically for **authorized security professionals and bug bounty hunters**. Do not use **Ghost Breach** against any target network or domain without explicit, documented authorization from the system owner. **Team ghostbreachh** assumes no responsibility for unauthorized access, service disruption, or policy violations.
