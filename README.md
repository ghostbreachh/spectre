# SPECTRE

**A crash-proof, memory-safe Rust orchestrator that replaces brittle bash recon chains.**

```text
──────────────────────────────────────────────────────────────────────────
            _____ _____  ______ _____ _______ _____  ______
           / ____|  __ \|  ____/ ____|__   __|  __ \|  ____|
          | (___ | |__) | |__ | |       | |  | |__) | |__
           \___ \|  ___/|  __|| |       | |  |  _  /|  __|
           ____) | |    | |___| |____   | |  | | \ \| |____
          |_____/|_|    |______\_____|  |_|  |_|  \_\______|

              TACTICAL RECONNAISSANCE ENGINE v0.1.0
                [ Created by Team ghostbreachh ]
──────────────────────────────────────────────────────────────────────────
```

[![Language: Rust](https://img.shields.io/badge/Language-Rust-orange.svg)](https://www.rust-lang.org/)
[![Runtime: Tokio](https://img.shields.io/badge/Runtime-Tokio-blue.svg)](https://tokio.rs/)
[![Version: v0.1.0](https://img.shields.io/badge/Version-0.1.0-cyan.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **What SPECTRE actually is:** An orchestration engine written in native Rust (`tokio`). It does **not** reinvent `nmap` or `feroxbuster` — it coordinates standard reconnaissance tools cleanly, safely, and resumably without shell-script glue falling apart mid-run.

---

## Why Not Just Bash?

| Failure Mode | Typical `recon.sh` Chain | SPECTRE (Rust) |
| :--- | :--- | :--- |
| **Shell injection** | String interpolation via `sh -c` | OS `argv` arrays via `tokio::process::Command` (no shell parsing) |
| **Hung subprocesses** | Pipe deadlocks or orphaned scanners | `wait_with_output()` inside `timeout` + `kill_on_drop(true)` |
| **Mid-run crash / drop** | Lose everything, restart from Phase 1 | Atomic `.session.json` ledger skips completed phases and resumes |
| **Silent fake "clean" runs** | Missing tools look like `0` findings | Toolchain preflight + `[↷ SKIP]` + explicit **`NOT SCANNED`** reports |
| **Out-of-scope drift** | Easy to touch excluded hosts | Wildcard blacklists, domain boundary checks, `--sweep` fails closed |

---

## Features

* **Toolchain Preflight Matrix:** Checks installed binaries at startup and gracefully skips missing optional modules without forcing gigabytes of exploit databases.
* **Atomic Session Ledger (`.session.json`):** Writes via temp file + `fsync` + rename so mid-write crashes never wipe progress. Timed-out or failed steps stay uncached, and fresh upstream results automatically invalidate downstream cached phases.
* **Honest Reporting:** Never reports `0 vulnerabilities` when Nuclei did not run — both the terminal summary card and `reports/summary.md` explicitly display **`NOT SCANNED`**.
* **Scope Guardrails:** Supports wildcard entries (`*.dev.example.com`), single-character labels (`x.com`, `t.co`), IPv4, and `localhost` for local labs. Discovered out-of-scope hosts are dropped automatically; blacklisted targets fail closed under `--sweep`.
* **Consistent 74-Column Terminal UI:** Fixed-width ANSI-safe boxes, non-wrapping spinners, cached-phase badges, Nmap port tables (`comfy_table`), and an end-of-run summary card.

---

## The 9-Phase Pipeline

Every external tool is **optional** — SPECTRE runs what is installed and skips the rest honestly.

| Phase | Module | External Tools | Output |
| :---: | :--- | :--- | :--- |
| **1** | **Scope Intelligence** | `curl` (`crt.sh`) | `recon/crt_discovered_hosts.txt`, `notes/dorks.md` |
| **2** | **Subdomain Enumeration** | `subfinder` *(optional)* | Merged & deduped `recon/all_subs.txt` |
| **3** | **Service Probing** | `httpx` *(optional)* | Live endpoints in `recon/to_fuzz.txt` |
| **4** | **Technology Profiling** | `whatweb`, `httpx` *(optional)* | `notes/tech_fingerprints.txt` |
| **5** | **Port & Service Mapping** | `naabu`, `nmap` *(optional `searchsploit`)* | `scans/*_nmap.{xml,txt}`, terminal table |
| **6** | **Path Enumeration** | `feroxbuster` *(optional)* | `recon/fuzz_results_*.txt` |
| **7** | **Template Scanning** | `nuclei` *(optional)* | `vulns/nuclei_findings.txt` |
| **8** | **Visual Capture Matrix** | `gowitness` *(optional)* | `screenshots/*.png` |
| **9** | **Report Exporter** | Built-in Rust Engine | `reports/summary.md` (always rebuilt) |

---

## Quick Start

```bash
git clone https://github.com/ghostbreachh/spectre.git
cd spectre
cargo test
cargo build --release
cp config.example.toml config.toml
```

### Usage
```bash
# Interactive mode (prompts on blacklisted root targets, resumes via .session.json)
./target/release/spectre --target example.com

# Local lab / owned IPv4
./target/release/spectre --target 127.0.0.1

# Non-interactive sweep (fails closed on blacklisted targets)
./target/release/spectre --target example.com --sweep --config /path/to/config.toml
```

### CLI Options
```text
-t, --target <TARGET>   Target root domain or authorized IPv4 (e.g., example.com)
-s, --sweep             Non-interactive sweep mode (fails closed on scope hits)
-c, --config <CONFIG>   Custom config.toml path [default: config.toml]
-h, --help              Print help
-V, --version           Print version
```

---

## Output Workspace

Each run creates an isolated directory under `output_dir` (default: `~/bugbounty/<target>/`):

```text
~/bugbounty/example.com/
├── .session.json               # Atomic checkpoint ledger
├── recon/
│   ├── crt_discovered_hosts.txt
│   ├── all_subs.txt
│   ├── to_fuzz.txt
│   └── fuzz_results_*.txt
├── scans/
│   └── *_nmap.{xml,txt}
├── notes/
│   ├── dorks.md
│   └── tech_fingerprints.txt
├── vulns/
│   ├── *_exploits.txt          # Only if searchsploit is installed
│   └── nuclei_findings.txt     # Only if nuclei is installed
├── screenshots/                # Only if gowitness is installed
└── reports/
    └── summary.md              # Honest status + metrics + Mermaid topology
```

---

## Current Limitations (`v0.1.0`) & Roadmap

* External scanners must be installed separately on `$PATH` (or configured in `config.toml`).
* Phases run sequentially; interrupting with `Ctrl+C` restarts only the interrupted phase on resume.
* **Planned for `v0.2`:** optional lightweight `nuclei` template directory, parallel per-host workers, and an interactive TUI.

---

## License & Legal Disclaimer

Released under the [MIT License](LICENSE).

**Authorized use only.** SPECTRE is built for security researchers, developers, and students testing **infrastructure they own or have explicit written permission to assess** (such as local labs, VMs, or scoped practice targets). **Team ghostbreachh** assumes no liability for unauthorized use, misuse, or disruption.
