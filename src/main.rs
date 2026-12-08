mod keys;
mod model;
mod report;
mod rules;
mod scan;
mod tls;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use model::{Category, Finding, RuleInfo, Severity};
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

/// Find quantum-vulnerable cryptography in code, keys, configs and live TLS endpoints.
#[derive(Parser)]
#[command(name = "pqscan", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum FailOn {
    High,
    Medium,
    Low,
    Never,
}

#[derive(clap::Args)]
struct Output {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the report to a file instead of stdout.
    #[arg(long, short)]
    output: Option<String>,
    /// Exit with status 1 when a finding at or above this severity exists.
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    fail_on: FailOn,
    /// Hide the "post-quantum already in use" findings.
    #[arg(long)]
    no_pq_info: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Scan files and folders for quantum-vulnerable and weak cryptography.
    Scan {
        /// Files or folders to scan.
        #[arg(default_value = ".")]
        paths: Vec<String>,
        /// Glob to skip (repeatable), relative to the scanned folder, e.g. 'tests/**'.
        #[arg(long)]
        exclude: Vec<String>,
        #[command(flatten)]
        out: Output,
    },
    /// Check whether TLS servers negotiate hybrid post-quantum key exchange.
    Tls {
        /// host, host:port or https:// URL (repeatable).
        #[arg(required = true)]
        targets: Vec<String>,
        /// Connect and handshake timeout in seconds.
        #[arg(long, default_value_t = 10)]
        timeout: u64,
        #[command(flatten)]
        out: Output,
    },
    /// List every rule with its severity and fix.
    Rules,
}

fn all_rules() -> Vec<RuleInfo> {
    rules::SOURCE_RULES
        .iter()
        .map(|r| r.info)
        .chain(keys::KEY_RULES.iter().copied())
        .chain(tls::TLS_RULES.iter().copied())
        .collect()
}

fn threshold(f: FailOn) -> Option<Severity> {
    match f {
        FailOn::High => Some(Severity::High),
        FailOn::Medium => Some(Severity::Medium),
        FailOn::Low => Some(Severity::Low),
        FailOn::Never => None,
    }
}

fn emit(mut findings: Vec<Finding>, scanned: &str, out: &Output) -> Result<bool> {
    if out.no_pq_info {
        findings.retain(|f| f.rule.category != Category::PostQuantum);
    }
    findings.sort_by(|a, b| {
        a.location
            .cmp(&b.location)
            .then(a.line.cmp(&b.line))
            .then(a.rule.id.cmp(b.rule.id))
    });
    findings.dedup_by(|a, b| {
        a.line.is_some() && a.location == b.location && a.line == b.line && a.rule.id == b.rule.id
    });
    let body = match out.format {
        Format::Text => report::text(&findings, scanned),
        Format::Json => serde_json::to_string_pretty(&report::json(&findings, scanned))? + "\n",
        Format::Sarif => {
            serde_json::to_string_pretty(&report::sarif(&findings, &all_rules()))? + "\n"
        }
    };
    match &out.output {
        Some(path) => std::fs::write(path, body)?,
        None => std::io::stdout().write_all(body.as_bytes())?,
    }
    let failed = threshold(out.fail_on).is_some_and(|t| {
        findings
            .iter()
            .any(|f| f.rule.category != Category::PostQuantum && f.rule.severity >= t)
    });
    Ok(failed)
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Scan {
            paths,
            exclude,
            out,
        } => {
            let mut stats = scan::ScanStats::default();
            let findings = scan::scan_paths(&paths, &exclude, &mut stats)?;
            let failed = emit(findings, &format!("Scanned {} files", stats.files), &out)?;
            Ok(if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::Tls {
            targets,
            timeout,
            out,
        } => {
            let mut findings = Vec::new();
            let mut errors = 0;
            for t in &targets {
                match tls::scan_target(t, Duration::from_secs(timeout.clamp(1, 120))) {
                    Ok(f) => findings.extend(f),
                    Err(e) => {
                        errors += 1;
                        eprintln!("pqscan: {}", model::clean(&format!("{e:#}"), 300));
                    }
                }
            }
            let checked = targets.len() - errors;
            let failed = emit(
                findings,
                &format!("Checked {checked} of {} TLS targets", targets.len()),
                &out,
            )?;
            Ok(if errors > 0 {
                ExitCode::from(2)
            } else if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::Rules => {
            for r in all_rules() {
                println!(
                    "{}  {:<6} {:<12} {}\n        {}",
                    r.id,
                    r.severity.label(),
                    r.category.label(),
                    r.title,
                    r.fix
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("pqscan: {}", model::clean(&format!("{e:#}"), 300));
            ExitCode::from(2)
        }
    }
}
