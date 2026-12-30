mod entropy;
mod report;
mod rules;
mod scan;
mod walk;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "secretscan - catch leaked keys before they are pushed

USAGE:
    secretscan [OPTIONS] [PATH]

ARGS:
    PATH            Folder or file to scan (default: current folder)

OPTIONS:
        --json      Print findings as JSON
        --show      Print full secrets instead of masking them
        --rules     List the built-in detectors and exit
    -h, --help      Show this help";

pub struct Options {
    pub root: PathBuf,
    pub list_rules: bool,
    pub json: bool,
    pub show: bool,
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut root = None;
    let mut list_rules = false;
    let (mut json, mut show) = (false, false);
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Err(USAGE.to_string()),
            "--rules" => list_rules = true,
            "--json" => json = true,
            "--show" => show = true,
            flag if flag.starts_with('-') => return Err(format!("unknown option: {flag}\n\n{USAGE}")),
            path => {
                if root.replace(PathBuf::from(path)).is_some() {
                    return Err("only one PATH may be given".to_string());
                }
            }
        }
    }
    Ok(Options { root: root.unwrap_or_else(|| PathBuf::from(".")), list_rules, json, show })
}

fn main() -> ExitCode {
    let opts = match parse_args(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let rules = rules::builtin_rules();
    if opts.list_rules {
        for r in &rules {
            println!("{:<22} {}", r.id, r.description);
        }
        return ExitCode::SUCCESS;
    }
    let files = walk::collect_files(&opts.root);
    let findings = scan::scan_files(&rules, &files);

    if opts.json {
        print!("{}", report::json(&findings, opts.show));
    } else {
        print!("{}", report::text(&findings, opts.show));
    }
    eprintln!("scanned {} files, {} possible secrets", files.len(), findings.len());
    if findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) }
}
