mod entropy;
mod git;
mod ignore;
mod report;
mod rules;
mod scan;
mod walk;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "secretscan - catch leaked keys before they are pushed

USAGE:
    secretscan [OPTIONS] [PATH]
    secretscan --staged

ARGS:
    PATH            Folder or file to scan (default: current folder)

OPTIONS:
        --staged    Scan only files staged in git (for pre-commit hooks)
        --json      Print findings as JSON
        --show      Print full secrets instead of masking them
        --rules     List the built-in detectors and exit
    -h, --help      Show this help

Silence a false positive with a `secretscan:ignore` comment on the line,
or list paths in a .secretscanignore file. Exit code: 0 clean, 1 found, 2 error.";

pub struct Options {
    pub root: PathBuf,
    pub list_rules: bool,
    pub json: bool,
    pub show: bool,
    pub staged: bool,
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut root = None;
    let mut list_rules = false;
    let (mut json, mut show, mut staged) = (false, false, false);
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Err(USAGE.to_string()),
            "--rules" => list_rules = true,
            "--json" => json = true,
            "--show" => show = true,
            "--staged" => staged = true,
            flag if flag.starts_with('-') => return Err(format!("unknown option: {flag}\n\n{USAGE}")),
            path => {
                if root.replace(PathBuf::from(path)).is_some() {
                    return Err("only one PATH may be given".to_string());
                }
            }
        }
    }
    Ok(Options { root: root.unwrap_or_else(|| PathBuf::from(".")), list_rules, json, show, staged })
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
    let sources = if opts.staged {
        match git::staged_sources() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("secretscan: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        scan::read_files(&walk::collect_files(&opts.root))
    };
    let ignore = ignore::IgnoreList::load(if opts.staged { std::path::Path::new(".") } else { &opts.root });
    let sources: Vec<_> = sources
        .into_iter()
        .filter(|(path, _)| {
            let rel = path.strip_prefix(&opts.root).unwrap_or(path);
            !ignore.is_ignored(&rel.to_string_lossy())
        })
        .collect();
    let findings = scan::scan_sources(&rules, &sources);

    if opts.json {
        print!("{}", report::json(&findings, opts.show));
    } else {
        print!("{}", report::text(&findings, opts.show));
    }
    eprintln!("scanned {} files, {} possible secrets", sources.len(), findings.len());
    if findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) }
}
