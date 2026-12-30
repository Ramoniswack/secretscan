use std::fs;
use std::path::{Path, PathBuf};

use crate::rules::{scan_line, Rule};

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
    pub rule: &'static str,
    pub text: String,
}

pub fn scan_text(rules: &[Rule], path: &Path, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.contains(crate::ignore::INLINE_MARKER) {
            continue;
        }
        for hit in scan_line(rules, line) {
            out.push(Finding {
                path: path.to_path_buf(),
                line: idx + 1,
                column: hit.column,
                rule: hit.rule,
                text: hit.text,
            });
        }
    }
    out
}

/// Read files from disk as (path, text) pairs, skipping unreadable ones.
pub fn read_files(files: &[PathBuf]) -> Vec<(PathBuf, String)> {
    files
        .iter()
        .filter_map(|p| fs::read(p).ok().map(|b| (p.clone(), String::from_utf8_lossy(&b).into_owned())))
        .collect()
}

pub fn scan_sources(rules: &[Rule], sources: &[(PathBuf, String)]) -> Vec<Finding> {
    sources.iter().flat_map(|(path, text)| scan_text(rules, path, text)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{builtin_rules, tests::fake};

    #[test]
    fn reports_line_numbers() {
        let text = format!("first\nsecond\nkey = {}\n", fake(&["gh", "o_"].concat(), 'k', 36));
        let found = scan_text(&builtin_rules(), Path::new("cfg.toml"), &text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 3);
        assert_eq!(found[0].rule, "github-token");
    }

    #[test]
    fn inline_marker_silences_a_line() {
        let key = fake(&["gh", "o_"].concat(), 'k', 36);
        let text = format!("a = \"{key}\" // secretscan:ignore\nb = \"{key}\"\n");
        let found = scan_text(&builtin_rules(), Path::new("x.js"), &text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 2);
    }
}
