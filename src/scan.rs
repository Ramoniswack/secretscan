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

pub fn scan_files(rules: &[Rule], files: &[PathBuf]) -> Vec<Finding> {
    let mut out = Vec::new();
    for path in files {
        let Ok(bytes) = fs::read(path) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        out.extend(scan_text(rules, path, &text));
    }
    out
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
}
