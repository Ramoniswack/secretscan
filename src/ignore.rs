use std::fs;
use std::path::Path;

/// Put this marker in a comment on a line to silence findings on it.
pub const INLINE_MARKER: &str = "secretscan:ignore";

/// Path patterns read from a `.secretscanignore` file.
///
/// One pattern per line, `#` starts a comment. Patterns are matched against
/// paths relative to the scan root, with `/` separators:
/// - `*` matches anything except `/`, `**` matches anything
/// - a pattern ending in `/` matches everything under that folder
/// - a pattern without `/` matches the file name in any folder
#[derive(Default)]
pub struct IgnoreList {
    patterns: Vec<String>,
}

impl IgnoreList {
    pub fn load(root: &Path) -> Self {
        let dir = if root.is_dir() { root } else { root.parent().unwrap_or(Path::new(".")) };
        fs::read_to_string(dir.join(".secretscanignore"))
            .map(|s| Self::parse(&s))
            .unwrap_or_default()
    }

    pub fn parse(text: &str) -> Self {
        let patterns = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.trim_start_matches("./").to_string())
            .collect();
        Self { patterns }
    }

    pub fn is_ignored(&self, rel_path: &str) -> bool {
        let rel = rel_path.replace('\\', "/");
        let rel = rel.trim_start_matches("./");
        let name = rel.rsplit('/').next().unwrap_or(rel);
        self.patterns.iter().any(|p| {
            if let Some(dir) = p.strip_suffix('/') {
                rel == dir || rel.starts_with(&format!("{dir}/")) || glob(&format!("{dir}/**"), rel)
            } else if p.contains('/') {
                glob(p, rel)
            } else {
                glob(p, name)
            }
        })
    }
}

/// Minimal glob: `**` matches any run of characters, `*` any run without `/`,
/// `?` one character other than `/`.
pub fn glob(pattern: &str, text: &str) -> bool {
    fn go(p: &[u8], t: &[u8]) -> bool {
        match p {
            [] => t.is_empty(),
            [b'*', b'*', rest @ ..] => (0..=t.len()).any(|i| go(rest, &t[i..])),
            [b'*', rest @ ..] => {
                (0..=t.len()).take_while(|&i| i == 0 || t[i - 1] != b'/').any(|i| go(rest, &t[i..]))
            }
            [b'?', rest @ ..] => matches!(t, [c, tail @ ..] if *c != b'/' && go(rest, tail)),
            [c, rest @ ..] => matches!(t, [d, tail @ ..] if c == d && go(rest, tail)),
        }
    }
    go(pattern.as_bytes(), text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basics() {
        assert!(glob("*.md", "README.md"));
        assert!(!glob("*.md", "docs/README.md"));
        assert!(glob("docs/**", "docs/a/b.md"));
        assert!(glob("test?.rs", "test1.rs"));
    }

    #[test]
    fn ignore_file_rules() {
        let list = IgnoreList::parse("# fixtures\ntests/fixtures/\n*.lock\nsrc/*_test.go\n");
        assert!(list.is_ignored("tests/fixtures/keys.txt"));
        assert!(list.is_ignored("sub/Cargo.lock"));
        assert!(list.is_ignored("src/auth_test.go"));
        assert!(!list.is_ignored("src/auth.go"));
    }
}
