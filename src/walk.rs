use std::fs;
use std::path::{Path, PathBuf};

/// Recursively collect every regular file under `root`.
/// A single file path is returned as-is.
pub fn collect_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    visit(root, &mut out);
    out.sort();
    out
}

fn visit(path: &Path, out: &mut Vec<PathBuf>) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.is_file() {
        out.push(path.to_path_buf());
    } else if meta.is_dir() {
        let Ok(entries) = fs::read_dir(path) else { return };
        for entry in entries.flatten() {
            visit(&entry.path(), out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_nested_files() {
        let dir = std::env::temp_dir().join(format!("secretscan-walk-{}", std::process::id()));
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("top.txt"), "x").unwrap();
        fs::write(dir.join("a/b/deep.txt"), "y").unwrap();
        let files = collect_files(&dir);
        assert_eq!(files.len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }
}
