use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Folders that hold dependencies or build output, not your own code.
const SKIP_DIRS: &[&str] = &[
    ".git", "target", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".idea",
];

/// Files over this size are almost always data dumps or bundles.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Recursively collect the text files worth scanning under `root`.
/// A single file path is returned as-is (if it is text).
pub fn collect_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    visit(root, &mut out);
    out.sort();
    out
}

fn visit(path: &Path, out: &mut Vec<PathBuf>) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.is_file() {
        if meta.len() <= MAX_FILE_BYTES && !is_binary(path) {
            out.push(path.to_path_buf());
        }
    } else if meta.is_dir() {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if SKIP_DIRS.contains(&name) {
            return;
        }
        let Ok(entries) = fs::read_dir(path) else { return };
        for entry in entries.flatten() {
            visit(&entry.path(), out);
        }
    }
}

/// A file is treated as binary if its first 8 KiB contain a NUL byte,
/// the same heuristic git uses.
pub fn is_binary(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else { return true };
    let mut buf = [0u8; 8192];
    let n = f.read(&mut buf).unwrap_or(0);
    buf[..n].contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("secretscan-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn finds_nested_files() {
        let dir = tmp("walk");
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("top.txt"), "x").unwrap();
        fs::write(dir.join("a/b/deep.txt"), "y").unwrap();
        assert_eq!(collect_files(&dir).len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn skips_dependency_folders_and_binaries() {
        let dir = tmp("skip");
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::write(dir.join("node_modules/pkg/index.js"), "x").unwrap();
        fs::write(dir.join("image.png"), [0x89u8, b'P', b'N', b'G', 0, 0, 1]).unwrap();
        fs::write(dir.join("app.js"), "let a = 1;").unwrap();
        let files = collect_files(&dir);
        assert_eq!(files, vec![dir.join("app.js")]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
