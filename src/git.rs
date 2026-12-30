use std::path::PathBuf;
use std::process::Command;

/// Return the staged version of every added, copied or modified file in the
/// git index. Scanning the index (not the working tree) checks exactly what
/// the next commit will contain.
pub fn staged_sources() -> Result<Vec<(PathBuf, String)>, String> {
    let names = run(&["diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"])?;
    let mut out = Vec::new();
    for name in names.split(|&b| b == 0).filter(|n| !n.is_empty()) {
        let name = String::from_utf8_lossy(name).into_owned();
        let blob = run(&["show", &format!(":{name}")])?;
        if blob.len() as u64 > crate::walk::MAX_FILE_BYTES || blob[..blob.len().min(8192)].contains(&0) {
            continue;
        }
        out.push((PathBuf::from(&name), String::from_utf8_lossy(&blob).into_owned()));
    }
    Ok(out)
}

fn run(args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new("git").args(args).output().map_err(|e| format!("could not run git: {e}"))?;
    if !output.status.success() {
        return Err(format!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(output.stdout)
}
