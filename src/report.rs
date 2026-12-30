use crate::scan::Finding;

/// Hide most of a secret so the report itself never leaks it:
/// the first 4 characters stay visible, the rest become `*`.
pub fn mask(secret: &str) -> String {
    let visible: String = secret.chars().take(4).collect();
    let hidden = secret.chars().count().saturating_sub(4).min(12);
    format!("{visible}{}", "*".repeat(hidden))
}

/// Path as shown to the user: forward slashes, no leading `./`.
fn display(path: &std::path::Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

pub fn text(findings: &[Finding], show: bool) -> String {
    findings
        .iter()
        .map(|f| {
            let value = if show { f.text.clone() } else { mask(&f.text) };
            format!("{}:{}:{}  {:<20} {}\n", display(&f.path), f.line, f.column, f.rule, value)
        })
        .collect()
}

pub fn json(findings: &[Finding], show: bool) -> String {
    let items: Vec<String> = findings
        .iter()
        .map(|f| {
            let value = if show { f.text.clone() } else { mask(&f.text) };
            format!(
                r#"{{"path":{},"line":{},"column":{},"rule":{},"match":{}}}"#,
                quote(&display(&f.path)),
                f.line,
                f.column,
                quote(f.rule),
                quote(&value)
            )
        })
        .collect();
    format!("[{}]\n", items.join(","))
}

fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn finding() -> Finding {
        Finding {
            path: PathBuf::from("src/config.rs"),
            line: 7,
            column: 3,
            rule: "generic-secret",
            text: "Tq8\"vL2!pZr9@Kw4".to_string(),
        }
    }

    #[test]
    fn masks_all_but_prefix() {
        assert_eq!(mask("abcdefgh"), "abcd****");
        assert_eq!(mask("ab"), "ab");
    }

    #[test]
    fn json_is_escaped_and_masked() {
        let out = json(&[finding()], false);
        assert_eq!(
            out,
            "[{\"path\":\"src/config.rs\",\"line\":7,\"column\":3,\"rule\":\"generic-secret\",\"match\":\"Tq8\\\"************\"}]\n"
        );
    }

    #[test]
    fn text_can_show_full_value() {
        assert!(text(&[finding()], true).contains("pZr9@Kw4"));
    }
}
