use regex::Regex;
use std::sync::OnceLock;

/// Shannon entropy of a string, in bits per character.
pub fn shannon(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

const PLACEHOLDERS: &[&str] = &[
    "example", "changeme", "change_me", "your", "xxxx", "****", "placeholder", "dummy", "redacted", "todo",
];

fn assignment() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[A-Za-z0-9_]*["']?\s*[:=]\s*["']([^"'\s]{8,})["']"#,
        )
        .unwrap()
    })
}

/// Find `password = "..."` style assignments whose value looks random enough
/// to be a real secret. Returns (column, value) pairs, column 1-based.
pub fn generic_secrets(line: &str) -> Vec<(usize, String)> {
    assignment()
        .captures_iter(line)
        .filter_map(|c| {
            let v = c.get(1)?;
            let value = v.as_str();
            let lower = value.to_ascii_lowercase();
            let templated = value.contains("${") || value.contains("{{") || value.starts_with('<') || value.starts_with('$');
            let placeholder = PLACEHOLDERS.iter().any(|p| lower.contains(p));
            (shannon(value) >= 3.5 && !templated && !placeholder).then(|| (v.start() + 1, value.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_uniform_and_repeated() {
        assert_eq!(shannon("aaaa"), 0.0);
        assert!((shannon("abcd") - 2.0).abs() < 1e-9);
    }

    #[test]
    fn flags_random_password() {
        let line = r#"db_password = "Tq8#vL2!pZr9@Kw4""#; // secretscan:ignore
        assert_eq!(generic_secrets(line).len(), 1);
    }

    #[test]
    fn skips_placeholders_and_templates() {
        assert!(generic_secrets(r#"password = "changeme123""#).is_empty());
        assert!(generic_secrets(r#"api_key: "${API_KEY_FROM_ENV}""#).is_empty());
        assert!(generic_secrets(r#"secret = "aaaaaaaaaaaa""#).is_empty());
    }
}
